"""
keyring_manager.py

Modul zadužen za:
    - generisanje RSA para ključeva
    - čuvanje javnog i privatnog prstena ključeva (public/private keyring)
    - uvoz i izvoz ključeva u .pem formatu
    - brisanje ključeva

Struktura čuvanja:
    storage/
        public_keyring.json    -> metapodaci + PEM javnih ključeva (svih, i sopstvenih i tuđih)
        private_keyring.json   -> metapodaci + PEM privatnih ključeva (enkriptovani lozinkom)

Privatni ključ se NIKADA ne čuva u plain-textu. Kada se eksportuje iz
RSA objekta, koristimo ugrađenu PKCS#8 enkripciju biblioteke pycryptodome
(scryptAndAES128-CBC), koja lozinku pretvara u ključ za enkripciju samog
PEM sadržaja. Zahvaljujući tome, "lozinka pod kojom se čuva privatni ključ"
iz specifikacije se implementira kroz standardni, kriptografski ispravan
mehanizam, umesto da se ključ čuva u čistom obliku uz odvojenu proveru lozinke.
"""

import os
import json
import hashlib
from datetime import datetime

from Crypto.PublicKey import RSA

STORAGE_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "storage")
PUBLIC_KEYRING_PATH = os.path.join(STORAGE_DIR, "public_keyring.json")
PRIVATE_KEYRING_PATH = os.path.join(STORAGE_DIR, "private_keyring.json")


class KeyRingError(Exception):
    """Bazna klasa za greške vezane za rad sa prstenom ključeva."""
    pass


class WrongPassphraseError(KeyRingError):
    """Baca se kada lozinka ne odgovara privatnom ključu."""
    pass


def _ensure_storage():
    os.makedirs(STORAGE_DIR, exist_ok=True)
    for path in (PUBLIC_KEYRING_PATH, PRIVATE_KEYRING_PATH):
        if not os.path.exists(path):
            with open(path, "w", encoding="utf-8") as f:
                json.dump([], f)


def _load(path):
    _ensure_storage()
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def _save(path, data):
    _ensure_storage()
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


def compute_key_id(public_key: RSA.RsaKey) -> str:
    """
    Računa identifikator ključa (analogno PGP Key ID-u) kao poslednja
    8 bajtova (16 hex karaktera) SHA-1 heša DER zapisa javnog ključa.
    Ovaj ID se koristi za povezivanje javnog i privatnog dela, kao i
    za prikaz i biranje ključeva u GUI-ju.
    """
    der = public_key.export_key(format="DER")
    digest = hashlib.sha1(der).digest()
    return digest[-8:].hex().upper()


class KeyRingManager:
    """
    Centralna klasa za rad sa prstenovima ključeva.
    Sve GUI komponente pristupaju ključevima isključivo preko ove klase.
    """

    def __init__(self):
        _ensure_storage()

    # ---------------------------------------------------------------
    # Generisanje novog para ključeva
    # ---------------------------------------------------------------
    def generate_key_pair(self, name: str, email: str, key_size: int, passphrase: str) -> str:
        """
        Generiše nov RSA par, čuva ga u oba prstena i vraća key_id.

        key_size: 1024 ili 2048 (u skladu sa specifikacijom zadatka)
        passphrase: lozinka kojom će privatni ključ biti zaštićen
        """
        if key_size not in (1024, 2048):
            raise ValueError("Veličina ključa mora biti 1024 ili 2048 bita.")
        if not passphrase:
            raise ValueError("Lozinka za privatni ključ je obavezna.")

        key = RSA.generate(key_size)
        public_key = key.publickey()
        key_id = compute_key_id(public_key)

        # Provera da isti ključ (po ID-u) već ne postoji (kolizija je praktično
        # nemoguća, ali proveravamo zbog konzistentnosti podataka).
        if self.get_public_entry(key_id) is not None:
            raise KeyRingError("Ključ sa istim identifikatorom već postoji.")

        public_pem = public_key.export_key(format="PEM").decode("utf-8")
        private_pem = key.export_key(
            format="PEM",
            passphrase=passphrase,
            pkcs=8,
            protection="scryptAndAES128-CBC",
        ).decode("utf-8")

        timestamp = datetime.now().isoformat()

        public_entry = {
            "key_id": key_id,
            "name": name,
            "email": email,
            "key_size": key_size,
            "public_key_pem": public_pem,
            "created_at": timestamp,
            "is_own": True,  # razlikuje sopstvene ključeve (imamo privatni deo) od tuđih uvezenih
            "is_expired": False,
        }
        private_entry = {
            "key_id": key_id,
            "name": name,
            "email": email,
            "key_size": key_size,
            "encrypted_private_key_pem": private_pem,
            "created_at": timestamp,
        }

        public_ring = _load(PUBLIC_KEYRING_PATH)
        private_ring = _load(PRIVATE_KEYRING_PATH)
        public_ring.append(public_entry)
        private_ring.append(private_entry)
        _save(PUBLIC_KEYRING_PATH, public_ring)
        _save(PRIVATE_KEYRING_PATH, private_ring)

        return key_id

    # ---------------------------------------------------------------
    # Brisanje ključeva
    # ---------------------------------------------------------------
    def delete_key(self, key_id: str, delete_private: bool = True, delete_public: bool = True):
        if delete_public:
            ring = _load(PUBLIC_KEYRING_PATH)
            ring = [e for e in ring if e["key_id"] != key_id]
            _save(PUBLIC_KEYRING_PATH, ring)
        if delete_private:
            ring = _load(PRIVATE_KEYRING_PATH)
            ring = [e for e in ring if e["key_id"] != key_id]
            _save(PRIVATE_KEYRING_PATH, ring)

    # ---------------------------------------------------------------
    # Uvoz ključeva
    # ---------------------------------------------------------------
    def import_public_key(self, pem_text: str, name: str, email: str) -> str:
        """Uvozi samo javni ključ (npr. dobijen od drugog korisnika)."""
        public_key = RSA.import_key(pem_text)
        if public_key.has_private():
            public_key = public_key.publickey()
        key_id = compute_key_id(public_key)

        if self.get_public_entry(key_id) is not None:
            raise KeyRingError("Ovaj javni ključ je već uvezen.")

        entry = {
            "key_id": key_id,
            "name": name,
            "email": email,
            "key_size": public_key.size_in_bits(),
            "public_key_pem": public_key.export_key(format="PEM").decode("utf-8"),
            "created_at": datetime.now().isoformat(),
            "is_own": False,
            "is_expired": False,
        }
        ring = _load(PUBLIC_KEYRING_PATH)
        ring.append(entry)
        _save(PUBLIC_KEYRING_PATH, ring)
        return key_id

    def import_key_pair(self, pem_text: str, passphrase: str, name: str, email: str) -> str:
        """
        Uvozi ceo par ključeva (privatni + javni) iz .pem fajla koji je
        zaštićen lozinkom. Lozinka se odmah proverava pokušajem dekripcije.
        """
        try:
            key = RSA.import_key(pem_text, passphrase=passphrase)
        except (ValueError, IndexError, TypeError):
            raise WrongPassphraseError("Pogrešna lozinka ili neispravan format fajla.")

        if not key.has_private():
            raise KeyRingError("Fajl ne sadrži privatni ključ.")

        public_key = key.publickey()
        key_id = compute_key_id(public_key)

        if self.get_public_entry(key_id) is not None:
            raise KeyRingError("Ovaj par ključeva je već uvezen.")

        # Re-eksportujemo privatni ključ sa NAŠOM standardnom zaštitom, da bismo
        # bili konzistentni bez obzira na format u kom je originalno sačuvan.
        private_pem = key.export_key(
            format="PEM", passphrase=passphrase, pkcs=8, protection="scryptAndAES128-CBC"
        ).decode("utf-8")
        public_pem = public_key.export_key(format="PEM").decode("utf-8")
        timestamp = datetime.now().isoformat()

        public_ring = _load(PUBLIC_KEYRING_PATH)
        private_ring = _load(PRIVATE_KEYRING_PATH)
        public_ring.append({
            "key_id": key_id, "name": name, "email": email,
            "key_size": key.size_in_bits(), "public_key_pem": public_pem,
            "created_at": timestamp, "is_own": True, "is_expired": False,
        })
        private_ring.append({
            "key_id": key_id, "name": name, "email": email,
            "key_size": key.size_in_bits(), "encrypted_private_key_pem": private_pem,
            "created_at": timestamp,
        })
        _save(PUBLIC_KEYRING_PATH, public_ring)
        _save(PRIVATE_KEYRING_PATH, private_ring)
        return key_id

    # ---------------------------------------------------------------
    # Izvoz ključeva
    # ---------------------------------------------------------------
    def export_public_key(self, key_id: str, dest_path: str):
        entry = self.get_public_entry(key_id)
        if entry is None:
            raise KeyRingError("Javni ključ nije pronađen.")
        with open(dest_path, "w", encoding="utf-8") as f:
            f.write(entry["public_key_pem"])

    def export_key_pair(self, key_id: str, dest_path: str):
        """Izvozi ceo (enkriptovani) par ključeva — fajl ostaje zaštićen lozinkom."""
        entry = self.get_private_entry(key_id)
        if entry is None:
            raise KeyRingError("Privatni ključ nije pronađen.")
        with open(dest_path, "w", encoding="utf-8") as f:
            f.write(entry["encrypted_private_key_pem"])

    # ---------------------------------------------------------------
    # Pristup privatnom ključu (uvek uz lozinku)
    # ---------------------------------------------------------------
    def unlock_private_key(self, key_id: str, passphrase: str) -> RSA.RsaKey:
        """
        Dekriptuje i vraća RSA objekat privatnog ključa. Baca
        WrongPassphraseError ako lozinka nije ispravna.
        Ovo je JEDINO mesto u aplikaciji gde se privatni ključ zapravo
        učitava u memoriju u upotrebljivom obliku — svaki poziv zahteva lozinku.
        """
        entry = self.get_private_entry(key_id)
        if entry is None:
            raise KeyRingError("Privatni ključ nije pronađen.")
        try:
            key = RSA.import_key(entry["encrypted_private_key_pem"], passphrase=passphrase)
        except (ValueError, IndexError, TypeError):
            raise WrongPassphraseError("Pogrešna lozinka za privatni ključ.")
        return key

    # ---------------------------------------------------------------
    # Zastarevanje ključa (istek)
    # ---------------------------------------------------------------
    def set_key_expired(self, key_id: str, expired: bool = True):
        """
        Označava ključ kao zastareo (ili ga vraća u aktivno stanje).
        Zastarevanje je osobina samog ključa (para), pa se upisuje u oba
        prstena gde god se taj key_id pojavljuje - javni ključ se i dalje
        koristi za verifikaciju potpisa i za dekripciju (preko privatnog
        dela), samo se dalje NE sme koristiti za NOVU enkripciju.
        """
        found = False
        public_ring = _load(PUBLIC_KEYRING_PATH)
        for entry in public_ring:
            if entry["key_id"] == key_id:
                entry["is_expired"] = expired
                found = True
        _save(PUBLIC_KEYRING_PATH, public_ring)

        private_ring = _load(PRIVATE_KEYRING_PATH)
        for entry in private_ring:
            if entry["key_id"] == key_id:
                entry["is_expired"] = expired
        _save(PRIVATE_KEYRING_PATH, private_ring)

        if not found:
            raise KeyRingError("Ključ nije pronađen u prstenu javnih ključeva.")

    def is_key_expired(self, key_id: str) -> bool:
        entry = self.get_public_entry(key_id)
        if entry is None:
            raise KeyRingError("Ključ nije pronađen.")
        return bool(entry.get("is_expired", False))

    # ---------------------------------------------------------------
    # Pretraga / listanje
    # ---------------------------------------------------------------
    def list_public_keys(self):
        return _load(PUBLIC_KEYRING_PATH)

    def list_private_keys(self):
        return _load(PRIVATE_KEYRING_PATH)

    def get_public_entry(self, key_id: str):
        for e in _load(PUBLIC_KEYRING_PATH):
            if e["key_id"] == key_id:
                return e
        return None

    def get_private_entry(self, key_id: str):
        for e in _load(PRIVATE_KEYRING_PATH):
            if e["key_id"] == key_id:
                return e
        return None

    def get_public_key_object(self, key_id: str) -> RSA.RsaKey:
        entry = self.get_public_entry(key_id)
        if entry is None:
            raise KeyRingError("Javni ključ nije pronađen.")
        return RSA.import_key(entry["public_key_pem"])
