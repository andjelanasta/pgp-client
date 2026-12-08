"""
pgp_message.py

Visoko-nivovske funkcije koje GUI (Korak 4/5) direktno poziva:

    send_message(...)      -> pravi kompletan paket (potpisan i/ili
                               enkriptovan, kompresovan, eventualno
                               radix-64) i vraca bajtove/tekst spreman
                               za upis u fajl.

    receive_message(...)   -> ucitava fajl, prepoznaje koje su usluge
                               koriscene, dekriptuje i/ili verifikuje,
                               i vraca originalnu poruku + status.

Redosled operacija pri slanju (odgovara PGP standardu):
    1. potpisivanje (nad ORIGINALNOM porukom, pre kompresije)
    2. spajanje [potpis + poruka]
    3. kompresija (opciono)
    4. enkripcija (opciono) - sesijski kljuc se enkriptuje RSA javnim
       kljucem primaoca, a sam blok simetricnim algoritmom
    5. radix-64 / ASCII armor (opciono) - wrapuje ceo binarni paket
"""

import os
from dataclasses import dataclass, field
from typing import Optional

from Crypto.PublicKey import RSA

from . import message_codec as codec
from . import packet as pkt
from .keyring_manager import KeyRingManager, KeyRingError, WrongPassphraseError


class PGPMessageError(Exception):
    """Greske pri formiranju ili citanju PGP paketa."""
    pass


@dataclass
class ReceiveResult:
    plaintext: bytes
    was_signed: bool
    was_encrypted: bool
    was_compressed: bool
    signature_valid: Optional[bool] = None
    signer_key_id: Optional[str] = None
    signer_name: Optional[str] = None
    signer_email: Optional[str] = None
    signer_known: bool = False  # da li imamo javni kljuc potpisnika u prstenu


# ---------------------------------------------------------------------
# SLANJE
# ---------------------------------------------------------------------
def send_message(
    km: KeyRingManager,
    message_bytes: bytes,
    do_sign: bool,
    sender_key_id: Optional[str],
    sender_passphrase: Optional[str],
    do_encrypt: bool,
    recipient_key_id: Optional[str],
    symmetric_algo_id: Optional[int],
    do_compress: bool,
    do_radix64: bool,
) -> bytes:
    """
    Vraca sadrzaj koji treba upisati u izlaznu datoteku - `bytes` objekat
    (koji je, ako je do_radix64=True, zapravo ASCII tekst enkodovan u UTF-8,
    a inace sirovi binarni paket).
    """
    if not do_sign and not do_encrypt:
        raise ValueError("Poruka mora biti bar potpisana ili enkriptovana (ili oboje).")

    flags = 0
    signer_key_id_bytes = None
    signature = None

    block = message_bytes  # ono sto se dalje kompresuje/enkriptuje

    # --- 1. i 2. korak: potpisivanje ---
    if do_sign:
        if not sender_key_id or not sender_passphrase:
            raise ValueError("Za potpisivanje je potreban privatni ključ i lozinka.")
        try:
            private_key = km.unlock_private_key(sender_key_id, sender_passphrase)
        except WrongPassphraseError:
            raise
        except KeyRingError as e:
            raise PGPMessageError(str(e))

        signature = codec.sign_data(message_bytes, private_key)
        signer_key_id_bytes = bytes.fromhex(sender_key_id)
        flags |= pkt.FLAG_SIGNED
        # Potpis se cuva odvojeno u paketu (ne dodajemo ga u `block`) -
        # verifikacija se radi nad ORIGINALNOM porukom, pa cemo poruku
        # (posle eventualne kompresije/dekompresije) dobiti nazad iz `block`.

    # --- 3. korak: kompresija ---
    if do_compress:
        block = codec.compress(block)
        flags |= pkt.FLAG_COMPRESSED

    recipient_key_id_bytes = None
    iv = None
    encrypted_session_key = None

    # --- 4. korak: enkripcija ---
    if do_encrypt:
        if not recipient_key_id or not symmetric_algo_id:
            raise ValueError("Za enkripciju je potreban javni ključ primaoca i simetrični algoritam.")
        try:
            recipient_public_key = km.get_public_key_object(recipient_key_id)
        except KeyRingError as e:
            raise PGPMessageError(str(e))

        session_key = codec.generate_session_key(symmetric_algo_id)
        iv, ciphertext = codec.symmetric_encrypt(block, symmetric_algo_id, session_key)
        encrypted_session_key = codec.rsa_encrypt_session_key(session_key, recipient_public_key)
        recipient_key_id_bytes = bytes.fromhex(recipient_key_id)
        flags |= pkt.FLAG_ENCRYPTED
        block = ciphertext  # ono sto ide u payload polje

    packet_bytes = pkt.build_packet(
        flags=flags,
        payload=block,
        signer_key_id=signer_key_id_bytes,
        signature=signature,
        recipient_key_id=recipient_key_id_bytes,
        symmetric_algo_id=symmetric_algo_id if do_encrypt else None,
        encrypted_session_key=encrypted_session_key,
        iv=iv,
    )

    if do_radix64:
        armored_text = codec.armor_wrap(packet_bytes)
        return armored_text.encode("utf-8")
    return packet_bytes


# ---------------------------------------------------------------------
# PRIJEM
# ---------------------------------------------------------------------
def receive_message(
    km: KeyRingManager,
    file_bytes: bytes,
    recipient_passphrase_provider,
) -> ReceiveResult:
    """
    `recipient_passphrase_provider` je funkcija bez argumenata koja treba
    da vrati lozinku za privatni ključ primaoca kada zatreba (GUI je
    implementira tako sto otvara dijalog za unos lozinke - odvajanjem
    ove odgovornosti izbegavamo da ovaj modul zna bilo sta o Tkinteru).

    Baca PGPMessageError za sve greske u formatu/kljucevima, i
    WrongPassphraseError ako je lozinka pogresna (GUI treba oba da uhvati).
    """
    try:
        text = file_bytes.decode("utf-8")
    except UnicodeDecodeError:
        text = None

    if text is not None and codec.is_armored(text):
        try:
            packet_bytes = codec.armor_unwrap(text)
        except ValueError as e:
            raise PGPMessageError(f"Neispravan ASCII-armor format: {e}")
    else:
        packet_bytes = file_bytes

    try:
        fields = pkt.parse_packet(packet_bytes)
    except ValueError as e:
        raise PGPMessageError(f"Neispravan format datoteke: {e}")

    flags = fields["flags"]
    was_signed = bool(flags & pkt.FLAG_SIGNED)
    was_encrypted = bool(flags & pkt.FLAG_ENCRYPTED)
    was_compressed = bool(flags & pkt.FLAG_COMPRESSED)

    block = fields["payload"]

    # --- dekripcija ---
    if was_encrypted:
        recipient_key_id = fields["recipient_key_id"].hex().upper()
        private_entry = km.get_private_entry(recipient_key_id)
        if private_entry is None:
            raise PGPMessageError(
                f"Poruka je enkriptovana za ključ {recipient_key_id}, "
                f"koji se ne nalazi u tvom prstenu privatnih ključeva."
            )
        passphrase = recipient_passphrase_provider()
        private_key = km.unlock_private_key(recipient_key_id, passphrase)  # moze baciti WrongPassphraseError

        try:
            session_key = codec.rsa_decrypt_session_key(fields["encrypted_session_key"], private_key)
            block = codec.symmetric_decrypt(
                fields["iv"], block, fields["symmetric_algo_id"], session_key
            )
        except (ValueError, KeyError) as e:
            raise PGPMessageError(f"Dekripcija nije uspela - poruka je oštećena ili nevalidna: {e}")

    # --- dekompresija ---
    if was_compressed:
        try:
            block = codec.decompress(block)
        except Exception as e:
            raise PGPMessageError(f"Dekompresija nije uspela - poruka je oštećena: {e}")

    plaintext = block

    result = ReceiveResult(
        plaintext=plaintext,
        was_signed=was_signed,
        was_encrypted=was_encrypted,
        was_compressed=was_compressed,
    )

    # --- verifikacija potpisa ---
    if was_signed:
        signer_key_id = fields["signer_key_id"].hex().upper()
        result.signer_key_id = signer_key_id
        signer_entry = km.get_public_entry(signer_key_id)
        if signer_entry is None:
            result.signer_known = False
            result.signature_valid = False
        else:
            result.signer_known = True
            result.signer_name = signer_entry["name"]
            result.signer_email = signer_entry["email"]
            signer_public_key = RSA.import_key(signer_entry["public_key_pem"])
            result.signature_valid = codec.verify_signature(plaintext, fields["signature"], signer_public_key)

    return result
