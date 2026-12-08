"""
message_codec.py

Kriptografske primitive koje se koriste pri slanju/prijemu poruke:
    - kompresija (zlib)
    - potpisivanje i verifikacija (SHA-1 + RSA, PKCS#1 v1.5)
    - simetricna enkripcija/dekripcija poruke (AES-128-CBC ili TripleDES-CBC)
    - RSA enkripcija/dekripcija sesijskog (simetricnog) kljuca (RSA-OAEP)
    - ASCII armor (radix-64) wrap/unwrap celog paketa, po uzoru na PGP

Namerno je sve razdvojeno u male, lako testibilne funkcije - packet.py i
pgp_message.py ih kombinuju u pun tok slanja/prijema.
"""

import os
import zlib
import base64

from Crypto.PublicKey import RSA
from Crypto.Hash import SHA1
from Crypto.Signature import pkcs1_15
from Crypto.Cipher import AES, DES3, PKCS1_OAEP
from Crypto.Util.Padding import pad, unpad

# Identifikatori simetricnih algoritama koji se upisuju u paket (1 bajt).
SYM_ALGO_AES128 = 1
SYM_ALGO_3DES = 2

SYM_ALGO_NAMES = {
    SYM_ALGO_AES128: "AES-128",
    SYM_ALGO_3DES: "TripleDES",
}
SYM_ALGO_IDS_BY_NAME = {v: k for k, v in SYM_ALGO_NAMES.items()}

ARMOR_HEADER = "-----BEGIN PGP MESSAGE-----"
ARMOR_FOOTER = "-----END PGP MESSAGE-----"


# ---------------------------------------------------------------------
# Kompresija
# ---------------------------------------------------------------------
def compress(data: bytes) -> bytes:
    return zlib.compress(data)


def decompress(data: bytes) -> bytes:
    return zlib.decompress(data)


# ---------------------------------------------------------------------
# Potpisivanje / verifikacija (autenticnost) - SHA-1 + RSA
# ---------------------------------------------------------------------
def sign_data(data: bytes, private_key: RSA.RsaKey) -> bytes:
    """Racuna SHA-1 hash poruke i potpisuje ga privatnim kljucem (PKCS#1 v1.5)."""
    h = SHA1.new(data)
    return pkcs1_15.new(private_key).sign(h)


def verify_signature(data: bytes, signature: bytes, public_key: RSA.RsaKey) -> bool:
    """Vraca True/False - ne baca izuzetak radi lakseg rukovanja u GUI-ju."""
    h = SHA1.new(data)
    try:
        pkcs1_15.new(public_key).verify(h, signature)
        return True
    except (ValueError, TypeError):
        return False


# ---------------------------------------------------------------------
# Simetricna enkripcija poruke (tajnost, deo 2)
# ---------------------------------------------------------------------
def generate_session_key(algo_id: int) -> bytes:
    if algo_id == SYM_ALGO_AES128:
        return os.urandom(16)
    elif algo_id == SYM_ALGO_3DES:
        # TripleDES kljuc mora proci proveru pariteta i ne sme se degenerisati
        # na DES/2TDES (retko, ali moguce sa nasumicnim bajtovima).
        while True:
            try:
                return DES3.adjust_key_parity(os.urandom(24))
            except ValueError:
                continue
    raise ValueError("Nepoznat simetricni algoritam.")


def symmetric_encrypt(data: bytes, algo_id: int, session_key: bytes):
    """Vraca (iv, ciphertext)."""
    if algo_id == SYM_ALGO_AES128:
        cipher = AES.new(session_key, AES.MODE_CBC)
        block_size = AES.block_size
    elif algo_id == SYM_ALGO_3DES:
        cipher = DES3.new(session_key, DES3.MODE_CBC)
        block_size = DES3.block_size
    else:
        raise ValueError("Nepoznat simetricni algoritam.")
    ciphertext = cipher.encrypt(pad(data, block_size))
    return cipher.iv, ciphertext


def symmetric_decrypt(iv: bytes, ciphertext: bytes, algo_id: int, session_key: bytes) -> bytes:
    if algo_id == SYM_ALGO_AES128:
        cipher = AES.new(session_key, AES.MODE_CBC, iv=iv)
        block_size = AES.block_size
    elif algo_id == SYM_ALGO_3DES:
        cipher = DES3.new(session_key, DES3.MODE_CBC, iv=iv)
        block_size = DES3.block_size
    else:
        raise ValueError("Nepoznat simetricni algoritam.")
    padded = cipher.decrypt(ciphertext)
    return unpad(padded, block_size)


# ---------------------------------------------------------------------
# RSA enkripcija/dekripcija sesijskog kljuca (tajnost, deo 1)
# ---------------------------------------------------------------------
def rsa_encrypt_session_key(session_key: bytes, public_key: RSA.RsaKey) -> bytes:
    cipher = PKCS1_OAEP.new(public_key)
    return cipher.encrypt(session_key)


def rsa_decrypt_session_key(encrypted_session_key: bytes, private_key: RSA.RsaKey) -> bytes:
    cipher = PKCS1_OAEP.new(private_key)
    return cipher.decrypt(encrypted_session_key)


# ---------------------------------------------------------------------
# ASCII armor (radix-64) - opciono omotavanje celog binarnog paketa
# ---------------------------------------------------------------------
def armor_wrap(packet_bytes: bytes) -> str:
    """
    Base64-enkoduje ceo binarni paket i omotava ga tekstualnim
    zaglavljem/podnozjem, analogno PGP ASCII armor-u. Rezultat je
    citljiv tekstualni fajl koji se moze npr. nalepiti u email.
    """
    b64 = base64.b64encode(packet_bytes).decode("ascii")
    # lomimo na linije od 64 karaktera radi citljivosti, kao kod PGP-a
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return "\n".join([ARMOR_HEADER, "", *lines, ARMOR_FOOTER, ""])


def armor_unwrap(text: str) -> bytes:
    """Prepoznaje da li je tekst ASCII-armorovan i vraca dekodirane binarne podatke."""
    lines = [ln.strip() for ln in text.strip().splitlines()]
    if not lines or lines[0] != ARMOR_HEADER:
        raise ValueError("Fajl ne sadrzi validno PGP ASCII-armor zaglavlje.")
    body_lines = []
    for ln in lines[1:]:
        if ln == ARMOR_FOOTER:
            break
        if ln == "":
            continue
        body_lines.append(ln)
    b64 = "".join(body_lines)
    return base64.b64decode(b64)


def is_armored(text: str) -> bool:
    return text.lstrip().startswith(ARMOR_HEADER)
