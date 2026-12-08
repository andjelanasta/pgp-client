"""
packet.py

Definise binarni format datoteke koja se salje/prima (analogno strukturi
sa vezbi). Paket je niz polja fiksne ili duzinom-prefiksovane velicine
("TLV" stil), sto omogucava da primalac nedvosmisleno prepozna koje su
usluge koriscene (potpisivanje / enkripcija / kompresija) i ucita tacno
onoliko bajtova koliko je potrebno za svako polje.

Struktura paketa (pre eventualnog ASCII-armor omotavanja):

    1 bajt   FLAGS               (bit0=SIGNED, bit1=ENCRYPTED, bit2=COMPRESSED)

    --- ako je SIGNED ---
    8 bajtova   signer_key_id
    2 bajta     duzina potpisa (N)
    N bajtova   potpis

    --- ako je ENCRYPTED ---
    8 bajtova   recipient_key_id
    1 bajt      identifikator simetricnog algoritma
    2 bajta     duzina enkriptovanog sesijskog kljuca (N1)
    N1 bajtova  enkriptovan sesijski kljuc (RSA-OAEP)
    1 bajt      duzina IV-a (N2)
    N2 bajtova  IV
    4 bajta     duzina sifrata (N3)
    N3 bajtova  sifrat  ->  (ovo je (kompresovan?) blok [potpis+poruka] ili samo [poruka]
                             ako se ne potpisuje - u zavisnosti od FLAGS)

    --- ako NIJE ENCRYPTED ---
    4 bajta     duzina sadrzaja (N)
    N bajtova   sadrzaj u citljivom obliku (kompresovan ako je COMPRESSED postavljen)

Svi brojevi su big-endian (mrezni poredak bajtova).
"""

import struct

FLAG_SIGNED = 0b001
FLAG_ENCRYPTED = 0b010
FLAG_COMPRESSED = 0b100


def _pack_len_prefixed(data: bytes, len_bytes: int) -> bytes:
    return len(data).to_bytes(len_bytes, "big") + data


def build_packet(
    flags: int,
    payload: bytes,
    signer_key_id: bytes = None,
    signature: bytes = None,
    recipient_key_id: bytes = None,
    symmetric_algo_id: int = None,
    encrypted_session_key: bytes = None,
    iv: bytes = None,
) -> bytes:
    """
    Sastavlja ceo binarni paket iz vec pripremljenih delova.
    `payload` je konacan sadrzaj polja sifrat/sadrzaj (vec kompresovan
    i/ili enkriptovan od strane pozivaoca - ovaj modul se ne bavi
    kriptografijom, samo formatom).
    """
    out = bytearray()
    out.append(flags)

    if flags & FLAG_SIGNED:
        if signer_key_id is None or signature is None:
            raise ValueError("Nedostaju podaci o potpisu.")
        if len(signer_key_id) != 8:
            raise ValueError("signer_key_id mora biti tacno 8 bajtova.")
        out += signer_key_id
        out += _pack_len_prefixed(signature, 2)

    if flags & FLAG_ENCRYPTED:
        if recipient_key_id is None or symmetric_algo_id is None or \
           encrypted_session_key is None or iv is None:
            raise ValueError("Nedostaju podaci o enkripciji.")
        if len(recipient_key_id) != 8:
            raise ValueError("recipient_key_id mora biti tacno 8 bajtova.")
        out += recipient_key_id
        out.append(symmetric_algo_id)
        out += _pack_len_prefixed(encrypted_session_key, 2)
        out += _pack_len_prefixed(iv, 1)
        out += _pack_len_prefixed(payload, 4)
    else:
        out += _pack_len_prefixed(payload, 4)

    return bytes(out)


def parse_packet(data: bytes) -> dict:
    """
    Rastavlja binarni paket nazad u polja. Vraca recnik sa kljucevima
    koji odgovaraju onome sto je build_packet primio, plus 'flags'.
    Baca ValueError ako je format neispravan (npr. fajl je oštećen).
    """
    if len(data) < 1:
        raise ValueError("Prazan ili neispravan paket.")

    pos = 0
    flags = data[pos]
    pos += 1

    result = {"flags": flags}

    if flags & FLAG_SIGNED:
        result["signer_key_id"] = data[pos:pos + 8]
        pos += 8
        sig_len = struct.unpack(">H", data[pos:pos + 2])[0]
        pos += 2
        result["signature"] = data[pos:pos + sig_len]
        pos += sig_len

    if flags & FLAG_ENCRYPTED:
        result["recipient_key_id"] = data[pos:pos + 8]
        pos += 8
        result["symmetric_algo_id"] = data[pos]
        pos += 1
        key_len = struct.unpack(">H", data[pos:pos + 2])[0]
        pos += 2
        result["encrypted_session_key"] = data[pos:pos + key_len]
        pos += key_len
        iv_len = data[pos]
        pos += 1
        result["iv"] = data[pos:pos + iv_len]
        pos += iv_len
        payload_len = struct.unpack(">I", data[pos:pos + 4])[0]
        pos += 4
        result["payload"] = data[pos:pos + payload_len]
        pos += payload_len
    else:
        payload_len = struct.unpack(">I", data[pos:pos + 4])[0]
        pos += 4
        result["payload"] = data[pos:pos + payload_len]
        pos += payload_len

    if pos != len(data):
        raise ValueError("Paket sadrzi visak podataka - moguce je ostecen fajl.")

    return result
