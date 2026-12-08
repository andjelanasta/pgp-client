"""
test_step3.py

Test skripta za Korak 3: potpisivanje, enkripcija, kompresija, radix-64.
Pokreni je iz root foldera projekta (tamo gde su crypto/, gui/, storage/):

    python test_step3.py
"""

from crypto.keyring_manager import KeyRingManager, WrongPassphraseError
from crypto import message_codec as codec
from crypto.pgp_message import send_message, receive_message, PGPMessageError

km = KeyRingManager()

# Napravi Alice i Bob ključeve (ili ih pronađi ako već postoje iz ranijeg testa)
existing = {e["name"]: e["key_id"] for e in km.list_public_keys()}
alice_id = existing.get("Alice") or km.generate_key_pair("Alice", "alice@test.com", 1024, "alicepass")
bob_id = existing.get("Bob") or km.generate_key_pair("Bob", "bob@test.com", 2048, "bobpass")

msg = "Zdravo Bobe, ovo je tajna poruka za tebe! Đžšćč UTF-8 test.".encode("utf-8")

print("=== TEST 1: potpisano + enkriptovano + kompresovano + radix64 (AES128) ===")
packet = send_message(
    km, msg,
    do_sign=True, sender_key_id=alice_id, sender_passphrase="alicepass",
    do_encrypt=True, recipient_key_id=bob_id, symmetric_algo_id=codec.SYM_ALGO_AES128,
    do_compress=True, do_radix64=True,
)
print(packet.decode("utf-8")[:200], "...\n")

with open("test_msg1.pgp", "wb") as f:
    f.write(packet)

with open("test_msg1.pgp", "rb") as f:
    file_bytes = f.read()

result = receive_message(km, file_bytes, recipient_passphrase_provider=lambda: "bobpass")
print("Dekriptovana poruka:", result.plaintext.decode("utf-8"))
print("Potpisano:", result.was_signed, "| Enkriptovano:", result.was_encrypted, "| Kompresovano:", result.was_compressed)
print("Potpis validan:", result.signature_valid, "| Potpisnik:", result.signer_name, result.signer_email)
assert result.plaintext == msg
assert result.signature_valid is True
print("TEST 1 PROŠAO\n")

print("=== TEST 2: bez radix64, TripleDES, bez kompresije ===")
msg2 = b"Kratka poruka bez kompresije, binarni fajl bez radix64."
packet = send_message(km, msg2, True, alice_id, "alicepass", True, bob_id, codec.SYM_ALGO_3DES, False, False)
print("Tip:", type(packet), "| dužina:", len(packet), "| prvi bajt (flags):", packet[0])
result = receive_message(km, packet, lambda: "bobpass")
assert result.plaintext == msg2 and result.signature_valid
print("TEST 2 PROŠAO (3DES, binarno)\n")

print("=== TEST 3: samo potpis, bez enkripcije ===")
packet = send_message(km, msg2, True, alice_id, "alicepass", False, None, None, True, True)
result = receive_message(km, packet, lambda: None)
assert result.plaintext == msg2 and result.signature_valid and not result.was_encrypted
print("TEST 3 PROŠAO (samo potpis, poruka čitljiva bez dekripcije)\n")

print("=== TEST 4: samo enkripcija, bez potpisa ===")
packet = send_message(km, msg2, False, None, None, True, bob_id, codec.SYM_ALGO_AES128, True, False)
result = receive_message(km, packet, lambda: "bobpass")
assert result.plaintext == msg2 and not result.was_signed
print("TEST 4 PROŠAO (samo enkripcija)\n")

print("=== TEST 5: pogrešna lozinka primaoca ===")
packet = send_message(km, msg2, True, alice_id, "alicepass", True, bob_id, codec.SYM_ALGO_AES128, True, True)
try:
    receive_message(km, packet, lambda: "pogresnalozinka")
    print("GREŠKA: trebalo je da baci WrongPassphraseError")
except WrongPassphraseError:
    print("TEST 5 PROŠAO (pogrešna lozinka ispravno detektovana)\n")

print("=== TEST 6: falsifikovana (izmenjena) poruka - potpis mora pasti ===")
packet = send_message(km, msg2, True, alice_id, "alicepass", False, None, None, False, False)
tampered = bytearray(packet)
tampered[-1] ^= 0xFF  # menjamo poslednji bajt sadržaja
result = receive_message(km, bytes(tampered), lambda: None)
assert result.signature_valid is False
print("TEST 6 PROŠAO (falsifikovana poruka ispravno prepoznata)\n")

print("SVI TESTOVI PROŠLI USPEŠNO ✔")
