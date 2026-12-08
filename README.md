# 🔐 PGP Client

A desktop application for protecting e-mail messages with the **PGP model**. It provides **confidentiality** (hybrid RSA + AES/TripleDES encryption), **authentication** (RSA digital signatures), **compression** (zlib) and **e-mail compatibility** (radix-64 / ASCII armor), together with full management of public and private key rings.

Project for the course **Data Security (Zaštita podataka)** at the School of Electrical Engineering, University of Belgrade. Written in **Python** with a **Tkinter** GUI and **PyCryptodome**.

## Features

### 🗝️ Key management
- **Generate RSA key pairs** (1024 or 2048 bits), each linked to a name and e-mail address
- Separate **public key ring** (your own and other people's keys) and **private key ring** (your own keys)
- Every private key is **encrypted with a passphrase** (PKCS#8, scrypt + AES-128-CBC) and never stored in plain text. It is decrypted in memory only when you need it, and every use asks for the passphrase.
- **Key ID** computed like in PGP: the last 8 bytes of the SHA-1 hash of the public key
- **Import and export** of public keys and of whole key pairs in `.pem` format (an exported pair stays passphrase-protected)
- **Delete** keys, and **mark keys as expired**: an expired key can still verify signatures and decrypt old messages, but cannot be used to encrypt new ones

### ✉️ Sending a message
Choose any combination of these services:

| Service | How it is implemented |
|---|---|
| **Authentication** | SHA-1 hash of the message, signed with the sender's private RSA key (PKCS#1 v1.5) |
| **Compression** | zlib |
| **Confidentiality** | A random **session key** encrypts the message with **AES-128** or **TripleDES** (CBC mode); the session key itself is encrypted with the recipient's public RSA key (**RSA-OAEP**) |
| **E-mail compatibility** | **Radix-64** (Base64) encoding of the whole packet, wrapped in `-----BEGIN/END PGP MESSAGE-----` lines of 64 characters |

The order follows the PGP standard: **sign → compress → encrypt → radix-64**.

### 📥 Receiving a message
The application **detects automatically** which services were used. It then:
1. removes the ASCII armor if there is one,
2. finds the matching private key by its key ID and asks for the passphrase,
3. decrypts the session key and the message,
4. decompresses it,
5. **verifies the signature** and shows who signed the message, or warns if the signature is invalid or the signer's public key is unknown.

## Message format

The program uses its own binary packet format. A flags byte says which services were used, so the receiver knows exactly which fields follow:

```
1 byte     FLAGS  (bit 0 = signed, bit 1 = encrypted, bit 2 = compressed)

if signed:
  8 bytes    signer key ID
  2 bytes    signature length N,  then N bytes of signature

if encrypted:
  8 bytes    recipient key ID
  1 byte     symmetric algorithm (1 = AES-128, 2 = TripleDES)
  2 bytes    length of encrypted session key,  then the key (RSA-OAEP)
  1 byte     IV length,  then the IV
  4 bytes    ciphertext length,  then the ciphertext

otherwise:
  4 bytes    content length,  then the (possibly compressed) message
```

All numbers are big-endian. A file with extra or missing bytes is rejected as damaged.

## Architecture

The cryptography is kept separate from the user interface:

```
main.py                     window with three tabs (ttk.Notebook)
gui/
├── key_manager_gui.py      "Keys" tab: key rings, generate, import/export, delete, expire
├── send_message_gui.py     "Send" tab
└── receive_message_gui.py  "Receive" tab
crypto/
├── keyring_manager.py      key rings stored as JSON, passphrase-protected private keys
├── message_codec.py        primitives: signing, AES/3DES, RSA-OAEP, zlib, radix-64
├── packet.py               building and parsing the binary packet
└── pgp_message.py          send_message() / receive_message(): the full PGP flow
test_step3.py               end-to-end tests
```

The `crypto` package has no dependency on Tkinter. For example, `receive_message()` receives a function that supplies the passphrase, and the GUI implements it as a dialog. This makes the logic testable without a user interface.

## Getting started

Requires **Python 3.9+** with Tkinter (included in the standard installers from python.org).

```bash
git clone https://github.com/andjelanasta/pgp-client.git
cd pgp-client
pip install -r requirements.txt
python main.py
```

Key rings are created automatically in `storage/` the first time you run the app. This folder is excluded from Git because it holds your keys.

## Tests

```bash
python test_step3.py
```

The script creates two users (Alice and Bob) and checks the whole flow:

1. sign + compress + encrypt (AES-128) + radix-64
2. sign + encrypt with TripleDES, binary output
3. signature only (the message stays readable)
4. encryption only
5. a wrong passphrase is detected
6. a **tampered message** fails signature verification

## Author

**Anđela Nastasijević:** [GitHub](https://github.com/andjelanasta)
