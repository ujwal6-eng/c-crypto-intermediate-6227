# C Cryptography Intermediate (Suite & Hands-on Security Workbench)

[![Language](https://img.shields.io/badge/Language-C99%2FC11-blue.svg)](https://en.wikipedia.org/wiki/C_(programming_language))
[![Cryptography](https://img.shields.io/badge/Security-AES%20%7C%20SHA--256%20%7C%20ChaCha20-orange.svg)]()
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-brightgreen.svg)]()
[![License](https://img.shields.io/badge/License-MIT-green.svg)]()

A pure standard C intermediate cryptographic library, educational demonstration suite, and security workbench implementing modern symmetric ciphers, cryptographic hash functions, message authentication codes, key exchange mechanisms, and asymmetric cryptography from scratch.

---

## 🔒 Cryptographic Modules & Algorithms

### 1. 🛡️ SHA-256 Hash Function (FIPS 180-4 / RFC 6234)
- Full 64-round transformation loop with standard round constants $K[0..63]$.
- Big-endian bit length padding and message schedule expansion ($W[0..63]$).
- Verified with official NIST CAVP test vectors.

### 2. 🔑 HMAC-SHA256 Message Authentication (RFC 2104 / RFC 4231)
- Keyed hashing for integrity and authenticity verification.
- Inner and outer padding XOR masks (`0x36` and `0x5C`).

### 3. 🔐 AES-128 Block Cipher (FIPS 197 / NIST SP 800-38A)
- 10-round SubBytes, ShiftRows, MixColumns (Galois Field $GF(2^8)$ multiplication with `xtime`), and AddRoundKey.
- **CBC (Cipher Block Chaining) Mode** with Initialization Vector (IV) and PKCS#7 padding.
- Inverse decryption operations: InvShiftRows, InvSubBytes, InvMixColumns.

### 4. ⚡ ChaCha20 Stream Cipher (RFC 8439)
- 256-bit key with 96-bit nonce and 32-bit block counter.
- 10 double-rounds (20 rounds total) implementing Quarter-Round (`QR`) ARX permutations.
- Fast, constant-time software stream encryption immune to cache timing attacks.

### 5. 🤝 Diffie-Hellman Key Exchange (DHKE)
- Modular exponentiation ($g^a \bmod p$) over large safe prime groups.
- Simulation demonstrating symmetric secret generation across an insecure network without transmitting secret keys.

### 6. 🏛️ RSA Asymmetric Encryption & Key Generation
- Key generation using prime pairs ($p, q \to n, e, d$).
- Extended Euclidean Algorithm for modular multiplicative inverse computation.
- Mathematical encryption ($c = m^e \bmod n$) and decryption ($m = c^d \bmod n$).

### 7. 📦 Base64 & Hex Encoding (RFC 4648)
- Standard 64-character table encoding and decoding with `=` padding handling.
- Constant-time memory comparison (`const_time_memcmp`) to prevent timing side channels.

### 8. 📝 Interactive Cryptography Quiz & Interactive CLI
- Built-in terminal UI with menu dispatcher and multiple-choice questions testing cryptographic primitives.

---

## 🚀 Building & Running

### Windows
```cmd
.\build.bat
```
Run the interactive workbench:
```cmd
.\bin\c_crypto.exe
```
Run test suite:
```cmd
.\bin\test_crypto.exe
```

### Linux / macOS
```bash
make
./bin/c_crypto
make test
```

---

## 📁 Repository Structure

```
c-crypto-intermediate-6227/
├── include/
│   ├── crypto_common.h      # Common definitions, hex helpers, const-time memcmp
│   ├── sha256.h             # SHA-256 declarations
│   ├── hmac_sha256.h        # HMAC-SHA256 declarations
│   ├── aes.h                # AES-128 ECB & CBC declarations
│   ├── chacha20.h           # ChaCha20 declarations
│   ├── diffie_hellman.h     # DHKE simulation
│   ├── rsa_demo.h           # RSA keygen & crypto
│   ├── base64.h             # Base64 encoder/decoder
│   ├── crypto_quiz.h        # Interactive quiz
│   └── crypto_cli.h         # Terminal CLI dashboard
├── src/
│   ├── main.c               # Entry point
│   ├── crypto_common.c
│   ├── sha256.c
│   ├── hmac_sha256.c
│   ├── aes.c
│   ├── chacha20.c
│   ├── diffie_hellman.c
│   ├── rsa_demo.c
│   ├── base64.c
│   ├── crypto_quiz.c
│   └── crypto_cli.c
├── tests/
│   └── test_crypto_suite.c  # NIST & RFC verified unit test suite
├── build.bat                # Windows build script
├── Makefile                 # Unix build Makefile
├── .gitignore
├── LICENSE
└── README.md
```
