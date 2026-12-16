# POL-07: Approved cryptography and password storage

Policy ID: POL-07
Severity: high

## Policy
Only approved algorithms and libraries are used for hashing, encryption, signing and randomness.

## Requirements
- Passwords: argon2id, bcrypt or scrypt with a per-user salt. Never MD5, SHA-1 or a single round of SHA-2.
- Encryption: AES-GCM or ChaCha20-Poly1305 via a vetted library; never ECB mode, static or reused IVs/nonces, or home-made ciphers.
- Signatures/keys: RSA >= 3072 bits, ECDSA P-256 or Ed25519.
- Security tokens and IDs come from `secrets` / `os.urandom`, never `random`.

## Violations (what reviewers and the checker flag)
- `hashlib.md5(password)`, `hashlib.sha1(...)` for passwords or integrity of untrusted data.
- `AES.new(key, AES.MODE_ECB)` or a constant IV.
- `random.random()` / `random.choice` for tokens, OTPs or reset links.

## Compliant pattern
Uses argon2/bcrypt/passlib for passwords, `cryptography` AEAD primitives, and the `secrets` module.

## How to report
Cite this policy as POL-07. Report a violation only when the code shown does something these requirements forbid, or clearly omits something they require for the data or operation it handles.
