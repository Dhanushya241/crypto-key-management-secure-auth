# Cryptography, key management, and secure authentication

Small, reviewable examples of authenticated encryption, public-key signatures, HMACs, and password hashing in Python and Node.js. The code is intentionally explicit about input/output encodings and rejects tampered ciphertexts, signatures, and MACs.

This repository is educational utility code. Production systems should prefer a maintained platform KMS, secret manager, and security-reviewed library integration.

## Included primitives

| Capability | Python | Node.js |
|---|---|---|
| AES-256-GCM with random 96-bit IV | `cryptography` | built-in `node:crypto` |
| RSA-2048 signing and verification | `cryptography` | built-in `node:crypto` |
| HMAC-SHA-256 | `hmac` / `hashlib` | built-in `node:crypto` |
| bcrypt password hashing | `bcrypt` | `bcryptjs` |

## Quick start

### Python

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
python -m unittest discover -s tests -v
python python_crypto/demo.py
```

### Node.js

```bash
npm install
npm test
node node_crypto/demo.js
```

The demos print generated values and are safe to run locally. They do not use a hard-coded production key or password.

## Security notes

- AES-GCM provides confidentiality and integrity. Never reuse an IV with the same key. The helpers generate a fresh 12-byte IV for each encryption and authenticate optional additional data.
- RSA signing uses RSA-PSS with SHA-256 and a 32-byte salt. Verification is fail-closed and does not reveal which part of a signed message failed.
- HMAC comparison uses a constant-time comparison function. Store and compare MAC keys as secrets, not as passwords.
- Passwords use bcrypt with a configurable work factor. Password hashes are safe to store, but the plaintext password must never be logged or persisted.
- Examples return transport-safe base64. Decode only at the trust boundary and validate lengths before decrypting.

See [`SECURITY.md`](SECURITY.md) for key storage, rotation, incident response, and deployment guidance.

## Comprehensive VAPT capstone

This repository also contains the executive-ready **[VAPT report](VAPT_REPORT.pdf)** and its **[Markdown source](VAPT_REPORT.md)**. The assessment synthesizes authorized loopback network reconnaissance, service exposure review, controlled TShark/Wireshark packet capture, CVSS 3.1 scoring, OWASP mapping, remediation timelines, developer/sysadmin patch guidance, and retest criteria.

The reproducible raw outputs, rendered evidence figures, and controlled synthetic-credential PCAP are included in the repository root alongside the report. The target boundary was `127.0.0.1`; no external systems were scanned, and the captured credential was synthetic.
