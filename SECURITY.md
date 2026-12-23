# Security and key-management guidance

## Secret storage

Keep encryption keys, signing private keys, HMAC keys, database credentials, and pepper values in a managed secret store or KMS. Use workload identity or short-lived access tokens to retrieve them. Do not commit secrets, place them in source code, pass them in command-line arguments, or write them to ordinary application logs.

Use separate keys for separate purposes. An AES data-encryption key should not also be used for HMAC, signing, or password hashing. Record a non-secret key identifier and algorithm version with each ciphertext or signature so rotation can be introduced without guessing.

For RSA private keys, restrict file permissions to the service account, encrypt the key at rest with a KMS-wrapped key, and keep the passphrase outside the repository. Public keys may be distributed through an authenticated trust channel, but key fingerprints should be reviewed before use.

## Rotation

Rotate keys on a schedule based on data lifetime, exposure risk, and organizational policy. Rotate immediately after suspected disclosure, unauthorized access, or a backup leak. Use versioned key IDs and support decrypt-with-old/encrypt-with-current during a bounded migration window. Re-encrypt stored data in the background, then retire the old key only after all old ciphertext is gone or a documented retention exception exists.

Rotate signing keys with an overlap period: publish the new public key, accept both versions for verification during migration, then stop issuing signatures with the old key. Passwords are rotated through reauthentication and rehash-on-login rather than by decrypting stored hashes. Increase bcrypt cost for new or successfully verified passwords as hardware changes.

## Operational controls

1. Use TLS for key and secret retrieval.
2. Apply least-privilege access to the KMS and audit every read, unwrap, sign, and decrypt operation.
3. Separate development, test, and production keys and accounts.
4. Back up key-encryption material with a tested recovery procedure and split administrative duties.
5. Monitor unusual decrypt/sign volume and alert on access from unexpected workloads.
6. Never silently downgrade from AES-GCM, RSA-PSS, HMAC-SHA-256, or bcrypt to an unauthenticated or obsolete primitive.
7. Treat a failed authentication tag, MAC, or signature as untrusted input and avoid detailed error differences.

## Algorithm choices

AES-256-GCM is an authenticated encryption mode. A unique random 96-bit IV is generated for every encryption. RSA-2048 is included to demonstrate RSA-PSS signatures; new long-lived deployments should review current organizational guidance on RSA-3072 or modern elliptic-curve signatures. bcrypt is intended for passwords, not for general-purpose key derivation or data encryption.
