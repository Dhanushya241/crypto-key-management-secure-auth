import os
from python_crypto.crypto_utils import *
key=os.urandom(32); envelope=aes256gcm_encrypt(key,b"secret payload",b"record:v1")
print("AES-GCM round trip:", aes256gcm_decrypt(key,envelope))
private, public=generate_rsa_key_pair(); sig=rsa_sign(private,b"signed message")
print("RSA-PSS verified:", rsa_verify(public,b"signed message",sig))
mac=hmac_sha256(os.urandom(32),b"message"); print("HMAC length:",len(mac),"hex chars")
password_hash=hash_password("correct horse battery staple"); print("bcrypt verified:",verify_password("correct horse battery staple",password_hash))
