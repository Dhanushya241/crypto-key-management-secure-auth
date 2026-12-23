import os, unittest
from python_crypto.crypto_utils import *
class CryptoTests(unittest.TestCase):
    def test_aes_round_trip_and_tamper_detection(self):
        key=os.urandom(32); env=aes256gcm_encrypt(key,b"hello",b"context")
        self.assertEqual(aes256gcm_decrypt(key,env),b"hello")
        self.assertNotEqual(env["iv"],aes256gcm_encrypt(key,b"hello",b"context")["iv"])
        env["ciphertext"] = env["ciphertext"][:-2] + ("AA" if env["ciphertext"][-2:] != "AA" else "BB")
        with self.assertRaises(Exception): aes256gcm_decrypt(key,env)
    def test_rsa_signature(self):
        private, public=generate_rsa_key_pair(); sig=rsa_sign(private,b"msg")
        self.assertTrue(rsa_verify(public,b"msg",sig)); self.assertFalse(rsa_verify(public,b"tampered",sig))
    def test_hmac_constant_time_api(self):
        k=os.urandom(32); tag=hmac_sha256(k,b"msg")
        self.assertTrue(verify_hmac(k,b"msg",tag)); self.assertFalse(verify_hmac(k,b"msg2",tag))
    def test_bcrypt(self):
        h=hash_password("password",10); self.assertTrue(verify_password("password",h)); self.assertFalse(verify_password("wrong",h))
if __name__=="__main__": unittest.main()
