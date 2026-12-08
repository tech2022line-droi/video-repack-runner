"""Offline regression checks for the retry packager. No cloud, secrets, or real media."""
import os
import sys
import tempfile
import unittest
from fractions import Fraction
from pathlib import Path
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from package_abr import output_rate, encrypt_segment, verify_encrypted_segment


class RetryChecks(unittest.TestCase):
    def test_rate(self):
        self.assertEqual(output_rate({'avg_frame_rate':'30000/1001','r_frame_rate':'30000/1001'}), Fraction(30000,1001))
        self.assertEqual(output_rate({'avg_frame_rate':'247/10','r_frame_rate':'50/1'}), 25)
        with self.assertRaises(ValueError):
            output_rate({'avg_frame_rate':'0/1','r_frame_rate':'30/1'})

    def test_exact_encryption_and_false_positive(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td); src = p/'clear'; dst = p/'enc'
            key, iv = os.urandom(16), os.urandom(16)
            # Construct a valid CBC ciphertext containing both of the former heuristic's
            # sync bytes. It must pass actual decryption rather than fail by chance.
            ct = bytearray(os.urandom(192)); ct[0] = ct[188] = 0x47
            dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
            src.write_bytes(dec.update(bytes(ct)) + dec.finalize())
            encrypt_segment(key, iv, src, dst)
            original = dst.read_bytes()
            self.assertEqual(original[0], 0x47)
            self.assertEqual(original[188], 0x47)
            verify_encrypted_segment(key, iv, src, dst)
            for bad in (bytes([original[0]^1])+original[1:], src.read_bytes(), original[:-1]):
                dst.write_bytes(bad)
                with self.assertRaises(ValueError):
                    verify_encrypted_segment(key, iv, src, dst)
            dst.write_bytes(original)
            for badkey, badiv in ((bytes([key[0]^1])+key[1:], iv), (key, bytes([iv[0]^1])+iv[1:])):
                with self.assertRaises(ValueError):
                    verify_encrypted_segment(badkey, badiv, src, dst)


if __name__ == '__main__':
    unittest.main()
