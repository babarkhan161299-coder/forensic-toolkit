import hashlib
import os
import tempfile
import unittest

from dftk import hashing


class HashingTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.a = os.path.join(self.dir.name, "a.bin")
        self.b = os.path.join(self.dir.name, "b.bin")
        data = os.urandom(3 * 1024 * 1024 + 17)  # not a multiple of the chunk size
        for p in (self.a, self.b):
            with open(p, "wb") as f:
                f.write(data)
        self.data = data

    def tearDown(self):
        self.dir.cleanup()

    def test_known_hashes(self):
        r = hashing.hash_file(self.a)
        self.assertEqual(r["sha256"], hashlib.sha256(self.data).hexdigest())
        self.assertEqual(r["md5"], hashlib.md5(self.data).hexdigest())
        self.assertEqual(r["size"], len(self.data))

    def test_compare_identical_and_modified(self):
        self.assertTrue(hashing.compare_files(self.a, self.b)[0])
        with open(self.b, "r+b") as f:  # flip one bit
            f.seek(1000)
            byte = f.read(1)
            f.seek(1000)
            f.write(bytes([byte[0] ^ 1]))
        self.assertFalse(hashing.compare_files(self.a, self.b)[0])

    def test_verify(self):
        good = hashlib.sha256(self.data).hexdigest()
        self.assertTrue(hashing.verify_file(self.a, good.upper())[0])
        self.assertFalse(hashing.verify_file(self.a, "0" * 64)[0])


if __name__ == "__main__":
    unittest.main()
