"""Run with:  python -m unittest test_scanner -v"""
import unittest
from ts_scanner import scan_path


class TestSamples(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scanned, cls.findings = scan_path("samples")
        cls.found = {(f["file"], f["algorithm"], f["key_size"]) for f in cls.findings}

    def test_scans_all_four_files(self):
        self.assertEqual(self.scanned, 4)

    def check(self, file, algorithm, bits=None):
        self.assertIn((file, algorithm, bits), self.found)

    def test_python(self):
        for algo in ["MD5", "SHA-1", "DES", "AES-ECB", "ECC", "TLS<1.2 / SSLv3"]:
            self.check("sample.py", algo)
        self.check("sample.py", "RSA", 1024)
        self.check("sample.py", "RSA", 2048)

    def test_java(self):
        for algo in ["DES", "3DES", "AES-ECB", "MD5", "SHA-1", "RSA", "ECC", "TLS<1.2 / SSLv3"]:
            self.check("Sample.java", algo)
        self.check("Sample.java", "Asymmetric key size", 1024)

    def test_go(self):
        for algo in ["MD5", "SHA-1", "DES", "ECC"]:
            self.check("sample.go", algo)
        self.check("sample.go", "RSA", 1024)

    def test_cpp(self):
        for algo in ["MD5", "DES", "AES-ECB", "SHA-1"]:
            self.check("sample.cpp", algo)
        self.check("sample.cpp", "RSA", 1024)

    def test_no_duplicates(self):
        keys = [(f["file"], f["line"], f["rule_id"]) for f in self.findings]
        self.assertEqual(len(keys), len(set(keys)))


if __name__ == "__main__":
    unittest.main()
