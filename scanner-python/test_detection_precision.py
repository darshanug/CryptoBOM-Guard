import unittest

from ts_scanner import scan_source


class TestDetectionPrecision(unittest.TestCase):

    def algorithms(self, source, language):
        return [
            finding["algorithm"]
            for finding in scan_source(source, language, "audit")
            if finding["category"] != "library-import"
        ]

    def test_python_string_not_crypto_call(self):
        source = 'print("hashlib.md5(data)")'
        self.assertEqual(self.algorithms(source, "python"), [])

    def test_python_real_call(self):
        source = 'hashlib.md5(data)'
        self.assertEqual(self.algorithms(source, "python"), ["MD5"])

    def test_python_nested_real_call(self):
        source = 'print(hashlib.md5(data))'
        self.assertEqual(self.algorithms(source, "python"), ["MD5"])

    def test_go_string_not_crypto_call(self):
        source = 'package main\nfunc main() { fmt.Println("md5.Sum(data)") }'
        self.assertEqual(self.algorithms(source, "go"), [])

    def test_go_real_call(self):
        source = 'package main\nfunc main() { md5.Sum(data) }'
        self.assertEqual(self.algorithms(source, "go"), ["MD5"])

    def test_cpp_string_not_crypto_call(self):
        source = 'void test() { printf("EVP_md5()"); }'
        self.assertEqual(self.algorithms(source, "cpp"), [])

    def test_cpp_real_call(self):
        source = 'void test() { EVP_md5(); }'
        self.assertEqual(self.algorithms(source, "cpp"), ["MD5"])

    def test_java_unrelated_get_instance(self):
        source = 'class Test { void run() { Fake.getInstance("DES"); }}'
        self.assertEqual(self.algorithms(source, "java"), [])

    def test_java_real_cipher(self):
        source = 'class Test { void run() { Cipher.getInstance("DES"); }}'
        self.assertIn("DES", self.algorithms(source, "java"))

    def test_java_unrelated_key_size(self):
        source = 'class Test { void run() { Fake.initialize(1024); }}'
        self.assertEqual(self.algorithms(source, "java"), [])

    def test_java_real_rsa_key_size(self):
        source = """
        import java.security.KeyPairGenerator;
        class Test {
            void run() {
                KeyPairGenerator rsa =
                    KeyPairGenerator.getInstance("RSA");
                rsa.initialize(1024);
            }
        }
        """
        result = self.algorithms(source, "java")
        self.assertIn("RSA", result)
        self.assertIn("Asymmetric key size", result)

    def test_java_ec_not_weak_rsa_key_size(self):
        source = """
        class Test {
            void run() {
                KeyPairGenerator ec =
                    KeyPairGenerator.getInstance("EC");
                ec.initialize(256);
            }
        }
        """
        self.assertNotIn(
            "Asymmetric key size",
            self.algorithms(source, "java")
        )

    def test_python_tls_configuration(self):
        source = 'ssl.SSLContext(ssl.PROTOCOL_TLSv1)'
        self.assertIn(
            "TLS<1.2 / SSLv3",
            self.algorithms(source, "python")
        )

    def test_python_tls_string_ignored(self):
        source = 'print("ssl.PROTOCOL_TLSv1")'
        self.assertEqual(self.algorithms(source, "python"), [])

    def test_python_aes_ecb(self):
        source = 'AES.new(key, AES.MODE_ECB)'
        self.assertIn("AES-ECB", self.algorithms(source, "python"))

    def test_python_aes_ecb_string_ignored(self):
        source = 'AES.new(key, "MODE_ECB")'
        self.assertNotIn(
            "AES-ECB",
            self.algorithms(source, "python")
        )

    def test_python_import_aliases_and_variable_resolution(self):
        source = (
            "import hashlib as h\n"
            "from hashlib import md5 as digest, sha1 as s1\n"
            "h.md5(b'a')\n"
            "digest(b'b')\n"
            "s1(b'c')\n"
            "alg = 'md5'\n"
            "h.new(alg)\n"
        )
        self.assertEqual(
            self.algorithms(source, "python"),
            ["MD5", "MD5", "SHA-1", "MD5"],
        )

    def test_python_inventory_hashes_aes_x25519_and_mlkem(self):
        source = (
            "import hashlib\n"
            "from Crypto.Cipher import AES\n"
            "from cryptography.hazmat.primitives.asymmetric import x25519\n"
            "import oqs\n"
            "hashlib.sha256(b'a')\n"
            "hashlib.sha512(b'b')\n"
            "AES.new(b'1234567890123456', AES.MODE_GCM)\n"
            "AES.new(b'12345678901234567890123456789012', AES.MODE_CBC)\n"
            "x25519.X25519PrivateKey.generate()\n"
            "oqs.KeyEncapsulation('ML-KEM-768')\n"
        )
        findings = [
            (f["algorithm"], f["key_size"])
            for f in scan_source(source, "python", "audit.py")
            if f["category"] != "library-import"
        ]
        self.assertEqual(
            findings,
            [
                ("SHA-256", None),
                ("SHA-512", None),
                ("AES-GCM", 128),
                ("AES-CBC", 256),
                ("X25519", None),
                ("ML-KEM-768", None),
            ],
        )

    def test_java_variable_resolution_and_inventory(self):
        source = """
        import java.security.MessageDigest;
        import javax.crypto.Cipher;
        class Test {
            void run() throws Exception {
                MessageDigest.getInstance("SHA-256");
                MessageDigest.getInstance("SHA-512");
                Cipher.getInstance("AES/GCM/NoPadding");
                Cipher.getInstance("AES/CBC/PKCS5Padding");
                String alg = "DES";
                Cipher.getInstance(alg);
                Fake.getInstance("SHA-256");
            }
        }
        """
        self.assertEqual(
            self.algorithms(source, "java"),
            ["SHA-256", "SHA-512", "AES-GCM", "AES-CBC", "DES"],
        )

    def test_java_variable_rsa_key_size_association(self):
        source = """
        import java.security.KeyPairGenerator;
        class Test {
            void run() throws Exception {
                String algo = "RSA";
                KeyPairGenerator kpg = KeyPairGenerator.getInstance(algo);
                kpg.initialize(1024);
                kpg.initialize(2048);
                kpg.initialize(4096);
            }
        }
        """
        findings = [
            (f["algorithm"], f["key_size"], f["category"], f["severity"])
            for f in scan_source(source, "java", "Test.java")
            if f["category"] != "library-import"
        ]
        self.assertEqual(
            findings,
            [
                ("RSA", None, "quantum-vulnerable", "medium"),
                ("Asymmetric key size", 1024, "weak-config", "high"),
                ("RSA", 2048, "quantum-vulnerable", "medium"),
                ("RSA", 4096, "quantum-vulnerable", "medium"),
            ],
        )

    def test_python_alias_shadowing_and_reassignment(self):
        source = (
            "import hashlib as h\n"
            "def f(h):\n"
            "    h.md5(b'shadowed')\n"
            "def g():\n"
            "    alg = 'md5'\n"
            "    h.new(alg)\n"
            "    alg = 'sha256'\n"
            "    h.new(alg)\n"
            "    alg = dynamic_value()\n"
            "    h.new(alg)\n"
        )
        self.assertEqual(
            self.algorithms(source, "python"),
            ["MD5", "SHA-256"],
        )

    def test_java_variable_reassignment_invalidation(self):
        source = """
        import javax.crypto.Cipher;
        class Test {
            void run(String unknownInput) throws Exception {
                String alg = "DES";
                Cipher.getInstance(alg);
                alg = unknownInput;
                Cipher.getInstance(alg);
                alg = "AES/GCM/NoPadding";
                Cipher.getInstance(alg);
            }
        }
        """
        self.assertEqual(
            self.algorithms(source, "java"),
            ["DES", "AES-GCM"],
        )

    def test_go_alias_shadowing_and_aes_scope_isolation(self):
        source = """
        package main
        import (
            legacy "crypto/md5"
            "crypto/aes"
            "crypto/cipher"
        )
        func shadowed(legacy customType) {
            legacy.Sum([]byte("not-md5"))
        }
        func first() {
            b, _ := aes.NewCipher(make([]byte, 16))
            cipher.NewGCM(b)
        }
        func second(b cipher.Block) {
            cipher.NewGCM(b)
        }
        """
        findings = [
            (f["algorithm"], f["key_size"])
            for f in scan_source(source, "go", "scope.go")
            if f["category"] != "library-import"
        ]
        self.assertEqual(
            findings,
            [
                ("AES", 128),
                ("AES-GCM", 128),
                ("AES-GCM", None),
            ],
        )

    def test_go_import_alias_inventory_x25519_and_mlkem(self):
        source = """
        package main
        import (
            legacy "crypto/md5"
            "crypto/sha256"
            "crypto/sha512"
            "crypto/aes"
            "crypto/cipher"
            "crypto/ecdh"
            "crypto/mlkem"
            "crypto/rand"
        )
        func main() {
            legacy.Sum([]byte("a"))
            sha256.Sum256([]byte("a"))
            sha512.Sum512([]byte("a"))
            a128, _ := aes.NewCipher(make([]byte, 16))
            a256, _ := aes.NewCipher(make([]byte, 32))
            cipher.NewGCM(a128)
            cipher.NewGCM(a256)
            ecdh.X25519().GenerateKey(rand.Reader)
            mlkem.GenerateKey768()
        }
        """
        findings = [
            (f["algorithm"], f["key_size"])
            for f in scan_source(source, "go", "audit.go")
            if f["category"] != "library-import"
        ]
        self.assertEqual(
            findings,
            [
                ("MD5", None),
                ("SHA-256", None),
                ("SHA-512", None),
                ("AES", 128),
                ("AES", 256),
                ("AES-GCM", 128),
                ("AES-GCM", 256),
                ("X25519", None),
                ("ML-KEM-768", None),
            ],
        )

    def test_cpp_inventory_x25519_and_mlkem(self):
        source = """
        void run() {
            EVP_sha256();
            EVP_sha512();
            EVP_aes_128_gcm();
            EVP_aes_256_gcm();
            EVP_aes_256_cbc();
            EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr);
            EVP_PKEY_CTX_new_from_name(nullptr, "ML-KEM-768", nullptr);
            TLS_method();
            printf("EVP_sha256()");
        }
        """
        findings = [
            (f["algorithm"], f["key_size"])
            for f in scan_source(source, "cpp", "audit.cpp")
            if f["category"] != "library-import"
        ]
        self.assertEqual(
            findings,
            [
                ("SHA-256", None),
                ("SHA-512", None),
                ("AES-GCM", 128),
                ("AES-GCM", 256),
                ("AES-CBC", 256),
                ("X25519", None),
                ("ML-KEM-768", None),
            ],
        )

    def test_python_cryptography_arc4(self):
        source = (
            "from cryptography.hazmat.decrepit.ciphers import algorithms\n"
            "from cryptography.hazmat.primitives.ciphers import Cipher\n"
            "Cipher(algorithms.ARC4(key), mode=None)\n"
        )
        self.assertEqual(self.algorithms(source, "python"), ["RC4"])

    def test_go_tls_config_min_version_tls10(self):
        source = (
            "package main\n"
            "import \"crypto/tls\"\n"
            "func f() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS10} }\n"
            "func ok() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS12} }\n"
        )
        self.assertEqual(self.algorithms(source, "go"), ["TLS<1.2 / SSLv3"])


if __name__ == "__main__":
    unittest.main()
