import java.security.MessageDigest;
import java.security.KeyPairGenerator;
import javax.crypto.Cipher;

class AuditJava {
    void test() throws Exception {
        MessageDigest.getInstance("MD5");
        MessageDigest.getInstance("SHA-1");
        MessageDigest.getInstance("SHA-256");
        MessageDigest.getInstance("SHA-512");

        Cipher.getInstance("DES");
        Cipher.getInstance("AES/ECB/PKCS5Padding");
        Cipher.getInstance("AES/GCM/NoPadding");
        Cipher.getInstance("AES/CBC/PKCS5Padding");

        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(1024);
        rsa.initialize(2048);
        rsa.initialize(4096);

        String algorithm = "DES";
        Cipher.getInstance(algorithm);

        // MessageDigest.getInstance("MD5");

        System.out.println("MD5");

        Fake.getInstance("DES");
        Fake.initialize(1024);
    }
}

class Fake {
    static void getInstance(String value) {}
    static void initialize(int value) {}
}
