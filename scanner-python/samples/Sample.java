import javax.crypto.Cipher;
import java.security.MessageDigest;
import java.security.KeyPairGenerator;
import javax.net.ssl.SSLContext;

public class Sample {
    void run() throws Exception {
        Cipher des = Cipher.getInstance("DES/ECB/PKCS5Padding");
        Cipher tdes = Cipher.getInstance("DESede/CBC/PKCS5Padding");
        Cipher aes = Cipher.getInstance("AES/ECB/PKCS5Padding");
        MessageDigest md5 = MessageDigest.getInstance("MD5");
        MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(1024);
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");
        SSLContext ctx = SSLContext.getInstance("TLSv1");
    }
}
