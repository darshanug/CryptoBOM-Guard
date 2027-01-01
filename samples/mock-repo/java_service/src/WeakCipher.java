// INTENTIONAL WEAK CRYPTO (test fixture)
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import javax.crypto.Cipher;

public class WeakCipher {
    public static Cipher desCipher() throws Exception {
        return Cipher.getInstance("DES");
    }

    public static KeyPair rsa1024KeyPair() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(1024);
        return generator.generateKeyPair();
    }
}
