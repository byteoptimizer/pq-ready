import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import java.security.KeyPairGenerator;
import java.security.Signature;

/**
 * Javadoc mentioning Cipher.getInstance("RSA") is not code.
 */
public class Wrap {
    private static final String NOTE = "uses RSA";

    void run() throws Exception {
        // The ECB in this transformation is the JDK's name for "no mode" with RSA; it is not a legacy cipher.
        Cipher rsa = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"); // pq-expect: java.rsa-cipher=high
        KeyAgreement ka = KeyAgreement.getInstance("ECDH"); // pq-expect: java.key-agreement=high
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");
        Signature sig = Signature.getInstance("SHA256withECDSA"); // pq-expect: java.signature=medium
        Cipher aes = Cipher.getInstance("AES"); // pq-expect: java.legacy-cipher=low
        Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding");
        Cipher tdes = Cipher.getInstance("DESede/CBC/PKCS5Padding"); // pq-expect: java.legacy-cipher=low
    }
}
