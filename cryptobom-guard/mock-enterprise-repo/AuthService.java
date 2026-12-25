import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import java.security.KeyPairGenerator;

/**
 * Legacy authentication service containing weak cipher and key-size references.
 */
public class AuthService {

    private static final String TOKEN_SIGNING_ALG = "RSA-2048";

    public byte[] encryptLegacySession(byte[] sessionData, SecretKey key) throws Exception {
        Cipher cipher = Cipher.getInstance("DES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(sessionData);
    }

    public KeyPairGenerator initRsaGenerator() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048); // RSA-2048 baseline
        return kpg;
    }

    public String getSigningAlgorithm() {
        return TOKEN_SIGNING_ALG;
    }
}

