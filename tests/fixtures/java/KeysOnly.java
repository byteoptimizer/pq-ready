import java.security.KeyPairGenerator;

class KeysOnly {
    Object make() throws Exception {
        return KeyPairGenerator.getInstance("RSA"); // pq-expect: java.keygen=medium
    }

    Object agree() throws Exception {
        return KeyPairGenerator.getInstance("X25519"); // pq-expect: java.keygen=high
    }
}
