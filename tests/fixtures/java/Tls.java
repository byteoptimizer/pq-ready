import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;

class Tls {
    void configure(SSLSocket s, SSLParameters p) {
        s.setEnabledProtocols(new String[] {"TLSv1.2"}); // pq-expect: java.tls-protocols=high
        s.setEnabledProtocols(new String[] {"TLSv1.3", "TLSv1.2"});
        p.setNamedGroups(new String[] {"x25519", "secp256r1"}); // pq-expect: java.named-groups=high
        System.setProperty("jdk.tls.namedGroups", "X25519MLKEM768,x25519"); // pq-expect: any.pq-present=info
    }
}
