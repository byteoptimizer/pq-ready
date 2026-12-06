import java.security.KeyPairGenerator
import java.security.Signature
import javax.net.ssl.SSLSocket

fun keys(s: SSLSocket) {
    val kx = KeyPairGenerator.getInstance("X25519") // pq-expect: java.keygen=high
    val sig = Signature.getInstance("Ed25519") // pq-expect: java.signature=medium
    s.setEnabledProtocols(arrayOf("TLSv1.2")) // pq-expect: java.tls-protocols=high
    s.setEnabledProtocols(arrayOf("TLSv1.3"))
    val raw = """KeyAgreement.getInstance("DH")"""
}
