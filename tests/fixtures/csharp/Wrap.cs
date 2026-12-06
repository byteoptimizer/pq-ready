using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;

class Wrap
{
    const string Path = @"C:\keys\";
    byte[] Run(byte[] data)
    {
        using var rsa = RSA.Create(3072);
        var wrapped = rsa.Encrypt(data, RSAEncryptionPadding.OaepSHA256); // pq-expect: cs.rsa-encrypt=high
        using var ecdh = ECDiffieHellman.Create(); // pq-expect: cs.ecdh=high
        using var ecdsa = ECDsa.Create(); // pq-expect: cs.ecdsa=medium
        using var tdes = TripleDES.Create(); // pq-expect: cs.legacy-cipher=low
        var opts = new SslServerAuthenticationOptions { EnabledSslProtocols = SslProtocols.Tls12 }; // pq-expect: cs.tls-max12=high
        var ok = new SslServerAuthenticationOptions { EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13 };
        ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
        using var kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768); // pq-expect: any.pq-present=info
        return wrapped;
    }
}
