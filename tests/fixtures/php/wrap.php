<?php
use Firebase\JWT\JWT;

#[Attribute]
class Wrap
{
    public function run($data, $pub)
    {
        $key = openssl_pkey_new(['private_key_bits' => 3072]);
        openssl_public_encrypt($data, $out, $pub, OPENSSL_PKCS1_OAEP_PADDING); // pq-expect: php.rsa-encrypt=high
        $box = sodium_crypto_box($msg, $nonce, $kp); // pq-expect: php.sodium-kx=high
        $sig = sodium_crypto_sign_detached($msg, $sk); // pq-expect: php.sodium-sign=medium
        $old = openssl_encrypt($data, 'des-ede3-cbc', $k, 0, $iv); // pq-expect: php.legacy-cipher=low
        $good = openssl_encrypt($data, 'aes-256-gcm', $k, 0, $iv, $tag);
        $ctx = stream_context_create(['ssl' => ['crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT]]); // pq-expect: php.tls-max12=high
        $jwt = JWT::encode($payload, $privateKey, 'RS256'); // pq-expect: any.jose-sig=medium
        # openssl_public_encrypt($data, $out, $pub) in a hash comment
        return $out;
    }
}
