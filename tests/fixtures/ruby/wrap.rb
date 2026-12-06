require "openssl"

key = OpenSSL::PKey::RSA.new(3072)
wrapped = key.public_encrypt(data, OpenSSL::PKey::RSA::PKCS1_OAEP_PADDING) # pq-expect: rb.rsa-encrypt=high
ec = OpenSSL::PKey::EC.generate("prime256v1") # pq-expect: rb.ec-key=medium
old = OpenSSL::Cipher.new("des-ede3-cbc") # pq-expect: rb.legacy-cipher=low
good = OpenSSL::Cipher.new("aes-256-gcm")
ctx = OpenSSL::SSL::SSLContext.new
ctx.max_version = OpenSSL::SSL::TLS1_2_VERSION # pq-expect: rb.tls-max12=high
label = "#{key.class} is not a comment"
=begin
key.public_encrypt(data) inside =begin and =end is a comment
=end
