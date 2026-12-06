# OpenSSL::PKey::RSA.new(2048) in a comment
class Box
  def public_encrypt(x) = x
end
Box.new.public_encrypt("no OpenSSL RSA in this file")
