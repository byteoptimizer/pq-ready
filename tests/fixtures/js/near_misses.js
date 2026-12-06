// crypto.publicEncrypt(key, data) in a comment; no crypto import in this file.
/* createECDH('prime256v1') in a block comment */
function publicEncrypt(x) { return x; }
const config = { name: 'ECDH', label: 'no WebCrypto in this file' };
const text = `template with // and createECDH( inside`;
const s = "RS256 is a JWT algorithm name, but this file has no JWT library";
publicEncrypt(config);
const regex = /https?:\/\//;
module.exports = { publicEncrypt, text, s, regex };
