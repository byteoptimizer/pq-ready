package util

import "strings"

// rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, k, nil) in a comment.
type rsa struct{}

func (r rsa) EncryptOAEP() {}

func f() string {
	var x rsa
	x.EncryptOAEP()
	/* ecdh.X25519() inside a block comment */
	return strings.ToUpper("rsa.EncryptOAEP(") + `ecdsa.Sign(` 
}
