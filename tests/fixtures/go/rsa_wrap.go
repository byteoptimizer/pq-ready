package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
)

func wrap(pub *rsa.PublicKey, k []byte) ([]byte, error) {
	return rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, k, nil) // pq-expect: go.rsa-encrypt=high
}

func newKey() (*rsa.PrivateKey, error) {
	// Not reported separately: this file already shows RSA used for encryption.
	return rsa.GenerateKey(rand.Reader, 3072)
}
