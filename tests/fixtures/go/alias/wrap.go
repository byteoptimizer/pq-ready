package main

import (
	"crypto/rand"
	crsa "crypto/rsa"
)

func wrap(pub *crsa.PublicKey, k []byte) ([]byte, error) {
	return crsa.EncryptPKCS1v15(rand.Reader, pub, k) // pq-expect: go.rsa-encrypt=high
}
