package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
)

func sign(k *ecdsa.PrivateKey, e ed25519.PrivateKey, r *rsa.PrivateKey, h []byte) {
	a, _ := ecdsa.SignASN1(rand.Reader, k, h)                  // pq-expect: go.ecdsa=medium
	b := ed25519.Sign(e, h)                                    // pq-expect: go.ed25519=medium
	c, _ := rsa.SignPSS(rand.Reader, r, crypto.SHA256, h, nil) // pq-expect: go.rsa-sign=medium
	_, _, _ = a, b, c
}
