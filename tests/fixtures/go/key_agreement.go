package main

import (
	"crypto/ecdh"
	"crypto/rand"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/nacl/box"
)

func agree() {
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader) // pq-expect: go.ecdh=high
	p256, _ := ecdh.P256().GenerateKey(rand.Reader)   // pq-expect: go.ecdh=high
	out, _ := curve25519.X25519(scalar, point)        // pq-expect: go.x25519=high
	sealed := box.Seal(nil, msg, &nonce, peer, mine)  // pq-expect: go.nacl-box=high
	_, _, _, _ = priv, p256, out, sealed
}
