package main

import (
	"crypto/des"
	"crypto/rc4"
)

func legacy(k []byte) {
	b, _ := des.NewTripleDESCipher(k) // pq-expect: go.des=low
	s, _ := rc4.NewCipher(k)          // pq-expect: go.rc4=low
	_, _ = b, s
}
