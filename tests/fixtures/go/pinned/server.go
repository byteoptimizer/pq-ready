package main

import "crypto/tls"

func config() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS12, // pq-expect: go.tls-max12=high
		CurvePreferences: []tls.CurveID{ // pq-expect: go.tls-curves-pin=high
			tls.X25519,
			tls.CurveP256,
		},
	}
}
