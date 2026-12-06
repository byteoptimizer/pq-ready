package main

import "crypto/tls"

// The group list spans several lines and includes the hybrid, so it is fine.
func config() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768, // pq-expect: any.pq-present=info
			tls.X25519,
		},
	}
}
