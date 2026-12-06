module example.test/debug

go 1.25

// pq-expect-next: go.godebug-off=high
godebug tlsmlkem=0

// pq-expect-next: go.godebug-off=high
godebug (
	default=go1.23
)

godebug x509negativeserial=1
