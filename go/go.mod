module github.com/IncubXperts/certhalo-agents/go

go 1.27

// The agent checks old internal servers too, so keep two Go 1.23 defaults that newer Go
// releases changed: accept RSA keys under 1024 bits (changed in Go 1.24) and SHA-1
// handshake signatures in TLS 1.2 (changed in Go 1.25). We report weak keys, not refuse them.
godebug (
	rsa1024min=0
	tlssha1=1
)
