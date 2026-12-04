module ssh-pqc-demo

go 1.26.0

require golang.org/x/crypto v0.57.0

require (
	github.com/open-quantum-safe/liboqs-go v0.16.0 // indirect
	golang.org/x/sys v0.48.0 // indirect
)

replace golang.org/x/crypto => ../x-crypto
