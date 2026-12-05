module ssh-pqc-demo

go 1.26.0

require golang.org/x/crypto v0.57.0

require (
	github.com/cloudflare/circl v1.6.5 // indirect
	github.com/shurlinet/go-hqc v0.1.1 // indirect
	golang.org/x/sys v0.48.0 // indirect
)

replace golang.org/x/crypto => ../x-crypto
