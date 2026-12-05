// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"crypto"
	"errors"
	"fmt"
	"io"

	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/mlkem/mlkem1024"
	"github.com/cloudflare/circl/kem/mlkem/mlkem512"
	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	hqc "github.com/shurlinet/go-hqc"
)

// pqKEMDecapsulationKey represents a per-handshake secret decapsulation key.
// Callers must invoke Destroy() via defer to clear sensitive key material.
type pqKEMDecapsulationKey interface {
	Decapsulate(ct []byte) (ss []byte, err error)
	Destroy()
}

// pqKEM abstracts a stateless, goroutine-safe pure-Go KEM primitive.
type pqKEM interface {
	Name() string
	PublicKeySize() int
	CiphertextSize() int
	SharedKeySize() int
	GenerateKeyPair() (pubKey []byte, dk pqKEMDecapsulationKey, err error)
	Encapsulate(pubKey []byte) (ct, ss []byte, err error)
}

type circlMLKEM struct {
	scheme kem.Scheme
}

type circlMLKEMDecapsulationKey struct {
	scheme kem.Scheme
	sk     kem.PrivateKey
}

func newCIRCLMLKEM512() pqKEM {
	return &circlMLKEM{scheme: mlkem512.Scheme()}
}

func newCIRCLMLKEM768() pqKEM {
	return &circlMLKEM{scheme: mlkem768.Scheme()}
}

func newCIRCLMLKEM1024() pqKEM {
	return &circlMLKEM{scheme: mlkem1024.Scheme()}
}

func (k *circlMLKEM) Name() string        { return k.scheme.Name() }
func (k *circlMLKEM) PublicKeySize() int  { return k.scheme.PublicKeySize() }
func (k *circlMLKEM) CiphertextSize() int { return k.scheme.CiphertextSize() }
func (k *circlMLKEM) SharedKeySize() int  { return k.scheme.SharedKeySize() }

func (k *circlMLKEM) GenerateKeyPair() ([]byte, pqKEMDecapsulationKey, error) {
	pk, sk, err := k.scheme.GenerateKeyPair()
	if err != nil {
		return nil, nil, err
	}
	pubKey, err := pk.MarshalBinary()
	if err != nil {
		return nil, nil, err
	}
	return pubKey, &circlMLKEMDecapsulationKey{scheme: k.scheme, sk: sk}, nil
}

func (k *circlMLKEM) Encapsulate(pubKey []byte) ([]byte, []byte, error) {
	if len(pubKey) != k.scheme.PublicKeySize() {
		return nil, nil, fmt.Errorf("invalid %s public key length: got %d, want %d", k.scheme.Name(), len(pubKey), k.scheme.PublicKeySize())
	}
	// circl's UnmarshalBinaryPublicKey calls UnpackMLKEM, which validates both
	// exact length and FIPS 203 §7.2 coefficient normalization (< q = 3329).
	pk, err := k.scheme.UnmarshalBinaryPublicKey(pubKey)
	if err != nil {
		return nil, nil, err
	}
	ct, ss, err := k.scheme.Encapsulate(pk)
	if err != nil {
		return nil, nil, err
	}
	return ct, ss, nil
}

func (k *circlMLKEMDecapsulationKey) Decapsulate(ct []byte) ([]byte, error) {
	if k.sk == nil {
		return nil, errors.New("ssh: ML-KEM decapsulation key has been destroyed")
	}
	if len(ct) != k.scheme.CiphertextSize() {
		return nil, fmt.Errorf("invalid %s ciphertext length: got %d, want %d", k.scheme.Name(), len(ct), k.scheme.CiphertextSize())
	}
	return k.scheme.Decapsulate(k.sk, ct)
}

func (k *circlMLKEMDecapsulationKey) Destroy() {
	k.sk = nil
}

type hqcKEM struct {
	name        string
	pkSize      int
	ctSize      int
	ssSize      int
	generate    func() ([]byte, pqKEMDecapsulationKey, error)
	encapsulate func(pubKey []byte) (ct, ss []byte, err error)
}

func newHQC128() pqKEM {
	return &hqcKEM{
		name:   "HQC-128",
		pkSize: 2241,
		ctSize: 4433,
		ssSize: 32,
		generate: func() ([]byte, pqKEMDecapsulationKey, error) {
			dk, err := hqc.GenerateKey128()
			if err != nil {
				return nil, nil, err
			}
			return dk.EncapsulationKey().Bytes(), dk, nil
		},
		encapsulate: func(pubKey []byte) ([]byte, []byte, error) {
			ek, err := hqc.ParseEncapsulationKey128(pubKey)
			if err != nil {
				return nil, nil, err
			}
			// go-hqc Encapsulate returns (sharedSecret, ciphertext).
			ss, ct := ek.Encapsulate()
			return ct, ss, nil
		},
	}
}

func newHQC192() pqKEM {
	return &hqcKEM{
		name:   "HQC-192",
		pkSize: 4514,
		ctSize: 8978,
		ssSize: 32,
		generate: func() ([]byte, pqKEMDecapsulationKey, error) {
			dk, err := hqc.GenerateKey192()
			if err != nil {
				return nil, nil, err
			}
			return dk.EncapsulationKey().Bytes(), dk, nil
		},
		encapsulate: func(pubKey []byte) ([]byte, []byte, error) {
			ek, err := hqc.ParseEncapsulationKey192(pubKey)
			if err != nil {
				return nil, nil, err
			}
			// go-hqc Encapsulate returns (sharedSecret, ciphertext).
			ss, ct := ek.Encapsulate()
			return ct, ss, nil
		},
	}
}

func newHQC256() pqKEM {
	return &hqcKEM{
		name:   "HQC-256",
		pkSize: 7237,
		ctSize: 14421,
		ssSize: 32,
		generate: func() ([]byte, pqKEMDecapsulationKey, error) {
			dk, err := hqc.GenerateKey256()
			if err != nil {
				return nil, nil, err
			}
			return dk.EncapsulationKey().Bytes(), dk, nil
		},
		encapsulate: func(pubKey []byte) ([]byte, []byte, error) {
			ek, err := hqc.ParseEncapsulationKey256(pubKey)
			if err != nil {
				return nil, nil, err
			}
			// go-hqc Encapsulate returns (sharedSecret, ciphertext).
			ss, ct := ek.Encapsulate()
			return ct, ss, nil
		},
	}
}

func (k *hqcKEM) Name() string        { return k.name }
func (k *hqcKEM) PublicKeySize() int  { return k.pkSize }
func (k *hqcKEM) CiphertextSize() int { return k.ctSize }
func (k *hqcKEM) SharedKeySize() int  { return k.ssSize }

func (k *hqcKEM) GenerateKeyPair() ([]byte, pqKEMDecapsulationKey, error) {
	return k.generate()
}

func (k *hqcKEM) Encapsulate(pubKey []byte) ([]byte, []byte, error) {
	if len(pubKey) != k.pkSize {
		return nil, nil, fmt.Errorf("invalid %s public key length: got %d, want %d", k.name, len(pubKey), k.pkSize)
	}
	return k.encapsulate(pubKey)
}

// pqHybridKex implements a modular post-quantum hybrid key exchange combining N
// KEMs sequentially (e.g., ML-KEM || HQC) using pure-Go primitives.
//
// Configured pqKEM adapters are stateless and safe for concurrent use across
// goroutines; each Client() and Server() call creates ephemeral per-handshake
// key material and zeroes secrets on exit.
type pqHybridKex struct {
	kems     []pqKEM
	hashFunc crypto.Hash
}

// combinePQHybridSecrets hashes the ordered per-KEM shared secrets into a
// single combined secret: Hash(ss_1 || ss_2 || ... || ss_n).
//
// Extensibility note (Issue #5 - Long-lived session rekeying / session resumption):
// Individual KEM shared secrets are intentionally collected in sharedSecrets
// before hashing. If future work (Issue #5) adopts multi-KEX profiles or
// derived key material for long-lived session rekeying or session resumption /
// PSK without requiring a full new KEX, this serves as the neutral extension
// point to retain or expose per-KEM secrets via kexResult without changing the
// wire protocol.
func combinePQHybridSecrets(hashFunc crypto.Hash, sharedSecrets [][]byte) []byte {
	h := hashFunc.New()
	for _, ss := range sharedSecrets {
		h.Write(ss)
	}
	return h.Sum(nil)
}

func (kex *pqHybridKex) Client(c packetConn, _ io.Reader, magics *handshakeMagics) (*kexResult, error) {
	if len(kex.kems) == 0 {
		return nil, errors.New("ssh: pqHybridKex configured with no KEM algorithms")
	}

	dks := make([]pqKEMDecapsulationKey, 0, len(kex.kems))
	defer func() {
		for _, dk := range dks {
			dk.Destroy()
		}
	}()

	var clientPubKey []byte
	expectedCiphertextLen := 0

	for _, kem := range kex.kems {
		pubKey, dk, err := kem.GenerateKeyPair()
		if err != nil {
			return nil, fmt.Errorf("ssh: failed to generate key pair for KEM %q: %w", kem.Name(), err)
		}
		dks = append(dks, dk)

		if len(pubKey) != kem.PublicKeySize() {
			return nil, fmt.Errorf("ssh: KEM %q generated public key of length %d, expected %d", kem.Name(), len(pubKey), kem.PublicKeySize())
		}

		clientPubKey = append(clientPubKey, pubKey...)
		expectedCiphertextLen += kem.CiphertextSize()
	}

	if err := c.writePacket(Marshal(&kexECDHInitMsg{ClientPubKey: clientPubKey})); err != nil {
		return nil, err
	}

	packet, err := c.readPacket()
	if err != nil {
		return nil, err
	}

	var reply kexECDHReplyMsg
	if err = Unmarshal(packet, &reply); err != nil {
		return nil, err
	}

	if len(reply.EphemeralPubKey) != expectedCiphertextLen {
		return nil, fmt.Errorf("ssh: peer's pq-hybrid ciphertext payload has wrong length: got %d, want %d", len(reply.EphemeralPubKey), expectedCiphertextLen)
	}

	sharedSecrets := make([][]byte, 0, len(dks))
	defer func() {
		for _, ss := range sharedSecrets {
			clear(ss)
		}
	}()

	offset := 0
	for i, dk := range dks {
		kem := kex.kems[i]
		ctLen := kem.CiphertextSize()
		ct := reply.EphemeralPubKey[offset : offset+ctLen]
		offset += ctLen

		ss, err := dk.Decapsulate(ct)
		if err != nil {
			return nil, fmt.Errorf("ssh: failed to decapsulate KEM %q: %w", kem.Name(), err)
		}
		sharedSecrets = append(sharedSecrets, ss)
		if len(ss) != kem.SharedKeySize() {
			return nil, fmt.Errorf("ssh: KEM %q produced shared secret of length %d, expected %d", kem.Name(), len(ss), kem.SharedKeySize())
		}
	}

	secret := combinePQHybridSecrets(kex.hashFunc, sharedSecrets)
	defer clear(secret)

	K := make([]byte, stringLength(len(secret)))
	marshalString(K, secret)

	h := kex.hashFunc.New()
	magics.write(h)
	writeString(h, reply.HostKey)
	writeString(h, clientPubKey)
	writeString(h, reply.EphemeralPubKey)
	h.Write(K)

	return &kexResult{
		H:         h.Sum(nil),
		K:         K,
		HostKey:   reply.HostKey,
		Signature: reply.Signature,
		Hash:      kex.hashFunc,
	}, nil
}

func (kex *pqHybridKex) Server(c packetConn, rand io.Reader, magics *handshakeMagics, priv AlgorithmSigner, algo string) (*kexResult, error) {
	if len(kex.kems) == 0 {
		return nil, errors.New("ssh: pqHybridKex configured with no KEM algorithms")
	}

	packet, err := c.readPacket()
	if err != nil {
		return nil, err
	}

	var kexInit kexECDHInitMsg
	if err = Unmarshal(packet, &kexInit); err != nil {
		return nil, err
	}

	expectedPubKeyLen := 0
	totalCiphertextLen := 0
	for _, kem := range kex.kems {
		expectedPubKeyLen += kem.PublicKeySize()
		totalCiphertextLen += kem.CiphertextSize()
	}

	if len(kexInit.ClientPubKey) != expectedPubKeyLen {
		return nil, fmt.Errorf("ssh: peer's pq-hybrid public key payload has wrong length: got %d, want %d", len(kexInit.ClientPubKey), expectedPubKeyLen)
	}

	sharedSecrets := make([][]byte, 0, len(kex.kems))
	defer func() {
		for _, ss := range sharedSecrets {
			clear(ss)
		}
	}()

	serverCiphertexts := make([]byte, 0, totalCiphertextLen)
	offset := 0
	for _, kem := range kex.kems {
		pkLen := kem.PublicKeySize()
		pk := kexInit.ClientPubKey[offset : offset+pkLen]
		offset += pkLen

		ct, ss, err := kem.Encapsulate(pk)
		if err != nil {
			return nil, fmt.Errorf("ssh: failed to encapsulate KEM %q: %w", kem.Name(), err)
		}
		sharedSecrets = append(sharedSecrets, ss)

		if len(ct) != kem.CiphertextSize() {
			return nil, fmt.Errorf("ssh: KEM %q produced ciphertext of length %d, expected %d", kem.Name(), len(ct), kem.CiphertextSize())
		}
		if len(ss) != kem.SharedKeySize() {
			return nil, fmt.Errorf("ssh: KEM %q produced shared secret of length %d, expected %d", kem.Name(), len(ss), kem.SharedKeySize())
		}
		serverCiphertexts = append(serverCiphertexts, ct...)
	}

	secret := combinePQHybridSecrets(kex.hashFunc, sharedSecrets)
	defer clear(secret)

	hostKeyBytes := priv.PublicKey().Marshal()

	K := make([]byte, stringLength(len(secret)))
	marshalString(K, secret)

	h := kex.hashFunc.New()
	magics.write(h)
	writeString(h, hostKeyBytes)
	writeString(h, kexInit.ClientPubKey)
	writeString(h, serverCiphertexts)
	h.Write(K)

	H := h.Sum(nil)

	sig, err := signAndMarshal(priv, rand, H, algo)
	if err != nil {
		return nil, err
	}

	reply := kexECDHReplyMsg{
		EphemeralPubKey: serverCiphertexts,
		HostKey:         hostKeyBytes,
		Signature:       sig,
	}
	if err := c.writePacket(Marshal(&reply)); err != nil {
		return nil, err
	}

	return &kexResult{
		H:         H,
		K:         K,
		HostKey:   hostKeyBytes,
		Signature: sig,
		Hash:      kex.hashFunc,
	}, nil
}
