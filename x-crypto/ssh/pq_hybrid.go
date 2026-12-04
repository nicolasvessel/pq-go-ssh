// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"crypto"
	"errors"
	"fmt"
	"io"

	"github.com/open-quantum-safe/liboqs-go/oqs"
)

// pqHybridKex implements a modular post-quantum hybrid key exchange combining N
// KEMs sequentially (e.g., ML-KEM || HQC) using liboqs-go.
//
// Each Client() and Server() call instantiates local oqs.KeyEncapsulation
// objects because liboqs-go KEM wrappers hold mutable C state and are not safe
// for concurrent use across goroutines.
type pqHybridKex struct {
	kems     []string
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

	kems := make([]*oqs.KeyEncapsulation, 0, len(kex.kems))
	defer func() {
		for _, kem := range kems {
			kem.Clean()
		}
	}()

	var clientPubKey []byte
	ctLengths := make([]int, len(kex.kems))
	expectedCiphertextLen := 0

	for i, algName := range kex.kems {
		kem := new(oqs.KeyEncapsulation)
		if err := kem.Init(algName, nil); err != nil {
			return nil, fmt.Errorf("ssh: failed to initialize KEM %q: %w", algName, err)
		}
		kems = append(kems, kem)

		details := kem.Details()
		pubKey, err := kem.GenerateKeyPair()
		if err != nil {
			return nil, fmt.Errorf("ssh: failed to generate key pair for KEM %q: %w", algName, err)
		}
		if len(pubKey) != details.LengthPublicKey {
			return nil, fmt.Errorf("ssh: KEM %q generated public key of length %d, expected %d", algName, len(pubKey), details.LengthPublicKey)
		}

		clientPubKey = append(clientPubKey, pubKey...)
		ctLengths[i] = details.LengthCiphertext
		expectedCiphertextLen += details.LengthCiphertext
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

	sharedSecrets := make([][]byte, 0, len(kems))
	defer func() {
		for _, ss := range sharedSecrets {
			clear(ss)
		}
	}()

	offset := 0
	for i, kem := range kems {
		ctLen := ctLengths[i]
		ct := reply.EphemeralPubKey[offset : offset+ctLen]
		offset += ctLen

		ss, err := kem.DecapSecret(ct)
		if err != nil {
			return nil, fmt.Errorf("ssh: failed to decapsulate KEM %q: %w", kex.kems[i], err)
		}
		sharedSecrets = append(sharedSecrets, ss)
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

	kems := make([]*oqs.KeyEncapsulation, 0, len(kex.kems))
	defer func() {
		for _, kem := range kems {
			kem.Clean()
		}
	}()

	pkLengths := make([]int, len(kex.kems))
	expectedPubKeyLen := 0
	totalCiphertextLen := 0

	for i, algName := range kex.kems {
		kem := new(oqs.KeyEncapsulation)
		if err := kem.Init(algName, nil); err != nil {
			return nil, fmt.Errorf("ssh: failed to initialize KEM %q: %w", algName, err)
		}
		kems = append(kems, kem)

		details := kem.Details()
		pkLengths[i] = details.LengthPublicKey
		expectedPubKeyLen += details.LengthPublicKey
		totalCiphertextLen += details.LengthCiphertext
	}

	if len(kexInit.ClientPubKey) != expectedPubKeyLen {
		return nil, fmt.Errorf("ssh: peer's pq-hybrid public key payload has wrong length: got %d, want %d", len(kexInit.ClientPubKey), expectedPubKeyLen)
	}

	sharedSecrets := make([][]byte, 0, len(kems))
	defer func() {
		for _, ss := range sharedSecrets {
			clear(ss)
		}
	}()

	serverCiphertexts := make([]byte, 0, totalCiphertextLen)
	offset := 0
	for i, kem := range kems {
		pkLen := pkLengths[i]
		pk := kexInit.ClientPubKey[offset : offset+pkLen]
		offset += pkLen

		ct, ss, err := kem.EncapSecret(pk)
		if err != nil {
			return nil, fmt.Errorf("ssh: failed to encapsulate KEM %q: %w", kex.kems[i], err)
		}
		sharedSecrets = append(sharedSecrets, ss)

		expectedCtLen := kem.Details().LengthCiphertext
		if len(ct) != expectedCtLen {
			return nil, fmt.Errorf("ssh: KEM %q produced ciphertext of length %d, expected %d", kex.kems[i], len(ct), expectedCtLen)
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
