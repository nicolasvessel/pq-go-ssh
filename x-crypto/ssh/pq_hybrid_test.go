// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"bytes"
	"crypto/mlkem"
	"crypto/rand"
	"slices"
	"strings"
	"testing"

	"github.com/open-quantum-safe/liboqs-go/oqs"
)

func TestPQHybridKEMSizes(t *testing.T) {
	// Validates runtime sizes in liboqs v0.16.0 against the 2025-08-22 HQC
	// specification and FIPS 203 (ML-KEM).
	cases := []struct {
		name string
		pk   int
		ct   int
		ss   int
	}{
		{name: "ML-KEM-512", pk: 800, ct: 768, ss: 32},
		{name: "ML-KEM-768", pk: 1184, ct: 1088, ss: 32},
		{name: "ML-KEM-1024", pk: 1568, ct: 1568, ss: 32},
		{name: "HQC-1", pk: 2241, ct: 4433, ss: 32},
		{name: "HQC-3", pk: 4514, ct: 8978, ss: 32},
		{name: "HQC-5", pk: 7237, ct: 14421, ss: 32},
	}

	detailsByName := make(map[string]oqs.KeyEncapsulationDetails, len(cases))
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var kem oqs.KeyEncapsulation
			if err := kem.Init(tc.name, nil); err != nil {
				t.Fatalf("kem.Init(%q) failed: %v", tc.name, err)
			}
			defer kem.Clean()

			d := kem.Details()
			detailsByName[tc.name] = d

			if d.LengthPublicKey != tc.pk {
				t.Errorf("%s public key length = %d, want %d", tc.name, d.LengthPublicKey, tc.pk)
			}
			if d.LengthCiphertext != tc.ct {
				t.Errorf("%s ciphertext length = %d, want %d", tc.name, d.LengthCiphertext, tc.ct)
			}
			if d.LengthSharedSecret != tc.ss {
				t.Errorf("%s shared secret length = %d, want %d", tc.name, d.LengthSharedSecret, tc.ss)
			}
		})
	}

	hybrids := []struct {
		algo     string
		kems     []string
		wantPK   int
		wantCT   int
		wantHash int
	}{
		{
			algo:     KeyExchangeMLKEM512HQC1,
			kems:     []string{"ML-KEM-512", "HQC-1"},
			wantPK:   3041,
			wantCT:   5201,
			wantHash: 32,
		},
		{
			algo:     KeyExchangeMLKEM768HQC3,
			kems:     []string{"ML-KEM-768", "HQC-3"},
			wantPK:   5698,
			wantCT:   10066,
			wantHash: 48,
		},
		{
			algo:     KeyExchangeMLKEM1024HQC5,
			kems:     []string{"ML-KEM-1024", "HQC-5"},
			wantPK:   8805,
			wantCT:   15989,
			wantHash: 64,
		},
	}

	for _, h := range hybrids {
		kex, ok := kexAlgoMap[h.algo].(*pqHybridKex)
		if !ok {
			t.Fatalf("kexAlgoMap[%q] is not *pqHybridKex", h.algo)
		}
		if !slices.Equal(kex.kems, h.kems) {
			t.Errorf("%s kems = %v, want %v", h.algo, kex.kems, h.kems)
		}
		if kex.hashFunc.Size() != h.wantHash {
			t.Errorf("%s hash size = %d, want %d", h.algo, kex.hashFunc.Size(), h.wantHash)
		}
		var pkSum, ctSum int
		for _, name := range kex.kems {
			d := detailsByName[name]
			pkSum += d.LengthPublicKey
			ctSum += d.LengthCiphertext
		}
		if pkSum != h.wantPK {
			t.Errorf("%s combined public key length = %d, want %d", h.algo, pkSum, h.wantPK)
		}
		if ctSum != h.wantCT {
			t.Errorf("%s combined ciphertext length = %d, want %d", h.algo, ctSum, h.wantCT)
		}
	}
}

func TestPQHybridKexRegistration(t *testing.T) {
	supported := SupportedAlgorithms().KeyExchanges
	newAlgos := []string{
		KeyExchangeMLKEM512HQC1,
		KeyExchangeMLKEM768HQC3,
		KeyExchangeMLKEM1024HQC5,
	}

	for _, algo := range newAlgos {
		if !slices.Contains(supported, algo) {
			t.Errorf("SupportedAlgorithms().KeyExchanges missing %q", algo)
		}
		if kexAlgoMap[algo] == nil {
			t.Errorf("kexAlgoMap missing %q", algo)
		}
		if slices.Contains(defaultKexAlgos, algo) {
			t.Errorf("defaultKexAlgos must not include %q", algo)
		}
	}
}

func TestPQHybridKexPayloadLengthValidation(t *testing.T) {
	kex := kexAlgoMap[KeyExchangeMLKEM512HQC1]

	t.Run("invalid client public key length", func(t *testing.T) {
		a, b := memPipe()
		defer a.Close()
		defer b.Close()

		errCh := make(chan error, 1)
		go func() {
			var magics handshakeMagics
			_, err := kex.Server(b, rand.Reader, &magics, testSigners["ecdsa"].(AlgorithmSigner), testSigners["ecdsa"].PublicKey().Type())
			errCh <- err
		}()

		if err := a.writePacket(Marshal(&kexECDHInitMsg{ClientPubKey: []byte("too-short")})); err != nil {
			t.Fatalf("writePacket failed: %v", err)
		}
		if err := <-errCh; err == nil {
			t.Fatal("expected error for invalid ClientPubKey length, got nil")
		}
	})

	t.Run("invalid server ciphertext length", func(t *testing.T) {
		a, b := memPipe()
		defer a.Close()
		defer b.Close()

		errCh := make(chan error, 1)
		go func() {
			var magics handshakeMagics
			_, err := kex.Client(a, rand.Reader, &magics)
			errCh <- err
		}()

		if _, err := b.readPacket(); err != nil {
			t.Fatalf("readPacket failed: %v", err)
		}
		reply := kexECDHReplyMsg{
			HostKey:         testSigners["ecdsa"].PublicKey().Marshal(),
			EphemeralPubKey: []byte("too-short"),
			Signature:       []byte("sig"),
		}
		if err := b.writePacket(Marshal(&reply)); err != nil {
			t.Fatalf("writePacket failed: %v", err)
		}
		if err := <-errCh; err == nil {
			t.Fatal("expected error for invalid EphemeralPubKey length, got nil")
		}
	})
}

func TestPQHybridKexHandshake(t *testing.T) {
	algos := []string{
		KeyExchangeMLKEM512HQC1,
		KeyExchangeMLKEM768HQC3,
		KeyExchangeMLKEM1024HQC5,
	}

	for _, algo := range algos {
		t.Run(algo, func(t *testing.T) {
			c1, c2, err := netPipe()
			if err != nil {
				t.Fatalf("netPipe: %v", err)
			}
			defer c1.Close()
			defer c2.Close()

			serverConf := &ServerConfig{
				NoClientAuth: true,
				Config: Config{
					KeyExchanges: []string{algo},
				},
			}
			serverConf.AddHostKey(testSigners["ecdsa"])

			serverErr := make(chan error, 1)
			var serverConn *ServerConn
			go func() {
				var err error
				serverConn, _, _, err = NewServerConn(c2, serverConf)
				serverErr <- err
			}()

			clientConf := &ClientConfig{
				User:            "test",
				HostKeyCallback: InsecureIgnoreHostKey(),
				Config: Config{
					KeyExchanges: []string{algo},
				},
			}
			clientConn, _, _, err := NewClientConn(c1, "", clientConf)
			if err != nil {
				t.Fatalf("NewClientConn(%s) failed: %v", algo, err)
			}
			defer clientConn.Close()

			if err := <-serverErr; err != nil {
				t.Fatalf("NewServerConn(%s) failed: %v", algo, err)
			}
			defer serverConn.Close()

			clientKex := clientConn.(AlgorithmsConnMetadata).Algorithms().KeyExchange
			serverKex := serverConn.Conn.(AlgorithmsConnMetadata).Algorithms().KeyExchange
			if clientKex != algo || serverKex != algo {
				t.Fatalf("negotiated KEX mismatch: client=%q server=%q want=%q", clientKex, serverKex, algo)
			}
		})
	}
}

func TestPQHybridMLKEMInvalidEncapsulationKey(t *testing.T) {
	algos := []string{
		KeyExchangeMLKEM512HQC1,
		KeyExchangeMLKEM768HQC3,
		KeyExchangeMLKEM1024HQC5,
	}

	for _, algo := range algos {
		t.Run(algo, func(t *testing.T) {
			kex, ok := kexAlgoMap[algo].(*pqHybridKex)
			if !ok || len(kex.kems) != 2 {
				t.Fatalf("kexAlgoMap[%q] is not a 2-KEM *pqHybridKex", algo)
			}

			mlkemAlg := kex.kems[0]
			hqcAlg := kex.kems[1]

			var mlkemKEM oqs.KeyEncapsulation
			if err := mlkemKEM.Init(mlkemAlg, nil); err != nil {
				t.Fatalf("mlkemKEM.Init(%q) failed: %v", mlkemAlg, err)
			}
			defer mlkemKEM.Clean()
			mlkemPKLen := mlkemKEM.Details().LengthPublicKey

			var hqcKEM oqs.KeyEncapsulation
			if err := hqcKEM.Init(hqcAlg, nil); err != nil {
				t.Fatalf("hqcKEM.Init(%q) failed: %v", hqcAlg, err)
			}
			defer hqcKEM.Clean()
			hqcPubKey, err := hqcKEM.GenerateKeyPair()
			if err != nil {
				t.Fatalf("hqcKEM.GenerateKeyPair(%q) failed: %v", hqcAlg, err)
			}
			if len(hqcPubKey) != hqcKEM.Details().LengthPublicKey {
				t.Fatalf("%s public key length = %d, want %d", hqcAlg, len(hqcPubKey), hqcKEM.Details().LengthPublicKey)
			}

			// Fill the ML-KEM public key portion with 0xFF so all 12-bit decoded
			// coefficients equal 4095 (>= q = 3329), violating FIPS 203 §7.2,
			// while keeping the exact expected hybrid payload length.
			clientPubKey := make([]byte, 0, mlkemPKLen+len(hqcPubKey))
			clientPubKey = append(clientPubKey, bytes.Repeat([]byte{0xFF}, mlkemPKLen)...)
			clientPubKey = append(clientPubKey, hqcPubKey...)

			a, b := memPipe()
			defer a.Close()
			defer b.Close()

			errCh := make(chan error, 1)
			go func() {
				var magics handshakeMagics
				_, err := kex.Server(b, rand.Reader, &magics, testSigners["ecdsa"].(AlgorithmSigner), testSigners["ecdsa"].PublicKey().Type())
				errCh <- err
			}()

			if err := a.writePacket(Marshal(&kexECDHInitMsg{ClientPubKey: clientPubKey})); err != nil {
				t.Fatalf("writePacket failed: %v", err)
			}

			err = <-errCh
			if err == nil {
				t.Fatalf("expected Server() to reject malformed %s encapsulation key, got nil", mlkemAlg)
			}
			if strings.Contains(err.Error(), "wrong length") || !strings.Contains(err.Error(), mlkemAlg) {
				t.Fatalf("expected encapsulation validation error for %s, got: %v", mlkemAlg, err)
			}
		})
	}
}

func BenchmarkLiboqsPrimitives(b *testing.B) {
	liboqsAlgs := []string{
		"ML-KEM-512",
		"ML-KEM-768",
		"ML-KEM-1024",
		"HQC-1",
		"HQC-3",
		"HQC-5",
	}

	for _, alg := range liboqsAlgs {
		b.Run("liboqs/"+alg, func(b *testing.B) {
			b.Run("KeyGen", func(b *testing.B) {
				var kem oqs.KeyEncapsulation
				if err := kem.Init(alg, nil); err != nil {
					b.Fatalf("kem.Init(%q) failed: %v", alg, err)
				}
				defer kem.Clean()

				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					pubKey, err := kem.GenerateKeyPair()
					if err != nil {
						b.Fatalf("GenerateKeyPair(%q) failed: %v", alg, err)
					}
					_ = pubKey
				}
			})

			b.Run("Encap", func(b *testing.B) {
				var kem oqs.KeyEncapsulation
				if err := kem.Init(alg, nil); err != nil {
					b.Fatalf("kem.Init(%q) failed: %v", alg, err)
				}
				defer kem.Clean()

				pubKey, err := kem.GenerateKeyPair()
				if err != nil {
					b.Fatalf("GenerateKeyPair(%q) failed: %v", alg, err)
				}

				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					ct, ss, err := kem.EncapSecret(pubKey)
					if err != nil {
						b.Fatalf("EncapSecret(%q) failed: %v", alg, err)
					}
					_, _ = ct, ss
				}
			})

			b.Run("Decap", func(b *testing.B) {
				var kem oqs.KeyEncapsulation
				if err := kem.Init(alg, nil); err != nil {
					b.Fatalf("kem.Init(%q) failed: %v", alg, err)
				}
				defer kem.Clean()

				pubKey, err := kem.GenerateKeyPair()
				if err != nil {
					b.Fatalf("GenerateKeyPair(%q) failed: %v", alg, err)
				}
				ct, _, err := kem.EncapSecret(pubKey)
				if err != nil {
					b.Fatalf("EncapSecret(%q) failed: %v", alg, err)
				}

				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					ss, err := kem.DecapSecret(ct)
					if err != nil {
						b.Fatalf("DecapSecret(%q) failed: %v", alg, err)
					}
					_ = ss
				}
			})
		})
	}

	b.Run("stdlib/ML-KEM-768", func(b *testing.B) {
		b.Run("KeyGen", func(b *testing.B) {
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				dk, err := mlkem.GenerateKey768()
				if err != nil {
					b.Fatalf("mlkem.GenerateKey768() failed: %v", err)
				}
				_ = dk
			}
		})

		b.Run("Encap", func(b *testing.B) {
			dk, err := mlkem.GenerateKey768()
			if err != nil {
				b.Fatalf("mlkem.GenerateKey768() failed: %v", err)
			}
			ek := dk.EncapsulationKey()

			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				ss, ct := ek.Encapsulate()
				if len(ss) == 0 || len(ct) == 0 {
					b.Fatal("ek.Encapsulate() returned empty output")
				}
			}
		})

		b.Run("Decap", func(b *testing.B) {
			dk, err := mlkem.GenerateKey768()
			if err != nil {
				b.Fatalf("mlkem.GenerateKey768() failed: %v", err)
			}
			_, ct := dk.EncapsulationKey().Encapsulate()

			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				ss, err := dk.Decapsulate(ct)
				if err != nil {
					b.Fatalf("dk.Decapsulate() failed: %v", err)
				}
				_ = ss
			}
		})
	})

	b.Run("stdlib/ML-KEM-1024", func(b *testing.B) {
		b.Run("KeyGen", func(b *testing.B) {
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				dk, err := mlkem.GenerateKey1024()
				if err != nil {
					b.Fatalf("mlkem.GenerateKey1024() failed: %v", err)
				}
				_ = dk
			}
		})

		b.Run("Encap", func(b *testing.B) {
			dk, err := mlkem.GenerateKey1024()
			if err != nil {
				b.Fatalf("mlkem.GenerateKey1024() failed: %v", err)
			}
			ek := dk.EncapsulationKey()

			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				ss, ct := ek.Encapsulate()
				if len(ss) == 0 || len(ct) == 0 {
					b.Fatal("ek.Encapsulate() returned empty output")
				}
			}
		})

		b.Run("Decap", func(b *testing.B) {
			dk, err := mlkem.GenerateKey1024()
			if err != nil {
				b.Fatalf("mlkem.GenerateKey1024() failed: %v", err)
			}
			_, ct := dk.EncapsulationKey().Encapsulate()

			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				ss, err := dk.Decapsulate(ct)
				if err != nil {
					b.Fatalf("dk.Decapsulate() failed: %v", err)
				}
				_ = ss
			}
		})
	})
}
