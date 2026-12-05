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

	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/mlkem/mlkem1024"
	"github.com/cloudflare/circl/kem/mlkem/mlkem512"
	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	hqc "github.com/shurlinet/go-hqc"
)

func TestPQHybridKEMSizes(t *testing.T) {
	// Validates runtime sizes in pure-Go adapters (circl ML-KEM and
	// shurlinet/go-hqc) against FIPS 203 (ML-KEM) and the 2025-08-22 HQC
	// specification.
	cases := []struct {
		kem pqKEM
		pk  int
		ct  int
		ss  int
	}{
		{kem: newCIRCLMLKEM512(), pk: 800, ct: 768, ss: 32},
		{kem: newCIRCLMLKEM768(), pk: 1184, ct: 1088, ss: 32},
		{kem: newCIRCLMLKEM1024(), pk: 1568, ct: 1568, ss: 32},
		{kem: newHQC128(), pk: 2241, ct: 4433, ss: 32},
		{kem: newHQC192(), pk: 4514, ct: 8978, ss: 32},
		{kem: newHQC256(), pk: 7237, ct: 14421, ss: 32},
	}

	for _, tc := range cases {
		t.Run(tc.kem.Name(), func(t *testing.T) {
			if got := tc.kem.PublicKeySize(); got != tc.pk {
				t.Errorf("%s PublicKeySize() = %d, want %d", tc.kem.Name(), got, tc.pk)
			}
			if got := tc.kem.CiphertextSize(); got != tc.ct {
				t.Errorf("%s CiphertextSize() = %d, want %d", tc.kem.Name(), got, tc.ct)
			}
			if got := tc.kem.SharedKeySize(); got != tc.ss {
				t.Errorf("%s SharedKeySize() = %d, want %d", tc.kem.Name(), got, tc.ss)
			}

			pubKey, dk, err := tc.kem.GenerateKeyPair()
			if err != nil {
				t.Fatalf("%s GenerateKeyPair() failed: %v", tc.kem.Name(), err)
			}
			defer dk.Destroy()

			if len(pubKey) != tc.pk {
				t.Errorf("%s generated public key length = %d, want %d", tc.kem.Name(), len(pubKey), tc.pk)
			}

			ct, ssEnc, err := tc.kem.Encapsulate(pubKey)
			if err != nil {
				t.Fatalf("%s Encapsulate() failed: %v", tc.kem.Name(), err)
			}
			if len(ct) != tc.ct {
				t.Errorf("%s ciphertext length = %d, want %d", tc.kem.Name(), len(ct), tc.ct)
			}
			if len(ssEnc) != tc.ss {
				t.Errorf("%s encapsulated shared secret length = %d, want %d", tc.kem.Name(), len(ssEnc), tc.ss)
			}

			ssDec, err := dk.Decapsulate(ct)
			if err != nil {
				t.Fatalf("%s Decapsulate() failed: %v", tc.kem.Name(), err)
			}
			if len(ssDec) != tc.ss {
				t.Errorf("%s decapsulated shared secret length = %d, want %d", tc.kem.Name(), len(ssDec), tc.ss)
			}
			if !bytes.Equal(ssEnc, ssDec) {
				t.Errorf("%s round-trip shared secret mismatch", tc.kem.Name())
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
			kems:     []string{"ML-KEM-512", "HQC-128"},
			wantPK:   3041,
			wantCT:   5201,
			wantHash: 32,
		},
		{
			algo:     KeyExchangeMLKEM768HQC3,
			kems:     []string{"ML-KEM-768", "HQC-192"},
			wantPK:   5698,
			wantCT:   10066,
			wantHash: 48,
		},
		{
			algo:     KeyExchangeMLKEM1024HQC5,
			kems:     []string{"ML-KEM-1024", "HQC-256"},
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
		kemNames := make([]string, len(kex.kems))
		var pkSum, ctSum int
		for i, k := range kex.kems {
			kemNames[i] = k.Name()
			pkSum += k.PublicKeySize()
			ctSum += k.CiphertextSize()
		}
		if !slices.Equal(kemNames, h.kems) {
			t.Errorf("%s kems = %v, want %v", h.algo, kemNames, h.kems)
		}
		if kex.hashFunc.Size() != h.wantHash {
			t.Errorf("%s hash size = %d, want %d", h.algo, kex.hashFunc.Size(), h.wantHash)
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

			mlkemKEM := kex.kems[0]
			hqcKEM := kex.kems[1]

			mlkemPKLen := mlkemKEM.PublicKeySize()

			hqcPubKey, hqcDK, err := hqcKEM.GenerateKeyPair()
			if err != nil {
				t.Fatalf("hqcKEM.GenerateKeyPair(%q) failed: %v", hqcKEM.Name(), err)
			}
			defer hqcDK.Destroy()

			if len(hqcPubKey) != hqcKEM.PublicKeySize() {
				t.Fatalf("%s public key length = %d, want %d", hqcKEM.Name(), len(hqcPubKey), hqcKEM.PublicKeySize())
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
				t.Fatalf("expected Server() to reject malformed %s encapsulation key, got nil", mlkemKEM.Name())
			}
			if strings.Contains(err.Error(), "wrong length") || !strings.Contains(err.Error(), mlkemKEM.Name()) {
				t.Fatalf("expected encapsulation validation error for %s, got: %v", mlkemKEM.Name(), err)
			}
		})
	}
}

func benchmarkHQCScheme[
	DK interface {
		Decapsulate([]byte) ([]byte, error)
		Destroy()
		EncapsulationKey() EK
	},
	EK interface {
		Encapsulate() ([]byte, []byte)
	},
](b *testing.B, name string, gen func() (DK, error)) {
	b.Run("go-hqc/"+name, func(b *testing.B) {
		b.Run("KeyGen", func(b *testing.B) {
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				dk, err := gen()
				if err != nil {
					b.Fatalf("Generate(%s) failed: %v", name, err)
				}
				dk.Destroy()
			}
		})

		b.Run("Encap", func(b *testing.B) {
			dk, err := gen()
			if err != nil {
				b.Fatalf("Generate(%s) failed: %v", name, err)
			}
			defer dk.Destroy()
			ek := dk.EncapsulationKey()

			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				ss, ct := ek.Encapsulate()
				if len(ss) == 0 || len(ct) == 0 {
					b.Fatalf("%s Encapsulate() returned empty output", name)
				}
			}
		})

		b.Run("Decap", func(b *testing.B) {
			dk, err := gen()
			if err != nil {
				b.Fatalf("Generate(%s) failed: %v", name, err)
			}
			defer dk.Destroy()
			_, ct := dk.EncapsulationKey().Encapsulate()

			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				ss, err := dk.Decapsulate(ct)
				if err != nil {
					b.Fatalf("%s Decapsulate() failed: %v", name, err)
				}
				_ = ss
			}
		})
	})
}

func BenchmarkPQPrimitives(b *testing.B) {
	circlSchemes := []kem.Scheme{
		mlkem512.Scheme(),
		mlkem768.Scheme(),
		mlkem1024.Scheme(),
	}

	for _, scheme := range circlSchemes {
		b.Run("circl/"+scheme.Name(), func(b *testing.B) {
			b.Run("KeyGen", func(b *testing.B) {
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					pk, sk, err := scheme.GenerateKeyPair()
					if err != nil {
						b.Fatalf("GenerateKeyPair(%q) failed: %v", scheme.Name(), err)
					}
					_, _ = pk, sk
				}
			})

			b.Run("Encap", func(b *testing.B) {
				pk, _, err := scheme.GenerateKeyPair()
				if err != nil {
					b.Fatalf("GenerateKeyPair(%q) failed: %v", scheme.Name(), err)
				}

				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					ct, ss, err := scheme.Encapsulate(pk)
					if err != nil {
						b.Fatalf("Encapsulate(%q) failed: %v", scheme.Name(), err)
					}
					_, _ = ct, ss
				}
			})

			b.Run("Decap", func(b *testing.B) {
				pk, sk, err := scheme.GenerateKeyPair()
				if err != nil {
					b.Fatalf("GenerateKeyPair(%q) failed: %v", scheme.Name(), err)
				}
				ct, _, err := scheme.Encapsulate(pk)
				if err != nil {
					b.Fatalf("Encapsulate(%q) failed: %v", scheme.Name(), err)
				}

				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					ss, err := scheme.Decapsulate(sk, ct)
					if err != nil {
						b.Fatalf("Decapsulate(%q) failed: %v", scheme.Name(), err)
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

	benchmarkHQCScheme(b, "HQC-128", hqc.GenerateKey128)
	benchmarkHQCScheme(b, "HQC-192", hqc.GenerateKey192)
	benchmarkHQCScheme(b, "HQC-256", hqc.GenerateKey256)
}
