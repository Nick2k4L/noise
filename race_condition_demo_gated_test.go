//go:build race_demo

// Package noise — opt-in race demonstration.
//
// This file is excluded from the default build (and therefore from the org-standard
// `go test -race` gate) by the `race_demo` build tag. It demonstrates the pre-fix
// race in a TEST-LOCAL shim (VulnerableCipherState); production CipherState is never
// under test here. The demo is intentionally always-red under -race, so it is gated
// behind both the build tag and the -run_demo flag:
//
//	go test -race -tags race_demo -run TestActualRaceCondition -run_demo ./
//
// Without -run_demo the test is skipped, so even a tagged build stays green.
package noise

import (
	"flag"
	"sync"
	"sync/atomic"
	"testing"
)

// runDemo gates the always-red race demonstration. It is registered only under the
// race_demo build tag, so it never collides with default builds.
var runDemo = flag.Bool("run_demo", false, "run the always-red race demonstration")

// VulnerableCipherState simulates the original CipherState without mutex protection
type VulnerableCipherState struct {
	cs CipherSuite
	c  Cipher
	k  [32]byte
	n  uint64

	invalid bool
	// No mutex protection - this is the vulnerability
}

func (s *VulnerableCipherState) Encrypt(out, ad, plaintext []byte) ([]byte, error) {
	// No mutex protection here - vulnerable to race conditions
	if s.invalid {
		return nil, ErrCipherSuiteCopied
	}
	if s.n > MaxNonce {
		return nil, ErrMaxNonce
	}

	// This is where the race condition occurs - multiple goroutines
	// can read the same nonce value and increment it simultaneously
	currentNonce := s.n
	out = s.c.Encrypt(out, currentNonce, ad, plaintext)
	s.n++ // Race condition: this increment is not atomic
	return out, nil
}

func (s *VulnerableCipherState) Nonce() uint64 {
	return s.n // Race condition: reading without protection
}

// TestActualRaceCondition demonstrates the real vulnerability before our fix
func TestActualRaceCondition(t *testing.T) {
	if !*runDemo {
		t.Skip("race demo is opt-in: run with -tags race_demo -run_demo")
	}

	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA256)

	// Create a vulnerable cipher state without mutex protection
	var testKey [32]byte
	copy(testKey[:], "test_key_for_race_condition!!")

	vulnerable := &VulnerableCipherState{
		cs: cs,
		c:  cs.Cipher(testKey),
		k:  testKey,
		n:  0,
	}

	const numGoroutines = 50
	const numOperations = 100

	var wg sync.WaitGroup
	var raceDetected int64

	// Keep track of nonces actually used
	usedNonces := make(map[uint64]int)
	var nonceMapMutex sync.Mutex

	// Launch multiple goroutines that encrypt concurrently
	for i := 0; i < numGoroutines; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < numOperations; j++ {
				// Capture the nonce before encryption
				nonceBefore := vulnerable.Nonce()

				plaintext := []byte("test message")
				_, err := vulnerable.Encrypt(nil, nil, plaintext)
				if err != nil {
					t.Errorf("Encryption error: %v", err)
					return
				}

				// Check if we can detect nonce reuse
				nonceMapMutex.Lock()
				usedNonces[nonceBefore]++
				if usedNonces[nonceBefore] > 1 {
					atomic.AddInt64(&raceDetected, 1)
				}
				nonceMapMutex.Unlock()
			}
		}(i)
	}

	wg.Wait()

	finalNonce := vulnerable.Nonce()
	expectedNonce := uint64(numGoroutines * numOperations)

	t.Logf("Expected final nonce: %d", expectedNonce)
	t.Logf("Actual final nonce: %d", finalNonce)
	t.Logf("Race conditions detected: %d", atomic.LoadInt64(&raceDetected))

	// In a race condition, the final nonce will be less than expected
	// because some increments will be lost
	if finalNonce < expectedNonce {
		t.Logf("🚨 VULNERABILITY CONFIRMED: Nonce increments were lost due to race condition!")
		t.Logf("   Lost increments: %d", expectedNonce-finalNonce)
		t.Logf("   This proves nonce reuse occurred, breaking AEAD security!")
	} else {
		t.Logf("No race condition detected in this run (may need multiple runs to observe)")
	}

	// Count unique nonces vs duplicates
	nonceMapMutex.Lock()
	duplicates := 0
	for nonce, count := range usedNonces {
		if count > 1 {
			duplicates++
			t.Logf("Nonce %d was reused %d times", nonce, count)
		}
	}
	nonceMapMutex.Unlock()

	if duplicates > 0 {
		t.Logf("🚨 CRITICAL: %d nonces were reused! This breaks AEAD security guarantees!", duplicates)
	}
}
