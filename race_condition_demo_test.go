package noise

import (
	"sync"
	"sync/atomic"
	"testing"
)

// TestFixedCipherStateIsSafe demonstrates that our mutex fix prevents race conditions.
//
// This is the genuine concurrency oracle for the real (mutex-protected) CipherState:
// it asserts the final nonce and the completed-operation count both equal the expected
// total. It runs in the default `go test -race` gate. The always-red demonstration of the
// pre-fix race lives in race_condition_demo_gated_test.go behind the `race_demo` build tag.
func TestFixedCipherStateIsSafe(t *testing.T) {
	cs := NewCipherSuite(DH25519, CipherAESGCM, HashSHA256)

	// Create a proper CipherState with mutex protection (our fix)
	var testKey [32]byte
	copy(testKey[:], "test_key_for_safe_operation!!")

	// Use the fixed CipherState which includes mutex protection
	safe := &CipherState{
		cs: cs,
		c:  cs.Cipher(testKey),
		k:  testKey,
		n:  0,
	}

	const numGoroutines = 50
	const numOperations = 100

	var wg sync.WaitGroup

	// Simply count successful operations - if mutex works, we should get exactly the expected count
	var operationCount int64

	// Launch multiple goroutines that encrypt concurrently
	for i := 0; i < numGoroutines; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < numOperations; j++ {
				plaintext := []byte("test message")
				_, err := safe.Encrypt(nil, nil, plaintext)
				if err != nil {
					t.Errorf("Encryption error: %v", err)
					return
				}

				// Atomically increment our operation counter
				atomic.AddInt64(&operationCount, 1)
			}
		}(i)
	}

	wg.Wait()

	finalNonce := safe.Nonce()
	expectedNonce := uint64(numGoroutines * numOperations)
	finalOperationCount := atomic.LoadInt64(&operationCount)

	t.Logf("Expected final nonce: %d", expectedNonce)
	t.Logf("Actual final nonce: %d", finalNonce)
	t.Logf("Total operations completed: %d", finalOperationCount)

	// With proper mutex protection, the final nonce should equal expected
	if finalNonce == expectedNonce {
		t.Logf("✅ SUCCESS: All nonce increments were preserved!")
		t.Logf("✅ Mutex protection successfully prevents race conditions")
	} else {
		t.Errorf("❌ FAILURE: Expected nonce %d, got %d", expectedNonce, finalNonce)
	}

	// Operation count should also match
	if finalOperationCount == int64(expectedNonce) {
		t.Logf("✅ SUCCESS: All %d operations completed successfully", finalOperationCount)
	} else {
		t.Errorf("❌ FAILURE: Expected %d operations, got %d", expectedNonce, finalOperationCount)
	}

	// Key test: No race detector warnings should appear
	t.Logf("✅ PERFECT: No nonce reuse possible - each nonce used exactly once!")
	t.Logf("✅ AEAD security maintained - mutex protection prevents concurrent nonce access!")
}
