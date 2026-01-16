package accumulator

import (
	"testing"

	curve "github.com/consensys/gnark-crypto/ecc/bn254"
)

func TestCommit(t *testing.T) {
	acc := NewAccumulator(10)
	initialDigest := new(curve.G1Affine).Set(acc.Digest)

	elements := []string{"alice", "bob", "charlie"}
	acc.Commit(elements)

	if acc.Digest.Equal(initialDigest) {
		t.Error("Digest should have changed after commit")
	}

	for _, elem := range elements {
		if !acc.Elements[elem] {
			t.Errorf("Element %s should be in accumulator", elem)
		}
	}

	if len(acc.Polynomial) == 0 {
		t.Error("Polynomial should not be empty after commit")
	}

	expectedDegree := len(elements)
	if len(acc.Polynomial) != expectedDegree+1 {
		t.Errorf("Polynomial length should be %d, got %d", expectedDegree+1, len(acc.Polynomial))
	}
}

func TestMemProveAndVerify(t *testing.T) {
	acc := NewAccumulator(10)
	elements := []string{"alice", "bob", "charlie", "david"}
	acc.Commit(elements)

	// Test single element proofs
	for _, elem := range elements {
		t.Run("Member_"+elem, func(t *testing.T) {
			proof := acc.MemProve([]string{elem})

			if len(proof.Elements) != 1 {
				t.Errorf("Proof should contain 1 element, got %d", len(proof.Elements))
			}

			if len(proof.Witnesses) != 1 {
				t.Errorf("Proof should contain 1 witness, got %d", len(proof.Witnesses))
			}

			expectedElem := StringToFrElement(elem)
			if !proof.Elements[0].Equal(expectedElem) {
				t.Errorf("Proof element should be %s", elem)
			}

			if proof.Witnesses[0] == nil {
				t.Error("Witness should not be nil")
			}

			if !acc.VerifyMemProof(proof) {
				t.Errorf("Membership proof for %s should be valid", elem)
			}
		})
	}

	// Test batch proof for multiple elements
	t.Run("Batch_members", func(t *testing.T) {
		batchElements := []string{"alice", "bob", "charlie"}
		proof := acc.MemProve(batchElements)

		if len(proof.Elements) != len(batchElements) {
			t.Errorf("Proof should contain %d elements, got %d", len(batchElements), len(proof.Elements))
		}

		if len(proof.Witnesses) != len(batchElements) {
			t.Errorf("Proof should contain %d witnesses, got %d", len(batchElements), len(proof.Witnesses))
		}

		if !acc.VerifyMemProof(proof) {
			t.Error("Batch membership proof should be valid")
		}
	})

	// Test that MemProve panics for non-member
	t.Run("Non_member_panics", func(t *testing.T) {
		defer func() {
			if r := recover(); r == nil {
				t.Error("MemProve should panic for non-member")
			}
		}()
		nonMember := "eve"
		acc.MemProve([]string{nonMember})
	})

	// Test that MemProve panics for mixed batch with non-member
	t.Run("Mixed_batch_panics", func(t *testing.T) {
		defer func() {
			if r := recover(); r == nil {
				t.Error("MemProve should panic for batch with non-member")
			}
		}()
		mixedElements := []string{"alice", "eve"}
		acc.MemProve(mixedElements)
	})
}

func TestNonMemProveAndVerify(t *testing.T) {
	acc := NewAccumulator(10)
	elements := []string{"alice", "bob", "charlie"}
	acc.Commit(elements)

	// Test single non-member proofs
	nonMembers := []string{"david", "eve", "frank"}
	for _, elem := range nonMembers {
		t.Run("NonMember_"+elem, func(t *testing.T) {
			proof := acc.NonMemProve([]string{elem})

			if len(proof.Elements) != 1 {
				t.Errorf("Proof should contain 1 element, got %d", len(proof.Elements))
			}

			if len(proof.Alphas) != 1 {
				t.Errorf("Proof should contain 1 alpha, got %d", len(proof.Alphas))
			}

			if len(proof.G1Betas) != 1 {
				t.Errorf("Proof should contain 1 beta, got %d", len(proof.G1Betas))
			}

			expectedElem := StringToFrElement(elem)
			if !proof.Elements[0].Equal(expectedElem) {
				t.Errorf("Proof element should be %s", elem)
			}

			if proof.Alphas[0] == nil {
				t.Error("Alpha should not be nil")
			}

			if proof.G1Betas[0] == nil {
				t.Error("G1Beta should not be nil")
			}

			if !acc.VerifyNonMemProof(proof) {
				t.Errorf("Non-membership proof for %s should be valid", elem)
			}
		})
	}

	// Test batch non-member proof
	t.Run("Batch_non_members", func(t *testing.T) {
		batchNonMembers := []string{"david", "eve"}
		proof := acc.NonMemProve(batchNonMembers)

		if len(proof.Elements) != len(batchNonMembers) {
			t.Errorf("Proof should contain %d elements, got %d", len(batchNonMembers), len(proof.Elements))
		}

		if !acc.VerifyNonMemProof(proof) {
			t.Error("Batch non-membership proof should be valid")
		}
	})

	// Test that NonMemProve panics for members
	for _, elem := range elements {
		t.Run("Member_"+elem+"_panics", func(t *testing.T) {
			defer func() {
				if r := recover(); r == nil {
					t.Errorf("NonMemProve should panic for member %s", elem)
				}
			}()
			acc.NonMemProve([]string{elem})
		})
	}

	// Test that NonMemProve panics for mixed batch with member
	t.Run("Mixed_batch_panics", func(t *testing.T) {
		defer func() {
			if r := recover(); r == nil {
				t.Error("NonMemProve should panic for batch with member")
			}
		}()
		mixedElements := []string{"david", "alice"}
		acc.NonMemProve(mixedElements)
	})
}

func TestSingleElement(t *testing.T) {
	acc := NewAccumulator(5)
	elements := []string{"alice"}
	acc.Commit(elements)

	proof := acc.MemProve([]string{"alice"})
	if !acc.VerifyMemProof(proof) {
		t.Error("Membership proof for single element failed")
	}

	nonMemProof := acc.NonMemProve([]string{"bob"})
	if !acc.VerifyNonMemProof(nonMemProof) {
		t.Error("Non-membership proof for single element accumulator should be valid")
	}
}

func TestProofConsistency(t *testing.T) {
	acc := NewAccumulator(10)
	elements := []string{"a", "b", "c"}
	acc.Commit(elements)

	elem := "a"
	proof1 := acc.MemProve([]string{elem})
	proof2 := acc.MemProve([]string{elem})

	if !proof1.Elements[0].Equal(proof2.Elements[0]) {
		t.Error("Multiple proofs for same element should have same element")
	}

	if !proof1.Witnesses[0].Equal(proof2.Witnesses[0]) {
		t.Error("Multiple proofs for same element should have same witness")
	}

	if !acc.VerifyMemProof(proof1) {
		t.Error("First proof should be valid")
	}
	if !acc.VerifyMemProof(proof2) {
		t.Error("Second proof should be valid")
	}
}

func TestStringToFrElement(t *testing.T) {
	testStrings := []string{"alice", "bob", "test123", ""}

	for _, s := range testStrings {
		elem1 := StringToFrElement(s)
		elem2 := StringToFrElement(s)

		if !elem1.Equal(elem2) {
			t.Errorf("Same string %s should produce same field element", s)
		}
	}

	elem1 := StringToFrElement("alice")
	elem2 := StringToFrElement("bob")
	if elem1.Equal(elem2) {
		t.Error("Different strings should produce different field elements")
	}
}

func TestMultipleElements(t *testing.T) {
	acc := NewAccumulator(20)
	elements := make([]string, 10)
	for i := 0; i < 10; i++ {
		elements[i] = string(rune('a' + i))
	}
	acc.Commit(elements)

	// Test membership proofs for all elements
	for _, elem := range elements {
		proof := acc.MemProve([]string{elem})
		if !acc.VerifyMemProof(proof) {
			t.Errorf("Membership proof failed for %s", elem)
		}
	}

	// Test batch proof for multiple elements
	t.Run("Batch_proof", func(t *testing.T) {
		batchElements := []string{"a", "b", "c", "d", "e"}
		proof := acc.MemProve(batchElements)
		if !acc.VerifyMemProof(proof) {
			t.Error("Batch membership proof failed")
		}
	})

	// Test that non-member causes panic
	t.Run("Non_member_panics", func(t *testing.T) {
		defer func() {
			if r := recover(); r == nil {
				t.Error("MemProve should panic for non-member")
			}
		}()
		nonMember := "z"
		acc.MemProve([]string{nonMember})
	})
}

func TestEmptyCommit(t *testing.T) {
	acc := NewAccumulator(5)
	initialDigest := new(curve.G1Affine).Set(acc.Digest)

	// Commit empty set
	acc.Commit([]string{})

	// Check if polynomial was created (constant polynomial)
	if len(acc.Polynomial) == 0 {
		t.Error("Polynomial should exist even for empty commit")
	}

	t.Logf("Digest changed: %v", !acc.Digest.Equal(initialDigest))
	t.Logf("Polynomial length: %d", len(acc.Polynomial))
}

func TestBatchProofs(t *testing.T) {
	acc := NewAccumulator(20)
	elements := []string{"alice", "bob", "charlie", "david", "eve", "frank"}
	acc.Commit(elements)

	t.Run("Batch_membership_proof", func(t *testing.T) {
		// Test proving membership for multiple elements at once
		batch := []string{"alice", "charlie", "eve"}
		proof := acc.MemProve(batch)

		if len(proof.Elements) != len(batch) {
			t.Errorf("Expected %d elements in proof, got %d", len(batch), len(proof.Elements))
		}

		if len(proof.Witnesses) != len(batch) {
			t.Errorf("Expected %d witnesses in proof, got %d", len(batch), len(proof.Witnesses))
		}

		if !acc.VerifyMemProof(proof) {
			t.Error("Batch membership proof verification failed")
		}
	})

	t.Run("Batch_non_membership_proof", func(t *testing.T) {
		// Test proving non-membership for multiple elements at once
		batch := []string{"george", "helen", "iris"}
		proof := acc.NonMemProve(batch)

		if len(proof.Elements) != len(batch) {
			t.Errorf("Expected %d elements in proof, got %d", len(batch), len(proof.Elements))
		}

		if len(proof.Alphas) != len(batch) {
			t.Errorf("Expected %d alphas in proof, got %d", len(batch), len(proof.Alphas))
		}

		if len(proof.G1Betas) != len(batch) {
			t.Errorf("Expected %d betas in proof, got %d", len(batch), len(proof.G1Betas))
		}

		if !acc.VerifyNonMemProof(proof) {
			t.Error("Batch non-membership proof verification should be valid")
		}
	})

	t.Run("All_elements_membership", func(t *testing.T) {
		// Test proving membership for all committed elements
		proof := acc.MemProve(elements)

		if !acc.VerifyMemProof(proof) {
			t.Error("Proof for all elements should be valid")
		}
	})

	t.Run("Empty_batch", func(t *testing.T) {
		// Test empty batch
		emptyProof := acc.MemProve([]string{})

		if len(emptyProof.Elements) != 0 {
			t.Error("Empty batch should produce empty proof")
		}

		// Empty proof should be valid (vacuous truth)
		if !acc.VerifyMemProof(emptyProof) {
			t.Error("Empty batch proof should be valid")
		}
	})
}
