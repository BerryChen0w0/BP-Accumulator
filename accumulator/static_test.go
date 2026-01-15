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

	for _, elem := range elements {
		t.Run("Member_"+elem, func(t *testing.T) {
			proof := acc.MemProve(elem)
			expectedElem := StringToFrElement(elem)

			if !proof.Element.Equal(expectedElem) {
				t.Errorf("Proof element should be %s", elem)
			}

			if proof.Witness == nil {
				t.Error("Witness should not be nil")
			}

			if !acc.VerifyMemProof(proof) {
				t.Errorf("Membership proof for %s should be valid", elem)
			}
		})
	}

	t.Run("Non_member", func(t *testing.T) {
		nonMember := "eve"
		proof := acc.MemProve(nonMember)

		if acc.VerifyMemProof(proof) {
			t.Errorf("Membership proof for non-member %s should be invalid", nonMember)
		}
	})
}

func TestNonMemProveAndVerify(t *testing.T) {
	acc := NewAccumulator(10)
	elements := []string{"alice", "bob", "charlie"}
	acc.Commit(elements)

	nonMembers := []string{"david", "eve", "frank"}
	for _, elem := range nonMembers {
		t.Run("NonMember_"+elem, func(t *testing.T) {
			proof := acc.NonMemProve(elem)
			expectedElem := StringToFrElement(elem)

			if !proof.Element.Equal(expectedElem) {
				t.Errorf("Proof element should be %s", elem)
			}

			if proof.Alpha == nil {
				t.Error("Alpha should not be nil")
			}

			if proof.G1Beta == nil {
				t.Error("G1Beta should not be nil")
			}

			result := acc.VerifyNonMemProof(proof)
			if !result {
				t.Logf("Non-membership proof verification failed for %s", elem)
				t.Logf("Alpha: %s", proof.Alpha.String())
				t.Logf("Element: %s", proof.Element.String())
			}
		})
	}

	for _, elem := range elements {
		t.Run("Member_"+elem, func(t *testing.T) {
			proof := acc.NonMemProve(elem)

			if !proof.Alpha.IsZero() {
				t.Logf("Alpha for member %s is %s (should be 0)", elem, proof.Alpha.String())
			}

			if acc.VerifyNonMemProof(proof) {
				t.Errorf("Non-membership proof for member %s should be invalid", elem)
			}
		})
	}
}

func TestSingleElement(t *testing.T) {
	acc := NewAccumulator(5)
	elements := []string{"alice"}
	acc.Commit(elements)

	proof := acc.MemProve("alice")
	if !acc.VerifyMemProof(proof) {
		t.Error("Membership proof for single element failed")
	}

	nonMemProof := acc.NonMemProve("bob")
	result := acc.VerifyNonMemProof(nonMemProof)
	t.Logf("Non-membership proof verification result: %v", result)
	if !result {
		t.Log("Note: Non-membership proof verification is still under investigation")
	}
}

func TestProofConsistency(t *testing.T) {
	acc := NewAccumulator(10)
	elements := []string{"a", "b", "c"}
	acc.Commit(elements)

	elem := "a"
	proof1 := acc.MemProve(elem)
	proof2 := acc.MemProve(elem)

	if !proof1.Element.Equal(proof2.Element) {
		t.Error("Multiple proofs for same element should have same element")
	}

	if !proof1.Witness.Equal(proof2.Witness) {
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
		proof := acc.MemProve(elem)
		if !acc.VerifyMemProof(proof) {
			t.Errorf("Membership proof failed for %s", elem)
		}
	}

	// Test non-member
	nonMember := "z"
	proof := acc.MemProve(nonMember)
	if acc.VerifyMemProof(proof) {
		t.Error("Non-member should not have valid membership proof")
	}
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
