package accumulator

import "testing"

func TestCommitAndCommitWithTau(t *testing.T) {
	tau, acc := NewAccumulatorWithTrapdoor(10)
	acc.Commit([]string{"alice", "bob", "alice"})

	if len(acc.Elements) != 2 {
		t.Fatalf("commit should deduplicate set elements, got %d", len(acc.Elements))
	}
	assertPolynomialVanishingAtNegativeElement(t, acc.Polynomial, "alice")
	assertPolynomialVanishingAtNegativeElement(t, acc.Polynomial, "bob")

	accWithTau := NewAccumulator(10)
	accWithTau.CommitWithTau([]string{"alice", "bob"}, tau)
	if !acc.Digest.Equal(accWithTau.Digest) {
		t.Fatal("Commit and CommitWithTau should agree on the digest")
	}
}

func TestSingleMembershipProof(t *testing.T) {
	acc := NewAccumulator(16)
	acc.Commit([]string{"alice", "bob", "charlie", "david"})

	proof, err := acc.MemProve("alice")
	if err != nil {
		t.Fatalf("MemProve failed: %v", err)
	}
	if !acc.VerifyMemProof(proof) {
		t.Fatal("single membership proof should verify")
	}
}

func TestSingleNonMembershipProof(t *testing.T) {
	acc := NewAccumulator(16)
	acc.Commit([]string{"alice", "bob", "charlie", "david"})

	proof, err := acc.NonMemProve("eve")
	if err != nil {
		t.Fatalf("NonMemProve failed: %v", err)
	}
	if !acc.VerifyNonMemProof(proof) {
		t.Fatal("single non-membership proof should verify")
	}
	if len(proof.AlphaPolynomial) != 1 {
		t.Fatal("single non-membership proof should carry a constant alpha polynomial")
	}
}
