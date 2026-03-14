package accumulator

import "testing"

func TestBatchMembershipProof(t *testing.T) {
	acc := NewAccumulator(16)
	acc.Commit([]string{"alice", "bob", "charlie", "david"})

	proof, err := acc.MemProveForMultipleElements([]string{"alice", "charlie"})
	if err != nil {
		t.Fatalf("MemProveForMultipleElements failed: %v", err)
	}
	if len(proof.WitnessPolynomial) == 0 {
		t.Fatal("batch membership proof should retain witness polynomial for updates")
	}
	if !acc.BatchMemVerify(proof) {
		t.Fatal("batch membership proof should verify")
	}
}

func TestBatchNonMembershipProof(t *testing.T) {
	acc := NewAccumulator(16)
	acc.Commit([]string{"alice", "bob", "charlie", "david"})

	proof, err := acc.NonMemProveForMultipleElements([]string{"eve", "frank"})
	if err != nil {
		t.Fatalf("NonMemProveForMultipleElements failed: %v", err)
	}
	if len(proof.AlphaPolynomial) == 0 {
		t.Fatal("batch non-membership proof should retain alpha polynomial for updates")
	}
	if !acc.BatchNonMemVerify(proof) {
		t.Fatal("batch non-membership proof should verify")
	}
}
