package accumulator

import "testing"

func TestAggregation(t *testing.T) {
	acc := NewAccumulator(16)
	acc.Commit([]string{"alice", "bob", "charlie", "david"})

	memAlice, _ := acc.MemProve("alice")
	memCharlie, _ := acc.MemProve("charlie")
	aggregatedMem, err := acc.AggregateMembershipProofs([]*MemProof{memAlice, memCharlie})
	if err != nil {
		t.Fatalf("AggregateMembershipProofs failed: %v", err)
	}
	if !acc.VerifyMemProof(aggregatedMem) {
		t.Fatal("aggregated membership proof should verify")
	}
	if len(aggregatedMem.WitnessPolynomial) == 0 {
		t.Fatal("aggregated membership proof should preserve witness polynomial when inputs have it")
	}

	nonMemEve, _ := acc.NonMemProve("eve")
	nonMemFrank, _ := acc.NonMemProve("frank")
	aggregatedNonMem, err := acc.AggregateNonMembershipProofs([]*NonMemProof{nonMemEve, nonMemFrank})
	if err != nil {
		t.Fatalf("AggregateNonMembershipProofs failed: %v", err)
	}
	if !acc.VerifyNonMemProof(aggregatedNonMem) {
		t.Fatal("aggregated non-membership proof should verify")
	}
}
