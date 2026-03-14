package accumulator

import "testing"

func TestAccumulatorEndToEnd(t *testing.T) {
	acc := NewAccumulator(32)
	acc.Commit([]string{"alice", "bob", "charlie", "david", "eve"})

	memProof, err := acc.MemProveForMultipleElements([]string{"alice", "charlie"})
	if err != nil {
		t.Fatalf("MemProveForMultipleElements failed: %v", err)
	}
	nonMemProof, err := acc.NonMemProveForMultipleElements([]string{"zoe", "yvonne"})
	if err != nil {
		t.Fatalf("NonMemProveForMultipleElements failed: %v", err)
	}

	updateAcc := acc.Clone()
	updateMessage, err := updateAcc.AddBatchWithUpdate([]string{"frank", "grace"})
	if err != nil {
		t.Fatalf("AddBatchWithUpdate failed: %v", err)
	}
	memProof, err = acc.UpdateMembershipProof(memProof, updateMessage)
	if err != nil {
		t.Fatalf("UpdateMembershipProof failed: %v", err)
	}
	nonMemProof, err = acc.UpdateNonMembershipProof(nonMemProof, updateMessage)
	if err != nil {
		t.Fatalf("UpdateNonMembershipProof failed: %v", err)
	}
	if !updateAcc.VerifyMemProof(memProof) || !updateAcc.VerifyNonMemProof(nonMemProof) {
		t.Fatal("proofs should verify after synchronized additions")
	}

	finalAcc := updateAcc.Clone()
	deleteMessage, err := finalAcc.DeleteBatchWithUpdate([]string{"bob", "frank"})
	if err != nil {
		t.Fatalf("DeleteBatchWithUpdate failed: %v", err)
	}
	memProof, err = updateAcc.UpdateMembershipProof(memProof, deleteMessage)
	if err != nil {
		t.Fatalf("UpdateMembershipProof failed after deletions: %v", err)
	}
	nonMemProof, err = updateAcc.UpdateNonMembershipProof(nonMemProof, deleteMessage)
	if err != nil {
		t.Fatalf("UpdateNonMembershipProof failed after deletions: %v", err)
	}
	if !finalAcc.VerifyMemProof(memProof) || !finalAcc.VerifyNonMemProof(nonMemProof) {
		t.Fatal("proofs should verify after synchronized deletions")
	}
}
