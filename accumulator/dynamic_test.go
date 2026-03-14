package accumulator

import "testing"

func TestDynamicAddDelete(t *testing.T) {
	acc := NewAccumulator(16)
	acc.Commit([]string{"alice", "bob"})

	if err := acc.Add("charlie"); err != nil {
		t.Fatalf("Add failed: %v", err)
	}
	if !acc.Elements["charlie"] {
		t.Fatal("added element should be present")
	}
	if err := acc.Delete("alice"); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
	if acc.Elements["alice"] {
		t.Fatal("deleted element should not be present")
	}

	if err := acc.AddBatch([]string{"david", "eve"}); err != nil {
		t.Fatalf("AddBatch failed: %v", err)
	}
	if err := acc.DeleteBatch([]string{"david", "charlie"}); err != nil {
		t.Fatalf("DeleteBatch failed: %v", err)
	}

	if _, err := acc.MemProve("bob"); err != nil {
		t.Fatalf("remaining member should still be provable: %v", err)
	}
	if _, err := acc.NonMemProve("alice"); err != nil {
		t.Fatalf("deleted element should become provably absent: %v", err)
	}
}

func TestUpdateMessageCarriesIntermediateDigests(t *testing.T) {
	acc := NewAccumulator(16)
	acc.Commit([]string{"alice", "bob", "charlie"})

	message, err := acc.AddBatchWithUpdate([]string{"david", "eve"})
	if err != nil {
		t.Fatalf("AddBatchWithUpdate failed: %v", err)
	}
	if len(message.Events) != 2 {
		t.Fatalf("expected 2 update events, got %d", len(message.Events))
	}
	for i, event := range message.Events {
		if event.PrevDigest == nil || event.NextDigest == nil {
			t.Fatalf("event %d should contain both prev and next digests", i)
		}
	}
}

func TestMembershipProofUpdateWithBatchQuery(t *testing.T) {
	acc := NewAccumulator(16)
	acc.Commit([]string{"alice", "bob", "charlie", "david", "eve"})

	proof, err := acc.MemProveForMultipleElements([]string{"alice", "charlie"})
	if err != nil {
		t.Fatalf("MemProveForMultipleElements failed: %v", err)
	}

	messageAcc := acc.Clone()
	message, err := messageAcc.AddBatchWithUpdate([]string{"frank", "grace"})
	if err != nil {
		t.Fatalf("AddBatchWithUpdate failed: %v", err)
	}
	updated, err := acc.UpdateMembershipProof(proof, message)
	if err != nil {
		t.Fatalf("UpdateMembershipProof failed after additions: %v", err)
	}
	if !messageAcc.VerifyMemProof(updated) {
		t.Fatal("updated batch membership proof should verify after additions")
	}

	deleteMsgAcc := messageAcc.Clone()
	deleteMessage, err := deleteMsgAcc.DeleteBatchWithUpdate([]string{"bob", "frank"})
	if err != nil {
		t.Fatalf("DeleteBatchWithUpdate failed: %v", err)
	}
	updatedAgain, err := messageAcc.UpdateMembershipProof(updated, deleteMessage)
	if err != nil {
		t.Fatalf("UpdateMembershipProof failed after deletions: %v", err)
	}
	if !deleteMsgAcc.VerifyMemProof(updatedAgain) {
		t.Fatal("updated batch membership proof should verify after deletions")
	}
}

func TestNonMembershipProofUpdateWithBatchQuery(t *testing.T) {
	acc := NewAccumulator(16)
	acc.Commit([]string{"alice", "bob", "charlie", "david"})

	proof, err := acc.NonMemProveForMultipleElements([]string{"zoe", "yvonne"})
	if err != nil {
		t.Fatalf("NonMemProveForMultipleElements failed: %v", err)
	}

	messageAcc := acc.Clone()
	addMessage, err := messageAcc.AddBatchWithUpdate([]string{"erin", "frank"})
	if err != nil {
		t.Fatalf("AddBatchWithUpdate failed: %v", err)
	}
	updated, err := acc.UpdateNonMembershipProof(proof, addMessage)
	if err != nil {
		t.Fatalf("UpdateNonMembershipProof failed after additions: %v", err)
	}
	if !messageAcc.VerifyNonMemProof(updated) {
		t.Fatal("updated batch non-membership proof should verify after additions")
	}

	deleteMsgAcc := messageAcc.Clone()
	deleteMessage, err := deleteMsgAcc.DeleteBatchWithUpdate([]string{"frank", "alice"})
	if err != nil {
		t.Fatalf("DeleteBatchWithUpdate failed: %v", err)
	}
	updatedAgain, err := messageAcc.UpdateNonMembershipProof(updated, deleteMessage)
	if err != nil {
		t.Fatalf("UpdateNonMembershipProof failed after deletions: %v", err)
	}
	if !deleteMsgAcc.VerifyNonMemProof(updatedAgain) {
		t.Fatal("updated batch non-membership proof should verify after deletions")
	}
}
