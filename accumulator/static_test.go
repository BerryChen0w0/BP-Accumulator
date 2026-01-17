package accumulator

import (
	"fmt"
	"testing"

	"github.com/berrychen0w0/bp-accumulator/polynomial"
	curve "github.com/consensys/gnark-crypto/ecc/bn254"
	fr "github.com/consensys/gnark-crypto/ecc/bn254/fr"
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

func TestNonMemProofWithNewImplementation(t *testing.T) {
	// 测试新的 NonMemProve 实现（使用 MultiplyByScalar 和 DivideByLinearPolyWithRemainder）
	acc := NewAccumulator(10)
	elements := []string{"alice", "bob", "charlie"}
	acc.Commit(elements)

	t.Run("Single_nonmember_new_impl", func(t *testing.T) {
		nonMember := "david"
		proof := acc.NonMemProve([]string{nonMember})

		// 检查证明结构
		if len(proof.Elements) != 1 {
			t.Errorf("Expected 1 element, got %d", len(proof.Elements))
		}
		if len(proof.Alphas) != 1 {
			t.Errorf("Expected 1 alpha, got %d", len(proof.Alphas))
		}
		if len(proof.G1Betas) != 1 {
			t.Errorf("Expected 1 beta, got %d", len(proof.G1Betas))
		}

		// Alpha 应该是 1/r，其中 r = P(y)
		// 验证 alpha 不为零（因为是非成员）
		if proof.Alphas[0].IsZero() {
			t.Error("Alpha should not be zero for non-member")
		}

		// 验证证明
		if !acc.VerifyNonMemProof(proof) {
			t.Error("Non-membership proof should be valid with new implementation")
		}
	})

	t.Run("Batch_nonmember_new_impl", func(t *testing.T) {
		nonMembers := []string{"david", "eve", "frank"}
		proof := acc.NonMemProve(nonMembers)

		if len(proof.Elements) != len(nonMembers) {
			t.Errorf("Expected %d elements, got %d", len(nonMembers), len(proof.Elements))
		}

		// 所有 alpha 都应该非零
		for i, alpha := range proof.Alphas {
			if alpha.IsZero() {
				t.Errorf("Alpha[%d] should not be zero for non-member", i)
			}
		}

		// 验证批量证明
		if !acc.VerifyNonMemProof(proof) {
			t.Error("Batch non-membership proof should be valid with new implementation")
		}
	})

	t.Run("Verify_alpha_computation", func(t *testing.T) {
		// 验证 alpha 的计算是否正确
		// alpha 应该等于 1/P(y)，其中 y 是非成员元素
		nonMember := "test_element"
		elem := StringToFrElement(nonMember)

		// 手动计算 P(y)
		polyValue := polynomial.EvaluatePolynomial(acc.Polynomial, elem)

		// 生成证明
		proof := acc.NonMemProve([]string{nonMember})

		// alpha 应该是 1/polyValue
		expectedAlpha := new(fr.Element).Inverse(polyValue)

		if !proof.Alphas[0].Equal(expectedAlpha) {
			t.Errorf("Alpha computation incorrect: got %s, expected %s",
				proof.Alphas[0].String(), expectedAlpha.String())
		}
	})

	t.Run("Multiple_sequential_proofs", func(t *testing.T) {
		// 测试连续生成多个证明
		nonMembers := []string{"x1", "x2", "x3", "x4", "x5"}

		for _, nm := range nonMembers {
			proof := acc.NonMemProve([]string{nm})

			if !acc.VerifyNonMemProof(proof) {
				t.Errorf("Non-membership proof for %s failed", nm)
			}
		}
	})

	t.Run("Large_batch_nonmember", func(t *testing.T) {
		// 测试大批量非成员证明
		largeNonMembers := make([]string, 20)
		for i := 0; i < 20; i++ {
			largeNonMembers[i] = fmt.Sprintf("nonmember_%d", i)
		}

		proof := acc.NonMemProve(largeNonMembers)

		if len(proof.Elements) != 20 {
			t.Errorf("Expected 20 elements in proof, got %d", len(proof.Elements))
		}

		if !acc.VerifyNonMemProof(proof) {
			t.Error("Large batch non-membership proof should be valid")
		}
	})
}

func TestNonMemProofConsistency(t *testing.T) {
	// 测试证明的一致性：相同的输入应该产生相同的证明
	acc := NewAccumulator(10)
	acc.Commit([]string{"a", "b", "c"})

	nonMember := "z"

	// 生成两次证明
	proof1 := acc.NonMemProve([]string{nonMember})
	proof2 := acc.NonMemProve([]string{nonMember})

	// 检查元素相同
	if !proof1.Elements[0].Equal(proof2.Elements[0]) {
		t.Error("Elements should be identical")
	}

	// 检查 alpha 相同
	if !proof1.Alphas[0].Equal(proof2.Alphas[0]) {
		t.Error("Alphas should be identical")
	}

	// 检查 beta 相同
	if !proof1.G1Betas[0].Equal(proof2.G1Betas[0]) {
		t.Error("G1Betas should be identical")
	}

	// 两个证明都应该有效
	if !acc.VerifyNonMemProof(proof1) {
		t.Error("Proof1 should be valid")
	}
	if !acc.VerifyNonMemProof(proof2) {
		t.Error("Proof2 should be valid")
	}
}

func TestDifferentAccumulatorSizes(t *testing.T) {
	// 测试不同大小的累加器
	sizes := []int{5, 10, 50, 100}

	for _, size := range sizes {
		t.Run(fmt.Sprintf("Size_%d", size), func(t *testing.T) {
			acc := NewAccumulator(size)

			// Commit a few elements (less than max size)
			numElements := min(size/2, 10)
			elements := make([]string, numElements)
			for i := 0; i < numElements; i++ {
				elements[i] = fmt.Sprintf("elem_%d", i)
			}
			acc.Commit(elements)

			// Test membership proof
			if numElements > 0 {
				memProof := acc.MemProve([]string{elements[0]})
				if !acc.VerifyMemProof(memProof) {
					t.Errorf("Membership proof failed for size %d", size)
				}
			}

			// Test non-membership proof
			nonMemProof := acc.NonMemProve([]string{"nonmember"})
			if !acc.VerifyNonMemProof(nonMemProof) {
				t.Errorf("Non-membership proof failed for size %d", size)
			}
		})
	}
}

// 辅助函数
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
