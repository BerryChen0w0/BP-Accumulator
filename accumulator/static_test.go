package accumulator

import (
	"fmt"
	"testing"

	"github.com/berrychen0w0/bp-accumulator/polynomial"
	curve "github.com/consensys/gnark-crypto/ecc/bn254"
	fr "github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

func TestCommit(t *testing.T) {
	_, acc := NewAccumulator(10)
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
	_, acc := NewAccumulator(10)
	elements := []string{"alice", "bob", "charlie", "david"}
	acc.Commit(elements)

	// Test single element proofs
	for _, elem := range elements {
		t.Run("Member_"+elem, func(t *testing.T) {
			proof, err := acc.MemProve([]string{elem})
			if err != nil {
				t.Fatalf("MemProve failed: %v", err)
			}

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
		proof, err := acc.MemProve(batchElements)
		if err != nil {
			t.Fatalf("MemProve failed: %v", err)
		}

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

	// Test that MemProve returns error for non-member
	t.Run("Non_member_error", func(t *testing.T) {
		nonMember := "eve"
		_, err := acc.MemProve([]string{nonMember})
		if err == nil {
			t.Error("MemProve should return error for non-member")
		}
	})

	// Test that MemProve returns error for mixed batch with non-member
	t.Run("Mixed_batch_error", func(t *testing.T) {
		mixedElements := []string{"alice", "eve"}
		_, err := acc.MemProve(mixedElements)
		if err == nil {
			t.Error("MemProve should return error for batch with non-member")
		}
	})
}

func TestNonMemProveAndVerify(t *testing.T) {
	_, acc := NewAccumulator(10)
	elements := []string{"alice", "bob", "charlie"}
	acc.Commit(elements)

	// Test single non-member proofs
	nonMembers := []string{"david", "eve", "frank"}
	for _, elem := range nonMembers {
		t.Run("NonMember_"+elem, func(t *testing.T) {
			proof, err := acc.NonMemProve([]string{elem})
			if err != nil {
				t.Fatalf("NonMemProve failed: %v", err)
			}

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
		proof, err := acc.NonMemProve(batchNonMembers)
		if err != nil {
			t.Fatalf("NonMemProve failed: %v", err)
		}

		if len(proof.Elements) != len(batchNonMembers) {
			t.Errorf("Proof should contain %d elements, got %d", len(batchNonMembers), len(proof.Elements))
		}

		if !acc.VerifyNonMemProof(proof) {
			t.Error("Batch non-membership proof should be valid")
		}
	})

	// Test that NonMemProve returns error for members
	for _, elem := range elements {
		t.Run("Member_"+elem+"_error", func(t *testing.T) {
			_, err := acc.NonMemProve([]string{elem})
			if err == nil {
				t.Errorf("NonMemProve should return error for member %s", elem)
			}
		})
	}

	// Test that NonMemProve returns error for mixed batch with member
	t.Run("Mixed_batch_error", func(t *testing.T) {
		mixedElements := []string{"david", "alice"}
		_, err := acc.NonMemProve(mixedElements)
		if err == nil {
			t.Error("NonMemProve should return error for batch with member")
		}
	})
}

func TestSingleElement(t *testing.T) {
	_, acc := NewAccumulator(5)
	elements := []string{"alice"}
	acc.Commit(elements)

	proof, err := acc.MemProve([]string{"alice"})
	if err != nil {
		t.Fatalf("MemProve failed: %v", err)
	}
	if !acc.VerifyMemProof(proof) {
		t.Error("Membership proof for single element failed")
	}

	nonMemProof, err := acc.NonMemProve([]string{"bob"})
	if err != nil {
		t.Fatalf("NonMemProve failed: %v", err)
	}
	if !acc.VerifyNonMemProof(nonMemProof) {
		t.Error("Non-membership proof for single element accumulator should be valid")
	}
}

func TestProofConsistency(t *testing.T) {
	_, acc := NewAccumulator(10)
	elements := []string{"a", "b", "c"}
	acc.Commit(elements)

	elem := "a"
	proof1, err := acc.MemProve([]string{elem})
	if err != nil {
		t.Fatalf("MemProve failed: %v", err)
	}
	proof2, err := acc.MemProve([]string{elem})
	if err != nil {
		t.Fatalf("MemProve failed: %v", err)
	}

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
	_, acc := NewAccumulator(20)
	elements := make([]string, 10)
	for i := 0; i < 10; i++ {
		elements[i] = string(rune('a' + i))
	}
	acc.Commit(elements)

	// Test membership proofs for all elements
	for _, elem := range elements {
		proof, err := acc.MemProve([]string{elem})
		if err != nil {
			t.Fatalf("MemProve failed for %s: %v", elem, err)
		}
		if !acc.VerifyMemProof(proof) {
			t.Errorf("Membership proof failed for %s", elem)
		}
	}

	// Test batch proof for multiple elements
	t.Run("Batch_proof", func(t *testing.T) {
		batchElements := []string{"a", "b", "c", "d", "e"}
		proof, err := acc.MemProve(batchElements)
		if err != nil {
			t.Fatalf("MemProve failed: %v", err)
		}
		if !acc.VerifyMemProof(proof) {
			t.Error("Batch membership proof failed")
		}
	})

	// Test that non-member returns error
	t.Run("Non_member_error", func(t *testing.T) {
		nonMember := "z"
		_, err := acc.MemProve([]string{nonMember})
		if err == nil {
			t.Error("MemProve should return error for non-member")
		}
	})
}

func TestEmptyCommit(t *testing.T) {
	_, acc := NewAccumulator(5)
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
	_, acc := NewAccumulator(20)
	elements := []string{"alice", "bob", "charlie", "david", "eve", "frank"}
	acc.Commit(elements)

	t.Run("Batch_membership_proof", func(t *testing.T) {
		// Test proving membership for multiple elements at once
		batch := []string{"alice", "charlie", "eve"}
		proof, err := acc.MemProve(batch)
		if err != nil {
			t.Fatalf("MemProve failed: %v", err)
		}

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
		proof, err := acc.NonMemProve(batch)
		if err != nil {
			t.Fatalf("NonMemProve failed: %v", err)
		}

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
		proof, err := acc.MemProve(elements)
		if err != nil {
			t.Fatalf("MemProve failed: %v", err)
		}

		if !acc.VerifyMemProof(proof) {
			t.Error("Proof for all elements should be valid")
		}
	})

	t.Run("Empty_batch", func(t *testing.T) {
		// Test empty batch
		emptyProof, err := acc.MemProve([]string{})
		if err != nil {
			t.Fatalf("MemProve failed for empty batch: %v", err)
		}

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
	_, acc := NewAccumulator(10)
	elements := []string{"alice", "bob", "charlie"}
	acc.Commit(elements)

	t.Run("Single_nonmember_new_impl", func(t *testing.T) {
		nonMember := "david"
		proof, err := acc.NonMemProve([]string{nonMember})
		if err != nil {
			t.Fatalf("NonMemProve failed: %v", err)
		}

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
		proof, err := acc.NonMemProve(nonMembers)
		if err != nil {
			t.Fatalf("NonMemProve failed: %v", err)
		}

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
		proof, err := acc.NonMemProve([]string{nonMember})
		if err != nil {
			t.Fatalf("NonMemProve failed: %v", err)
		}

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
			proof, err := acc.NonMemProve([]string{nm})
			if err != nil {
				t.Fatalf("NonMemProve failed for %s: %v", nm, err)
			}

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

		proof, err := acc.NonMemProve(largeNonMembers)
		if err != nil {
			t.Fatalf("NonMemProve failed: %v", err)
		}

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
	_, acc := NewAccumulator(10)
	acc.Commit([]string{"a", "b", "c"})

	nonMember := "z"

	// 生成两次证明
	proof1, err := acc.NonMemProve([]string{nonMember})
	if err != nil {
		t.Fatalf("NonMemProve failed: %v", err)
	}
	proof2, err := acc.NonMemProve([]string{nonMember})
	if err != nil {
		t.Fatalf("NonMemProve failed: %v", err)
	}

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
			_, acc := NewAccumulator(size)

			// Commit a few elements (less than max size)
			numElements := min(size/2, 10)
			elements := make([]string, numElements)
			for i := 0; i < numElements; i++ {
				elements[i] = fmt.Sprintf("elem_%d", i)
			}
			acc.Commit(elements)

			// Test membership proof
			if numElements > 0 {
				memProof, err := acc.MemProve([]string{elements[0]})
				if err != nil {
					t.Fatalf("MemProve failed: %v", err)
				}
				if !acc.VerifyMemProof(memProof) {
					t.Errorf("Membership proof failed for size %d", size)
				}
			}

			// Test non-membership proof
			nonMemProof, err := acc.NonMemProve([]string{"nonmember"})
			if err != nil {
				t.Fatalf("NonMemProve failed: %v", err)
			}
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

// TestBezoutIdentityVerification 测试 Bezout 恒等式
// 对于非成员 y，验证：P(s) * alpha + Q(s) * (s-y) * (-alpha) = 1
func TestBezoutIdentityVerification(t *testing.T) {
	_, acc := NewAccumulator(10)
	elements := []string{"alice", "bob", "charlie"}
	acc.Commit(elements)

	nonMember := "david"
	proof, err := acc.NonMemProve([]string{nonMember})
	if err != nil {
		t.Fatalf("NonMemProve failed: %v", err)
	}

	// 验证数学恒等式
	// 在新实现中：
	// alpha = 1/r, where r = P(y)
	// beta_commitment = g1^{-Q(s)/r}
	// 验证等式: e(Acc^alpha, g2) * e(beta, g2^{s-y}) * e(-g1, g2) = 1

	// 检查 alpha 不为零
	if proof.Alphas[0].IsZero() {
		t.Error("Alpha should not be zero for non-member")
	}

	// 验证证明
	if !acc.VerifyNonMemProof(proof) {
		t.Error("Non-membership proof should be valid")
	}
}

// TestGCDImplementationCorrectness 测试 GCD 实现的正确性
func TestGCDImplementationCorrectness(t *testing.T) {
	_, acc := NewAccumulator(10)
	elements := []string{"a", "b", "c", "d"}
	acc.Commit(elements)

	t.Run("Verify_division_correctness", func(t *testing.T) {
		nonMember := "z"
		elem := StringToFrElement(nonMember)

		// 手动执行除法
		quotient, remainder := polynomial.DivideByLinearPolyWithRemainder(acc.Polynomial, elem)

		// 验证：P(X) = Q(X) * (X - y) + r
		// 在 X = y 处：P(y) = r
		polyAtY := polynomial.EvaluatePolynomial(acc.Polynomial, elem)

		if !polyAtY.Equal(remainder) {
			t.Error("Remainder should equal P(y)")
		}

		// 验证余数不为零（非成员）
		if remainder.IsZero() {
			t.Error("Remainder should be non-zero for non-member")
		}

		// 验证商的次数
		expectedQuotientDegree := len(acc.Polynomial) - 2 // 多项式次数 - 1
		if len(quotient) != expectedQuotientDegree+1 {
			t.Errorf("Quotient degree should be %d, got %d",
				expectedQuotientDegree, len(quotient)-1)
		}
	})

	t.Run("Verify_alpha_and_beta_relationship", func(t *testing.T) {
		nonMember := "test"
		proof, err := acc.NonMemProve([]string{nonMember})
		if err != nil {
			t.Fatalf("NonMemProve failed: %v", err)
		}

		elem := StringToFrElement(nonMember)
		quotient, remainder := polynomial.DivideByLinearPolyWithRemainder(acc.Polynomial, elem)

		// alpha 应该等于 1/remainder
		expectedAlpha := new(fr.Element).Inverse(remainder)
		if !proof.Alphas[0].Equal(expectedAlpha) {
			t.Error("Alpha should equal 1/remainder")
		}

		// beta 应该是 -Q(s) * alpha 的承诺
		// 即：MultiplyByScalar(quotient, -alpha)
		negAlpha := new(fr.Element).Neg(expectedAlpha)
		scaledQuotient := polynomial.MultiplyByScalar(quotient, negAlpha)

		// 检查长度
		if len(scaledQuotient) != len(quotient) {
			t.Error("Scaled quotient should have same length as original")
		}

		// 验证 beta commitment 非零
		if proof.G1Betas[0].IsInfinity() {
			t.Error("Beta commitment should not be infinity")
		}
	})
}

// TestNonMemProofWithZeroRemainder 测试当试图为成员生成非成员证明时的错误处理
func TestNonMemProofWithZeroRemainder(t *testing.T) {
	_, acc := NewAccumulator(10)
	elements := []string{"alice", "bob", "charlie"}
	acc.Commit(elements)

	// 尝试为成员生成非成员证明
	_, err := acc.NonMemProve([]string{"alice"})
	if err == nil {
		t.Error("NonMemProve should return error for member")
	}

	// 验证错误消息
	expectedErrMsg := "element alice is in accumulator"
	if err.Error() != expectedErrMsg {
		t.Errorf("Expected error message '%s', got '%s'", expectedErrMsg, err.Error())
	}
}

// TestMemProofErrorHandling 测试成员证明的错误处理
func TestMemProofErrorHandling(t *testing.T) {
	_, acc := NewAccumulator(10)
	elements := []string{"alice", "bob"}
	acc.Commit(elements)

	t.Run("Single_nonmember_error", func(t *testing.T) {
		_, err := acc.MemProve([]string{"charlie"})
		if err == nil {
			t.Error("MemProve should return error for non-member")
		}
	})

	t.Run("Batch_with_one_nonmember_error", func(t *testing.T) {
		_, err := acc.MemProve([]string{"alice", "charlie"})
		if err == nil {
			t.Error("MemProve should return error when batch contains non-member")
		}
	})

	t.Run("All_nonmembers_error", func(t *testing.T) {
		_, err := acc.MemProve([]string{"charlie", "david"})
		if err == nil {
			t.Error("MemProve should return error for all non-members")
		}
	})
}
