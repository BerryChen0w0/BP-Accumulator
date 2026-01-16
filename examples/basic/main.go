package main

import (
	"fmt"

	"github.com/berrychen0w0/bp-accumulator/accumulator"
)

func main() {
	fmt.Println("=== BP-Accumulator Example ===")
	fmt.Println()

	// 1. Create accumulator
	fmt.Println("1. Creating accumulator with max size 100...")
	acc := accumulator.NewAccumulator(100)

	// 2. Commit elements
	elements := []string{"alice", "bob", "charlie", "david"}
	fmt.Printf("2. Committing elements: %v\n", elements)
	acc.Commit(elements)
	fmt.Printf("   Accumulator digest: %s\n\n", acc.Digest.String()[:50]+"...")

	// 3. Membership proof - single element
	fmt.Println("3. Testing membership proof for 'alice'...")
	memProof := acc.MemProve([]string{"alice"})
	if acc.VerifyMemProof(memProof) {
		fmt.Println("   ✓ Membership proof verified!")
	} else {
		fmt.Println("   ✗ Membership proof failed")
	}

	// 4. Membership proof - batch
	fmt.Println("\n4. Testing batch membership proof for ['alice', 'bob']...")
	batchMemProof := acc.MemProve([]string{"alice", "bob"})
	if acc.VerifyMemProof(batchMemProof) {
		fmt.Println("   ✓ Batch membership proof verified!")
	} else {
		fmt.Println("   ✗ Batch membership proof failed")
	}

	// 5. Non-membership proof - single element
	fmt.Println("\n5. Testing non-membership proof for 'eve'...")
	nonMemProof := acc.NonMemProve([]string{"eve"})
	if acc.VerifyNonMemProof(nonMemProof) {
		fmt.Println("   ✓ Non-membership proof verified!")
	} else {
		fmt.Println("   ✗ Non-membership proof failed")
	}

	// 6. Non-membership proof - batch
	fmt.Println("\n6. Testing batch non-membership proof for ['eve', 'frank']...")
	batchNonMemProof := acc.NonMemProve([]string{"eve", "frank"})
	if acc.VerifyNonMemProof(batchNonMemProof) {
		fmt.Println("   ✓ Batch non-membership proof verified!")
	} else {
		fmt.Println("   ✗ Batch non-membership proof failed")
	}

	// 7. Invalid cases (will panic if uncommented)
	fmt.Println("\n7. Invalid operations:")
	fmt.Println("   - MemProve for non-member would panic")
	fmt.Println("   - NonMemProve for member would panic")

	fmt.Println("\n=== Example Complete ===")
}
