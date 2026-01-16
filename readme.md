# BP-Accumulator

A Go implementation of Bilinear Pairing (BP) based cryptographic accumulator using KZG commitments on the BN254 curve.

## Features

- ✅ **Static Accumulator**: Commit to a set of elements and generate membership/non-membership proofs
- ✅ **Polynomial Operations**: Efficient polynomial arithmetic for accumulator mathematics
- ✅ **KZG Commitments**: Polynomial commitment scheme for accumulator digests
- ✅ **Batch Proofs**: Support for proving multiple elements simultaneously

## Installation

```bash
go get github.com/berrychen0w0/bp-accumulator
```

## Quick Start

```go
package main

import (
    "fmt"
    "github.com/berrychen0w0/bp-accumulator/accumulator"
)

func main() {
    // Create accumulator
    acc := accumulator.NewAccumulator(100)
    
    // Commit elements
    acc.Commit([]string{"alice", "bob", "charlie"})
    
    // Generate and verify membership proof
    proof := acc.MemProve([]string{"alice"})
    if acc.VerifyMemProof(proof) {
        fmt.Println("✓ Membership proof verified")
    }
    
    // Generate and verify non-membership proof
    nonMemProof := acc.NonMemProve([]string{"david"})
    if acc.VerifyNonMemProof(nonMemProof) {
        fmt.Println("✓ Non-membership proof verified")
    }
}
```

## API Overview

### Accumulator Package

```go
// Create accumulator
acc := accumulator.NewAccumulator(maxsize int) 

// Commit elements
acc.Commit(elements []string)

// Membership proofs
memProof := acc.MemProve(elements []string)
isValid := acc.VerifyMemProof(proof *MemProof)

// Non-membership proofs
nonMemProof := acc.NonMemProve(elements []string)
isValid := acc.VerifyNonMemProof(proof *NonMemProof)
```

### Polynomial Package

```go
import "github.com/berrychen0w0/bp-accumulator/polynomial"

// Evaluate, multiply, divide polynomials
result := polynomial.EvaluatePolynomial(poly, x)
product := polynomial.MultiplyPolynomials(a, b)
quotient := polynomial.DividePolynomial(dividend, divisor)

// Interpolation
poly := polynomial.LagrangeInterpolation(points, values)
poly := polynomial.ComputePolynomialFromRoots(roots)
```

## Testing

```bash
# Run all tests with coverage
go test ./... -cover

# Output:
# accumulator: 85.5% coverage
# polynomial:  93.0% coverage
```

## Technical Details

- **Curve**: BN254 (Barreto-Naehrig)
- **Accumulator Form**: P(X) = ∏(X - xᵢ)
- **Membership Proof**: P(X) = (X - x)·w(X)
- **Non-Membership Proof**: P(X) = Q(X)(X - y) + r, where r ≠ 0

## Project Status

- [x] KZG commitment implementation
- [x] Static accumulator with batch proofs
- [x] Membership and non-membership proofs
- [ ] Dynamic version (add/delete elements)
- [ ] Proof aggregation

## Reference

Based on CCS22 paper concepts

## Dependencies

- [gnark-crypto v0.19.2](https://github.com/consensys/gnark-crypto)
