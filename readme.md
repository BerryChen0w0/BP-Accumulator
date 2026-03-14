# BP-Accumulator

`BP-Accumulator` is a Go implementation of a bilinear-pairing accumulator built on BN254 and KZG-style commitments. The repository is intended to be a reasonably complete, testable implementation of the algebraic core of bilinear accumulators, including static proofs, dynamic updates, batching, and aggregation.

The implementation uses the characteristic-polynomial convention

$$
f_X(T)=\prod_{x\in X}(T+x),
$$

and keeps the notation consistent across the code and the algorithm document.

## Features

- Static accumulator setup and digest computation
- Single-element and batch membership proofs
- Single-element and batch non-membership proofs
- Membership and non-membership proof aggregation
- Dynamic `add` / `delete` operations
- `UpdateMessage`-driven proof updates
- Unit tests and end-to-end integration tests

## Repository Layout

- [accumulator](/Users/berry/Documents/GitHub/BerryChen0w0/BP-Accumulator/accumulator): accumulator logic, dynamic updates, batching, aggregation, and tests
- [polynomial](/Users/berry/Documents/GitHub/BerryChen0w0/BP-Accumulator/polynomial): polynomial arithmetic over `bn254/fr`
- [kzg](/Users/berry/Documents/GitHub/BerryChen0w0/BP-Accumulator/kzg): KZG helper routines
- [BP_ACCUMULATOR_ALGORITHMS.md](/Users/berry/Documents/GitHub/BerryChen0w0/BP-Accumulator/BP_ACCUMULATOR_ALGORITHMS.md): complete algorithm and formula reference
- [USAGE.md](/Users/berry/Documents/GitHub/BerryChen0w0/BP-Accumulator/USAGE.md): practical API usage guide
- [TODO.md](/Users/berry/Documents/GitHub/BerryChen0w0/BP-Accumulator/TODO.md): open follow-up work

## Quick Start

```bash
go test ./...
```

```go
package main

import (
	"fmt"

	"github.com/berrychen0w0/bp-accumulator/accumulator"
)

func main() {
	acc := accumulator.NewAccumulator(64)
	acc.Commit([]string{"alice", "bob", "charlie"})

	memProof, err := acc.MemProveForMultipleElements([]string{"alice", "charlie"})
	if err != nil {
		panic(err)
	}
	fmt.Println("membership valid:", acc.VerifyMemProof(memProof))

	nonMemProof, err := acc.NonMemProveForMultipleElements([]string{"david", "eve"})
	if err != nil {
		panic(err)
	}
	fmt.Println("non-membership valid:", acc.VerifyNonMemProof(nonMemProof))

	next := acc.Clone()
	msg, err := next.AddBatchWithUpdate([]string{"frank", "grace"})
	if err != nil {
		panic(err)
	}

	updatedMem, err := acc.UpdateMembershipProof(memProof, msg)
	if err != nil {
		panic(err)
	}
	fmt.Println("updated membership valid:", next.VerifyMemProof(updatedMem))
}
```

## Update Model

Proof updates are driven by `UpdateMessage` rather than by access to the trusted-setup secret `s`.

Relevant APIs:

- `AddWithUpdate` / `DeleteWithUpdate`
- `AddBatchWithUpdate` / `DeleteBatchWithUpdate`
- `UpdateMembershipProof`
- `UpdateNonMembershipProof`

An `UpdateMessage` records each update event together with the corresponding pre-update and post-update digests. This lets a proof holder update local proof state without re-reading the entire accumulated set.

## References

GitHub Markdown does not natively render BibTeX entries from `references/bib.tex` as citations. For that reason, this repository uses:

- hand-written reference lists in the Markdown documents
- a BibTeX source file in [references/bib.tex](/Users/berry/Documents/GitHub/BerryChen0w0/BP-Accumulator/references/bib.tex)

Primary references:

1. Lan Nguyen, *Accumulators from Bilinear Pairings and Applications*, CT-RSA 2005.
2. Ivan Damgard and Nikos Triandopoulos, *Supporting Non-membership Proofs with Bilinear-map Accumulators*, 2008.
3. Shravan Srinivasan, Ioanna Karantaidou, Foteini Baldimtsi, and Charalampos Papamanthou, *Batching, Aggregation, and Zero-Knowledge Proofs in Bilinear Accumulators*, CCS 2022.

The corresponding PDFs and BibTeX entries are available under [references](/Users/berry/Documents/GitHub/BerryChen0w0/BP-Accumulator/references).

## Not Yet Implemented

- The full zero-knowledge protocols from Section 7 of Srinivasan et al. 2022, including Fiat-Shamir compilation
- PoE-related optimizations
- Faster polynomial algorithms such as FFT-based multiplication and fast multipoint evaluation
