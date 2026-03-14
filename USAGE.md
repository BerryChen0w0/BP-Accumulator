# Usage

This document describes the current public API of the repository. For the mathematical definitions and proof formulas, see [BP_ACCUMULATOR_ALGORITHMS.md](/Users/berry/Documents/GitHub/BerryChen0w0/BP-Accumulator/BP_ACCUMULATOR_ALGORITHMS.md).

## Installation

```bash
go get github.com/berrychen0w0/bp-accumulator
```

## Creating Parameters and Accumulators

The default constructors do not expose the trusted-setup secret.

```go
pp := accumulator.NewParams(128)
acc := accumulator.NewAccumulatorWithParams(pp)
```

You can also create an accumulator directly:

```go
acc := accumulator.NewAccumulator(128)
```

If you need the trapdoor only for testing or benchmarking, use the explicit test-only constructors:

```go
tau, acc := accumulator.NewAccumulatorWithTrapdoor(128)
acc.CommitWithTau([]string{"alice", "bob"}, tau)
```

## Committing a Set

```go
acc.Commit([]string{"alice", "bob", "charlie"})
```

Notes:

- `Commit` treats the input as a set and removes duplicates.
- Input strings are first mapped into field elements before building the accumulator polynomial.

## Membership Proofs

Single-element membership proof:

```go
proof, err := acc.MemProve("alice")
if err != nil {
	panic(err)
}
ok := acc.VerifyMemProof(proof)
```

Batch membership proof:

```go
proof, err := acc.MemProveForMultipleElements([]string{"alice", "charlie"})
if err != nil {
	panic(err)
}
ok := acc.VerifyMemProof(proof)
```

## Non-Membership Proofs

Single-element non-membership proof:

```go
proof, err := acc.NonMemProve("david")
if err != nil {
	panic(err)
}
ok := acc.VerifyNonMemProof(proof)
```

Batch non-membership proof:

```go
proof, err := acc.NonMemProveForMultipleElements([]string{"david", "eve"})
if err != nil {
	panic(err)
}
ok := acc.VerifyNonMemProof(proof)
```

## Dynamic Updates

### Mutating the Accumulator Directly

```go
_ = acc.Add("david")
_ = acc.Delete("alice")
_ = acc.AddBatch([]string{"eve", "frank"})
_ = acc.DeleteBatch([]string{"bob", "charlie"})
```

### Producing an `UpdateMessage`

If a proof holder also needs to update proofs, prefer the APIs that emit update metadata:

```go
next := acc.Clone()
msg, err := next.AddBatchWithUpdate([]string{"david", "eve"})
if err != nil {
	panic(err)
}
```

Here:

- `next` is the updated accumulator state
- `msg` records each `add` or `delete` event together with the corresponding old and new digest

## Updating Proofs

### Updating a Membership Proof

```go
proof, err := acc.MemProveForMultipleElements([]string{"alice", "charlie"})
if err != nil {
	panic(err)
}

next := acc.Clone()
msg, err := next.AddBatchWithUpdate([]string{"david", "eve"})
if err != nil {
	panic(err)
}

updated, err := acc.UpdateMembershipProof(proof, msg)
if err != nil {
	panic(err)
}
ok := next.VerifyMemProof(updated)
```

Important details:

- The convenience wrappers `UpdateMembershipProofAfterAddition`, `UpdateMembershipProofAfterAdditions`, and the deletion variants are still available.
- Batch membership proof updates require the locally retained `WitnessPolynomial`.
- The `...AfterAdditions` and `...AfterDeletions` helpers are implemented as ordered iteration over single-step updates, not as separate closed-form formulas.

### Updating a Non-Membership Proof

```go
proof, err := acc.NonMemProveForMultipleElements([]string{"zoe", "yvonne"})
if err != nil {
	panic(err)
}

next := acc.Clone()
msg, err := next.DeleteBatchWithUpdate([]string{"alice", "bob"})
if err != nil {
	panic(err)
}

updated, err := acc.UpdateNonMembershipProof(proof, msg)
if err != nil {
	panic(err)
}
ok := next.VerifyNonMemProof(updated)
```

Important details:

- Non-membership proof updates require the locally retained `AlphaPolynomial`.
- The minimal public proof is sufficient for verification, but not sufficient for later updates.
- The `...AfterAdditions` and `...AfterDeletions` helpers are wrappers around the same `UpdateMessage`-based update path.

## Aggregation

Membership-proof aggregation:

```go
p1, _ := acc.MemProve("alice")
p2, _ := acc.MemProve("charlie")
agg, err := acc.AggregateMembershipProofs([]*accumulator.MemProof{p1, p2})
if err != nil {
	panic(err)
}
ok := acc.VerifyMemProof(agg)
```

Non-membership-proof aggregation:

```go
p1, _ := acc.NonMemProve("david")
p2, _ := acc.NonMemProve("eve")
agg, err := acc.AggregateNonMembershipProofs([]*accumulator.NonMemProof{p1, p2})
if err != nil {
	panic(err)
}
ok := acc.VerifyNonMemProof(agg)
```

## Tests

```bash
go test ./...
```

The test suite is organized by feature:

- [accumulator/static_test.go](/Users/berry/Documents/GitHub/BerryChen0w0/BP-Accumulator/accumulator/static_test.go)
- [accumulator/dynamic_test.go](/Users/berry/Documents/GitHub/BerryChen0w0/BP-Accumulator/accumulator/dynamic_test.go)
- [accumulator/batch_test.go](/Users/berry/Documents/GitHub/BerryChen0w0/BP-Accumulator/accumulator/batch_test.go)
- [accumulator/aggregation_test.go](/Users/berry/Documents/GitHub/BerryChen0w0/BP-Accumulator/accumulator/aggregation_test.go)
- [accumulator/integration_test.go](/Users/berry/Documents/GitHub/BerryChen0w0/BP-Accumulator/accumulator/integration_test.go)
- [polynomial/polynomial_test.go](/Users/berry/Documents/GitHub/BerryChen0w0/BP-Accumulator/polynomial/polynomial_test.go)
