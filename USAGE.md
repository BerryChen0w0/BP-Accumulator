# Using BP-Accumulator as a Go Module

## Installation

### Method 1: Use from GitHub (Recommended after publishing)

Once you push this repository to GitHub, other projects can import it directly:

```bash
go get github.com/berrychen0w0/bp-accumulator
```

Then in your Go code:

```go
import "github.com/berrychen0w0/bp-accumulator/accumulator"
```

### Method 2: Use locally (for development/testing)

If you want to use this module in another local project before publishing:

1. In your other project's `go.mod`, add a replace directive:
   ```go
   replace github.com/berrychen0w0/bp-accumulator => /path/to/BP-Accumulator
   ```

2. Or use the command:
   ```bash
   go mod edit -replace github.com/berrychen0w0/bp-accumulator=/path/to/BP-Accumulator
   ```

3. Then run:
   ```bash
   go mod tidy
   ```

## Publishing to GitHub

To make your module available for others to use:

1. **Push to GitHub** (if not already done):
   ```bash
   git init
   git add .
   git commit -m "Initial commit: BP-Accumulator implementation"
   git branch -M main
   git remote add origin https://github.com/berrychen0w0/bp-accumulator.git
   git push -u origin main
   ```

2. **Tag a version** (optional but recommended):
   ```bash
   git tag v0.1.0
   git push origin v0.1.0
   ```

3. **Users can then install**:
   ```bash
   go get github.com/berrychen0w0/bp-accumulator@v0.1.0
   ```

## Usage Example

Create a new project:

```bash
mkdir my-accumulator-project
cd my-accumulator-project
go mod init my-project
```

Create `main.go`:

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
    acc.Commit([]string{"user1", "user2", "user3"})
    
    // Generate membership proof
    proof := acc.MemProve([]string{"user1"})
    
    // Verify
    if acc.VerifyMemProof(proof) {
        fmt.Println("User1 is in the accumulator!")
    }
}
```

Run:
```bash
go mod tidy
go run main.go
```

## Package Structure

```
github.com/berrychen0w0/bp-accumulator/
├── accumulator/     # Main accumulator operations
│   ├── Commit()
│   ├── MemProve()
│   ├── NonMemProve()
│   ├── VerifyMemProof()
│   └── VerifyNonMemProof()
├── polynomial/      # Polynomial arithmetic
│   ├── EvaluatePolynomial()
│   ├── MultiplyPolynomials()
│   ├── LagrangeInterpolation()
│   └── ... (more functions)
└── kzg/            # KZG commitment scheme
    └── CommitToPolynomial()
```

## API Reference

### Creating an Accumulator

```go
acc := accumulator.NewAccumulator(maxsize int)
```

### Committing Elements

```go
elements := []string{"alice", "bob", "charlie"}
acc.Commit(elements)
```

**Note**: Elements are hashed internally, so they can be any string.

### Membership Proofs

```go
// Single element
proof := acc.MemProve([]string{"alice"})
isValid := acc.VerifyMemProof(proof)

// Batch (multiple elements)
proof := acc.MemProve([]string{"alice", "bob"})
isValid := acc.VerifyMemProof(proof)
```

**Important**: `MemProve` will panic if the element is not in the accumulator.

### Non-Membership Proofs

```go
// Single element
proof := acc.NonMemProve([]string{"david"})
isValid := acc.VerifyNonMemProof(proof)

// Batch
proof := acc.NonMemProve([]string{"david", "eve"})
isValid := acc.VerifyNonMemProof(proof)
```

**Important**: `NonMemProve` will panic if the element is in the accumulator.

### Using Polynomial Functions

```go
import (
    "github.com/berrychen0w0/bp-accumulator/polynomial"
    "github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

// Create field elements
x := new(fr.Element).SetUint64(5)
poly := []*fr.Element{...}

// Evaluate
result := polynomial.EvaluatePolynomial(poly, x)

// Multiply
product := polynomial.MultiplyPolynomials(poly1, poly2)

// Interpolate
interpolated := polynomial.LagrangeInterpolation(points, values)
```

## Error Handling

The library uses panics for programming errors (e.g., proving membership for non-members). In production code, you may want to check membership first:

```go
if acc.Elements["alice"] {
    proof := acc.MemProve([]string{"alice"})
    // ... verify proof
} else {
    // Handle non-member case
}
```

## Performance Considerations

- **Max Size**: Choose an appropriate max size when creating the accumulator. Larger sizes require more computation for setup.
- **Batch Proofs**: More efficient than individual proofs when proving multiple elements.
- **Verification**: Verification is relatively fast (constant time per element).

## Testing Your Integration

```bash
# Run all tests
go test ./...

# Run with race detector
go test ./... -race

# Check coverage
go test ./... -cover
```

## Troubleshooting

### Module not found error

If you get "module not found" errors:

1. Ensure the module is pushed to GitHub
2. Run `go mod tidy` in your project
3. Check that the import path matches the module name in `go.mod`

### Version conflicts

If you have version conflicts:

```bash
go get github.com/berrychen0w0/bp-accumulator@latest
go mod tidy
```

### Local development

For local development without publishing, use replace directives as shown in Method 2 above.

## Support

For issues, questions, or contributions, please visit:
https://github.com/berrychen0w0/bp-accumulator
