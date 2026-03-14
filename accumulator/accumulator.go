package accumulator

import (
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"math/big"

	"github.com/berrychen0w0/bp-accumulator/polynomial"
	curve "github.com/consensys/gnark-crypto/ecc/bn254"
	fr "github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

type PublicParams struct {
	MaxSize  int               // the maximum capacity of bp-acc
	G1Gen    *curve.G1Affine   // generator of group G1 = [tau^0]_1
	G2Gen    *curve.G2Affine   // generator of group G2 = [tau^0]_2
	G1Powers []*curve.G1Affine // powers of tau of G1. [tau^i]_1, i=0,1,2,...,MaxSize
	G2Powers []*curve.G2Affine // powers of tau of G2. [tau^i]_2, i=0,1,2,...,MaxSize
}

type Accumulator struct {
	Params     *PublicParams
	Digest     *curve.G1Affine
	Elements   map[string]bool
	Polynomial []*fr.Element
}

type MemProof struct {
	Elements          []*fr.Element
	WitnessPolynomial []*fr.Element // optional local auxiliary state for proof updates
	Witness           *curve.G1Affine
}

type NonMemProof struct {
	Elements        []*fr.Element
	AlphaPolynomial []*fr.Element   // optional: alpha(X), populated when available
	G2Alpha         *curve.G2Affine // [alpha(tau)]_2
	G1Beta          *curve.G1Affine // [beta(tau)]_1
}

type UpdateType string

const (
	UpdateAdd    UpdateType = "add"
	UpdateDelete UpdateType = "delete"
)

type UpdateEvent struct {
	Type       UpdateType
	Element    string
	PrevDigest *curve.G1Affine
	NextDigest *curve.G1Affine
}

type UpdateMessage struct {
	Events []UpdateEvent
}

func setupParams(maxsize int) (*fr.Element, *PublicParams) {
	// Initialize the generators
	_, _, g1, g2 := curve.Generators()
	// Generate powers of tau
	tau, err := rand.Int(rand.Reader, fr.Modulus())
	if err != nil {
		panic("failed to generate tau")
	}
	g1powers := make([]*curve.G1Affine, maxsize+1)
	g2powers := make([]*curve.G2Affine, maxsize+1)
	g1powers[0], g2powers[0] = &g1, &g2
	for i := 1; i <= maxsize; i++ {
		g1powers[i] = new(curve.G1Affine).ScalarMultiplication(g1powers[i-1], tau)
		g2powers[i] = new(curve.G2Affine).ScalarMultiplication(g2powers[i-1], tau)
	}

	return new(fr.Element).SetBigInt(tau), &PublicParams{
		MaxSize:  maxsize,
		G1Gen:    &g1,
		G2Gen:    &g2,
		G1Powers: g1powers,
		G2Powers: g2powers,
	}
}

func NewParams(maxsize int) *PublicParams {
	_, pp := setupParams(maxsize)
	return pp
}

// NewParamsWithTrapdoor is only for tests or benchmarking code that explicitly
// needs access to the trusted setup secret.
func NewParamsWithTrapdoor(maxsize int) (*fr.Element, *PublicParams) {
	return setupParams(maxsize)
}

func NewAccumulator(maxsize int) *Accumulator {
	pp := NewParams(maxsize)
	return &Accumulator{
		Params:     pp,
		Digest:     new(curve.G1Affine).Set(pp.G1Gen),
		Elements:   make(map[string]bool),
		Polynomial: []*fr.Element{frOne()},
	}
}

// NewAccumulatorWithTrapdoor is only for tests or benchmarking code that
// explicitly needs access to the trusted setup secret.
func NewAccumulatorWithTrapdoor(maxsize int) (*fr.Element, *Accumulator) {
	tau, pp := NewParamsWithTrapdoor(maxsize)
	return tau, &Accumulator{
		Params:     pp,
		Digest:     new(curve.G1Affine).Set(pp.G1Gen),
		Elements:   make(map[string]bool),
		Polynomial: []*fr.Element{frOne()},
	}
}

func NewAccumulatorWithParams(pp *PublicParams) *Accumulator {
	return &Accumulator{
		Params:     pp,
		Digest:     new(curve.G1Affine).Set(pp.G1Gen),
		Elements:   make(map[string]bool),
		Polynomial: []*fr.Element{frOne()},
	}
}

// Initialize an empty accumulator
func (acc *Accumulator) Init() {
	acc.Digest.Set(acc.Params.G1Gen)
	acc.Elements = make(map[string]bool)
	acc.Polynomial = []*fr.Element{frOne()}
}

/* Auxiliary functions */
func StringToFrElement(s string) *fr.Element {
	sum := sha256.Sum256([]byte(s))
	var elem fr.Element
	elem.SetBytes(sum[:])
	return &elem
}

func frZero() *fr.Element {
	return new(fr.Element).SetZero()
}

func frOne() *fr.Element {
	return new(fr.Element).SetOne()
}

func copyFrElement(e *fr.Element) *fr.Element {
	if e == nil {
		return nil
	}
	return new(fr.Element).Set(e)
}

func copyFrSlice(poly []*fr.Element) []*fr.Element {
	result := make([]*fr.Element, len(poly))
	for i, coeff := range poly {
		result[i] = copyFrElement(coeff)
	}
	return result
}

func negateElement(e *fr.Element) *fr.Element {
	return new(fr.Element).Neg(e)
}

func normalizeSetInput(elements []string) ([]string, []*fr.Element, error) {
	seen := make(map[string]bool, len(elements))
	normalized := make([]string, 0, len(elements))
	fieldElements := make([]*fr.Element, 0, len(elements))
	for _, element := range elements {
		if seen[element] {
			continue
		}
		seen[element] = true
		normalized = append(normalized, element)
		fieldElements = append(fieldElements, StringToFrElement(element))
	}
	return normalized, fieldElements, nil
}

func requireDistinctQuery(elements []string) error {
	seen := make(map[string]bool, len(elements))
	for _, element := range elements {
		if seen[element] {
			return fmt.Errorf("duplicate element %s in query set", element)
		}
		seen[element] = true
	}
	return nil
}

func accumulatorPolynomial(elements []*fr.Element) []*fr.Element {
	result := []*fr.Element{frOne()}
	for _, element := range elements {
		result = polynomial.MultiplyPolynomials(result, []*fr.Element{copyFrElement(element), frOne()})
	}
	return polynomial.Normalize(result)
}

func scaleG1(point *curve.G1Affine, scalar *fr.Element) *curve.G1Affine {
	return new(curve.G1Affine).ScalarMultiplication(point, scalar.BigInt(new(big.Int)))
}

func scaleG2(point *curve.G2Affine, scalar *fr.Element) *curve.G2Affine {
	return new(curve.G2Affine).ScalarMultiplication(point, scalar.BigInt(new(big.Int)))
}

func addG1Points(points ...*curve.G1Affine) *curve.G1Affine {
	result := new(curve.G1Affine).Set(&curve.G1Affine{})
	for _, point := range points {
		if point != nil {
			result.Add(result, point)
		}
	}
	return result
}

func subG1Points(left, right *curve.G1Affine) *curve.G1Affine {
	return new(curve.G1Affine).Sub(left, right)
}

func addG2Points(points ...*curve.G2Affine) *curve.G2Affine {
	result := new(curve.G2Affine).Set(&curve.G2Affine{})
	for _, point := range points {
		if point != nil {
			result.Add(result, point)
		}
	}
	return result
}

func linearBezoutConstants(a, b *fr.Element) (*fr.Element, *fr.Element, error) {
	denominator := new(fr.Element).Sub(a, b)
	if denominator.IsZero() {
		return nil, nil, fmt.Errorf("cannot compute Bezout constants for equal shifts")
	}
	u := new(fr.Element).Inverse(denominator)
	v := new(fr.Element).Neg(u)
	return u, v, nil
}
