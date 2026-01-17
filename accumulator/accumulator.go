package accumulator

import (
	"crypto/rand"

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
	Elements  []*fr.Element
	Witnesses []*curve.G1Affine
}

type NonMemProof struct {
	Elements []*fr.Element
	Alphas   []*fr.Element     // alpha
	G1Betas  []*curve.G1Affine // [beta(tau)]_1
}

func NewParams(maxsize int) (*fr.Element, *PublicParams) {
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

func NewAccumulator(maxsize int) (*fr.Element, *Accumulator) {
	tau, pp := NewParams(maxsize)
	return tau, &Accumulator{
		Params:     pp,
		Digest:     new(curve.G1Affine).Set(pp.G1Gen),
		Elements:   make(map[string]bool),
		Polynomial: make([]*fr.Element, 0, maxsize+1),
	}
}

func NewAccumulatorWithParams(pp *PublicParams) *Accumulator {
	return &Accumulator{
		Params:     pp,
		Digest:     new(curve.G1Affine).Set(pp.G1Gen),
		Elements:   make(map[string]bool),
		Polynomial: make([]*fr.Element, 0, pp.MaxSize+1),
	}
}

// Initialize an empty accumulator
func (acc *Accumulator) Init() {
	acc.Digest.Set(acc.Params.G1Gen)
	acc.Elements = make(map[string]bool)
	for i := range acc.Polynomial {
		acc.Polynomial[i] = nil
	}
}

/* Auxiliary functions */
func StringToFrElement(s string) *fr.Element {
	var elem fr.Element
	elem.SetBytes([]byte(s))
	return &elem
}
