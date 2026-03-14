package accumulator

import (
	"fmt"

	"github.com/berrychen0w0/bp-accumulator/kzg"
	"github.com/berrychen0w0/bp-accumulator/polynomial"
	curve "github.com/consensys/gnark-crypto/ecc/bn254"
	fr "github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

func (acc *Accumulator) ensureCapacity(size int) {
	if size > acc.Params.MaxSize {
		panic(fmt.Sprintf("accumulator capacity exceeded: %d > %d", size, acc.Params.MaxSize))
	}
}

func (acc *Accumulator) rebuildDigestAndPolynomial() {
	elements := make([]*fr.Element, 0, len(acc.Elements))
	for element := range acc.Elements {
		elements = append(elements, StringToFrElement(element))
	}
	acc.ensureCapacity(len(elements))
	acc.Polynomial = accumulatorPolynomial(elements)
	acc.Digest = kzg.CommitToPolynomial(acc.Polynomial, acc.Params.G1Powers)
}

func (acc *Accumulator) Commit(elements []string) {
	normalized, fieldElements, _ := normalizeSetInput(elements)
	acc.ensureCapacity(len(normalized))
	acc.Init()
	for _, element := range normalized {
		acc.Elements[element] = true
	}
	acc.Polynomial = accumulatorPolynomial(fieldElements)
	acc.Digest = kzg.CommitToPolynomial(acc.Polynomial, acc.Params.G1Powers)
}

// Note: This function is only for testing purposes to allow committing with a known tau.
func (acc *Accumulator) CommitWithTau(elements []string, tau *fr.Element) {
	normalized, fieldElements, _ := normalizeSetInput(elements)
	acc.ensureCapacity(len(normalized))
	acc.Init()
	for _, element := range normalized {
		acc.Elements[element] = true
	}
	acc.Polynomial = accumulatorPolynomial(fieldElements)
	acc.Digest = kzg.CommitToPolynomialWithTau(acc.Polynomial, tau, acc.Params.G1Gen)
}

func (acc *Accumulator) MemProve(element string) (*MemProof, error) {
	return acc.MemProveForMultipleElements([]string{element})
}

func (acc *Accumulator) MemProveForMultipleElements(elements []string) (*MemProof, error) {
	if err := requireDistinctQuery(elements); err != nil {
		return nil, err
	}
	fieldElements := make([]*fr.Element, len(elements))
	for i, element := range elements {
		if !acc.Elements[element] {
			return nil, fmt.Errorf("element %s not in accumulator", element)
		}
		fieldElements[i] = StringToFrElement(element)
	}

	subsetPoly := accumulatorPolynomial(fieldElements)
	quotientPoly, remainder := polynomial.DividePolynomial(acc.Polynomial, subsetPoly)
	if !polynomial.IsZeroPolynomial(remainder) {
		return nil, fmt.Errorf("one or more elements not in accumulator")
	}

	return &MemProof{
		Elements:          fieldElements,
		WitnessPolynomial: quotientPoly,
		Witness:           kzg.CommitToPolynomial(quotientPoly, acc.Params.G1Powers),
	}, nil
}

func (acc *Accumulator) NonMemProve(element string) (*NonMemProof, error) {
	return acc.NonMemProveForMultipleElements([]string{element})
}

func (acc *Accumulator) NonMemProveForMultipleElements(elements []string) (*NonMemProof, error) {
	if err := requireDistinctQuery(elements); err != nil {
		return nil, err
	}
	fieldElements := make([]*fr.Element, len(elements))
	for i, element := range elements {
		if acc.Elements[element] {
			return nil, fmt.Errorf("element %s is in accumulator", element)
		}
		fieldElements[i] = StringToFrElement(element)
	}

	subsetPoly := accumulatorPolynomial(fieldElements)
	gcd, alphaPoly, betaPoly := polynomial.ExtendedGCD(acc.Polynomial, subsetPoly)
	if len(gcd) != 1 || !gcd[0].Equal(frOne()) {
		return nil, fmt.Errorf("query set is not disjoint from accumulator")
	}

	return &NonMemProof{
		Elements:        fieldElements,
		AlphaPolynomial: alphaPoly,
		G2Alpha:         kzg.CommitToPolynomialOnG2(alphaPoly, acc.Params.G2Powers),
		G1Beta:          kzg.CommitToPolynomial(betaPoly, acc.Params.G1Powers),
	}, nil
}

func (acc *Accumulator) VerifyMemProof(proof *MemProof) bool {
	if proof == nil || proof.Witness == nil || len(proof.Elements) == 0 {
		return false
	}

	subsetPoly := accumulatorPolynomial(proof.Elements)
	result, err := curve.PairingCheck(
		[]curve.G1Affine{
			*proof.Witness,
			*new(curve.G1Affine).Neg(acc.Digest),
		},
		[]curve.G2Affine{
			*kzg.CommitToPolynomialOnG2(subsetPoly, acc.Params.G2Powers),
			*acc.Params.G2Gen,
		},
	)
	return err == nil && result
}

func (acc *Accumulator) VerifyNonMemProof(proof *NonMemProof) bool {
	if proof == nil || proof.G2Alpha == nil || proof.G1Beta == nil || len(proof.Elements) == 0 {
		return false
	}

	subsetPoly := accumulatorPolynomial(proof.Elements)
	result, err := curve.PairingCheck(
		[]curve.G1Affine{
			*acc.Digest,
			*proof.G1Beta,
			*new(curve.G1Affine).Neg(acc.Params.G1Gen),
		},
		[]curve.G2Affine{
			*proof.G2Alpha,
			*kzg.CommitToPolynomialOnG2(subsetPoly, acc.Params.G2Powers),
			*acc.Params.G2Gen,
		},
	)
	return err == nil && result
}
