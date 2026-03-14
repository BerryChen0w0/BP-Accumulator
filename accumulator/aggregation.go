package accumulator

import (
	"fmt"

	"github.com/berrychen0w0/bp-accumulator/kzg"
	"github.com/berrychen0w0/bp-accumulator/polynomial"
	fr "github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

func (acc *Accumulator) AggregateMembershipProofs(proofs []*MemProof) (*MemProof, error) {
	if len(proofs) == 0 {
		return nil, fmt.Errorf("at least one membership proof is required")
	}

	elements := make([]*fr.Element, len(proofs))
	seen := make(map[string]bool, len(proofs))
	derivativeInput := make([]*fr.Element, len(proofs))
	for i, proof := range proofs {
		if proof == nil || len(proof.Elements) != 1 || proof.Witness == nil {
			return nil, fmt.Errorf("aggregation only supports individual membership proofs")
		}
		if !acc.VerifyMemProof(proof) {
			return nil, fmt.Errorf("membership proof %d is invalid", i)
		}
		key := proof.Elements[0].String()
		if seen[key] {
			return nil, fmt.Errorf("duplicate element in aggregated membership proofs")
		}
		seen[key] = true
		elements[i] = copyFrElement(proof.Elements[0])
		derivativeInput[i] = copyFrElement(proof.Elements[0])
	}

	subsetPoly := accumulatorPolynomial(derivativeInput)
	derivative := polynomial.Differentiate(subsetPoly)
	aggregatedWitness := addG1Points()
	aggregatedWitnessPoly := []*fr.Element{frZero()}
	hasWitnessPoly := true
	for _, proof := range proofs {
		evaluationPoint := negateElement(proof.Elements[0])
		coefficient := new(fr.Element).Inverse(polynomial.EvaluatePolynomial(derivative, evaluationPoint))
		aggregatedWitness = addG1Points(aggregatedWitness, scaleG1(proof.Witness, coefficient))
		if len(proof.WitnessPolynomial) == 0 {
			hasWitnessPoly = false
			continue
		}
		aggregatedWitnessPoly = polynomial.AddPolynomials(aggregatedWitnessPoly, polynomial.MultiplyByScalar(proof.WitnessPolynomial, coefficient))
	}

	result := &MemProof{
		Elements: elements,
		Witness:  aggregatedWitness,
	}
	if hasWitnessPoly {
		result.WitnessPolynomial = aggregatedWitnessPoly
	}
	if !acc.VerifyMemProof(result) {
		return nil, fmt.Errorf("aggregated membership proof failed verification")
	}
	return result, nil
}

func (acc *Accumulator) AggregateNonMembershipProofs(proofs []*NonMemProof) (*NonMemProof, error) {
	if len(proofs) == 0 {
		return nil, fmt.Errorf("at least one non-membership proof is required")
	}

	elements := make([]*fr.Element, len(proofs))
	subsetElements := make([]*fr.Element, len(proofs))
	seen := make(map[string]bool, len(proofs))
	for i, proof := range proofs {
		if len(proof.AlphaPolynomial) != 1 {
			return nil, fmt.Errorf("aggregation only supports individual non-membership proofs with constant alpha")
		}
		if !acc.VerifyNonMemProof(proof) {
			return nil, fmt.Errorf("non-membership proof %d is invalid", i)
		}
		key := proof.Elements[0].String()
		if seen[key] {
			return nil, fmt.Errorf("duplicate element in aggregated non-membership proofs")
		}
		seen[key] = true
		elements[i] = copyFrElement(proof.Elements[0])
		subsetElements[i] = copyFrElement(proof.Elements[0])
	}

	subsetPoly := accumulatorPolynomial(subsetElements)
	derivative := polynomial.Differentiate(subsetPoly)
	alphaPoly := []*fr.Element{frZero()}
	aggregatedBeta := addG1Points()

	for _, proof := range proofs {
		alpha := proof.AlphaPolynomial[0]
		evaluationPoint := negateElement(proof.Elements[0])
		coefficient := new(fr.Element).Inverse(polynomial.EvaluatePolynomial(derivative, evaluationPoint))
		weightedAlpha := new(fr.Element).Mul(alpha, coefficient)

		yPoly, remainder := polynomial.DividePolynomial(subsetPoly, accumulatorPolynomial([]*fr.Element{proof.Elements[0]}))
		if !polynomial.IsZeroPolynomial(remainder) {
			return nil, fmt.Errorf("failed to derive interpolation basis for aggregation")
		}

		alphaPoly = polynomial.AddPolynomials(alphaPoly, polynomial.MultiplyByScalar(yPoly, weightedAlpha))
		aggregatedBeta = addG1Points(aggregatedBeta, scaleG1(proof.G1Beta, coefficient))
	}

	result := &NonMemProof{
		Elements:        elements,
		AlphaPolynomial: alphaPoly,
		G2Alpha:         kzg.CommitToPolynomialOnG2(alphaPoly, acc.Params.G2Powers),
		G1Beta:          aggregatedBeta,
	}
	if !acc.VerifyNonMemProof(result) {
		return nil, fmt.Errorf("aggregated non-membership proof failed verification")
	}
	return result, nil
}
