package accumulator

import (
	"fmt"
	"math/big"

	"github.com/berrychen0w0/bp-accumulator/kzg"
	"github.com/berrychen0w0/bp-accumulator/polynomial"
	curve "github.com/consensys/gnark-crypto/ecc/bn254"
	fr "github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

// 静态累加器的操作
// TODO: 注意，我这里实现的是把每个元素作为多项式的根来构造累加器，所以是prod (s - x_i) 的形式而不是(s + x_i)

func (acc *Accumulator) Commit(elements []string) {
	elements_fr := make([]*fr.Element, len(elements))
	for i, e := range elements {
		elements_fr[i] = StringToFrElement(e)
		acc.Elements[e] = true
	}
	acc.Polynomial = polynomial.ComputePolynomialFromRoots(elements_fr)
	acc.Digest = kzg.CommitToPolynomial(acc.Polynomial, acc.Params.G1Powers)
}

// Note: This function is only for testing purposes to allow committing with a known tau
func (acc *Accumulator) CommitWithTau(elements []string, tau *fr.Element) {
	elements_fr := make([]*fr.Element, len(elements))
	for i, e := range elements {
		elements_fr[i] = StringToFrElement(e)
		acc.Elements[e] = true
	}
	acc.Polynomial = polynomial.ComputePolynomialFromRoots(elements_fr)
	acc.Digest = kzg.CommitToPolynomialWithTau(acc.Polynomial, tau, acc.Params.G1Gen)
}

func (acc *Accumulator) MemProve(elements_str []string) (*MemProof, error) {
	elements := make([]*fr.Element, len(elements_str))
	witnesses := make([]*curve.G1Affine, len(elements_str))
	for i, x := range elements_str {
		if !acc.Elements[x] {
			return nil, fmt.Errorf("element %s not in accumulator", x)
		}
		elem := StringToFrElement(x)
		// 计算 witness 多项式
		witnessPoly := polynomial.DivideByLinearFactor(acc.Polynomial, elem)
		// 计算 witness commitment
		witnessCommitment := kzg.CommitToPolynomial(witnessPoly, acc.Params.G1Powers)
		elements[i] = elem
		witnesses[i] = witnessCommitment
	}
	return &MemProof{
		Elements:  elements,
		Witnesses: witnesses,
	}, nil
}

func (acc *Accumulator) NonMemProve(elements_str []string) (*NonMemProof, error) {
	elements := make([]*fr.Element, len(elements_str))
	alphas := make([]*fr.Element, len(elements_str))
	g1betas := make([]*curve.G1Affine, len(elements_str))
	for i, x := range elements_str {
		if acc.Elements[x] {
			return nil, fmt.Errorf("element %s is in accumulator", x)
		}
		elem := StringToFrElement(x)
		// P(X) = Q(X)(X - y) + r, where r = P(y) ≠ 0 for non-members
		quotientPoly, remainder := polynomial.DivideByLinearPolyWithRemainder(acc.Polynomial, elem)
		// Compute alpha = r^{-1} and betaCommitment = g1^{-Q(s)/r} (Bezout coefficients)
		alpha := new(fr.Element).Inverse(remainder)
		betaCommitment := kzg.CommitToPolynomial(polynomial.MultiplyByScalar(quotientPoly, new(fr.Element).Neg(alpha)), acc.Params.G1Powers)

		elements[i] = elem
		alphas[i] = alpha
		g1betas[i] = betaCommitment
	}
	return &NonMemProof{
		Elements: elements,
		Alphas:   alphas,
		G1Betas:  g1betas,
	}, nil
}

func (acc *Accumulator) VerifyMemProof(proof *MemProof) bool {
	if len(proof.Elements) != len(proof.Witnesses) {
		return false
	}
	var result bool
	var err error
	for i := range proof.Elements {
		result, err = curve.PairingCheck([]curve.G1Affine{
			*proof.Witnesses[i],
			*new(curve.G1Affine).Neg(acc.Digest),
		}, []curve.G2Affine{
			*new(curve.G2Affine).Sub(
				acc.Params.G2Powers[1],
				new(curve.G2Affine).ScalarMultiplication(acc.Params.G2Gen, proof.Elements[i].BigInt(new(big.Int))),
			),
			*acc.Params.G2Gen,
		})

		if err != nil || !result {
			return false
		}
	}
	return true
}

func (acc *Accumulator) VerifyNonMemProof(proof *NonMemProof) bool {
	if len(proof.Elements) != len(proof.Alphas) || len(proof.Elements) != len(proof.G1Betas) {
		return false
	}
	for i := range proof.Elements {
		// Verify: e(Acc^alpha, g2) · e(betaCommitment, g2^{s-y}) · e(g1^{-1}, g2) = 1
		result, err := curve.PairingCheck([]curve.G1Affine{
			*new(curve.G1Affine).ScalarMultiplication(acc.Digest, proof.Alphas[i].BigInt(new(big.Int))), // Acc^alpha
			*proof.G1Betas[i],                          // g1^{-Q(s)/r} (betaCommitment)
			*new(curve.G1Affine).Neg(acc.Params.G1Gen), // g1^{-1}
		}, []curve.G2Affine{
			*acc.Params.G2Gen, // g2
			*new(curve.G2Affine).Sub( // g2^{s-y}
				acc.Params.G2Powers[1],
				new(curve.G2Affine).ScalarMultiplication(acc.Params.G2Gen, proof.Elements[i].BigInt(new(big.Int))),
			),
			*acc.Params.G2Gen, // g2
		})

		if err != nil || !result {
			return false
		}
	}
	return true
}
