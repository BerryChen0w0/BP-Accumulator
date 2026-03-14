package kzg

import (
	"math/big"

	curve "github.com/consensys/gnark-crypto/ecc/bn254"
	fr "github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

func CommitToPolynomial(poly []*fr.Element, g1powers []*curve.G1Affine) *curve.G1Affine {
	if len(poly) > len(g1powers) {
		panic("polynomial degree exceeds available G1 powers")
	}

	commitment := new(curve.G1Affine).Set(&curve.G1Affine{})
	temp := new(curve.G1Affine)
	for i, coeff := range poly {
		coeff_bigint := coeff.BigInt(new(big.Int))
		temp.ScalarMultiplication(g1powers[i], coeff_bigint)
		commitment.Add(commitment, temp)
	}
	return commitment
}

func CommitToPolynomialOnG2(poly []*fr.Element, g2powers []*curve.G2Affine) *curve.G2Affine {
	if len(poly) > len(g2powers) {
		panic("polynomial degree exceeds available G2 powers")
	}

	commitment := new(curve.G2Affine).Set(&curve.G2Affine{})
	temp := new(curve.G2Affine)
	for i, coeff := range poly {
		coeff_bigint := coeff.BigInt(new(big.Int))
		temp.ScalarMultiplication(g2powers[i], coeff_bigint)
		commitment.Add(commitment, temp)
	}
	return commitment
}

// Note: This function is only for testing purposes to allow committing with a known tau
func CommitToPolynomialWithTau(poly []*fr.Element, tau *fr.Element, g1gen *curve.G1Affine) *curve.G1Affine {
	commitment := new(curve.G1Affine).Set(&curve.G1Affine{})
	temp := new(curve.G1Affine)
	tau_power := new(fr.Element).SetOne()
	coeff_bigint := new(big.Int)

	for i, coeff := range poly {
		coeff_bigint = coeff.BigInt(coeff_bigint)
		temp.ScalarMultiplication(g1gen, coeff_bigint)
		// Multiply by tau^i
		if i > 0 {
			tau_power.Mul(tau_power, tau)
		}
		tau_power_bigint := tau_power.BigInt(new(big.Int))
		temp.ScalarMultiplication(temp, tau_power_bigint)
		commitment.Add(commitment, temp)
	}
	return commitment
}
