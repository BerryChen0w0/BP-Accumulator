package accumulator

import (
	"math/big"

	"github.com/berrychen0w0/bp-accumulator/kzg"
	"github.com/berrychen0w0/bp-accumulator/polynomial"
	curve "github.com/consensys/gnark-crypto/ecc/bn254"
	fr "github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

// 静态累加器的操作
// TODO: 注意，我这里实现的是把每个元素作为多项式的根来构造累加器，所以是prod (s - x_i) 的形式而不是(s + x_i)
// TODO: 这里实现了mem, non-mem proof先都是单个元素的，之后可以考虑批量的证明（CCS22）

func (acc *Accumulator) Commit(elements []string) {
	elements_fr := make([]*fr.Element, len(elements))
	for i, e := range elements {
		elements_fr[i] = StringToFrElement(e)
		acc.Elements[e] = true
	}
	acc.Polynomial = polynomial.ComputePolynomialFromRoots(elements_fr)
	acc.Digest = kzg.CommitToPolynomial(acc.Polynomial, acc.Params.G1Powers)
}

func (acc *Accumulator) MemProve(x string) *MemProof {
	elem := StringToFrElement(x)
	// 计算 witness 多项式
	witnessPoly := polynomial.DivideByLinearFactor(acc.Polynomial, elem)
	// 计算 witness commitment
	witnessCommitment := kzg.CommitToPolynomial(witnessPoly, acc.Params.G1Powers)
	return &MemProof{
		Element: elem,
		Witness: witnessCommitment,
	}
}

func (acc *Accumulator) NonMemProve(x string) *NonMemProof {
	elem := StringToFrElement(x)
	// 计算 alpha = P(S) / (S - x)
	quotientPoly, remainder := polynomial.DivideByLinearFactorWithRemainder(acc.Polynomial, elem)
	// Compute alpha and beta commitment
	alpha := new(fr.Element).Neg(remainder)
	betaCommitment := kzg.CommitToPolynomial(polynomial.NegatePolynomial(quotientPoly), acc.Params.G1Powers)
	return &NonMemProof{
		Element: elem,
		Alpha:   alpha,
		G1Beta:  betaCommitment,
	}
}

func (acc *Accumulator) VerifyMemProof(proof *MemProof) bool {
	result, err := curve.PairingCheck([]curve.G1Affine{
		*proof.Witness,
		*new(curve.G1Affine).Neg(acc.Digest),
	}, []curve.G2Affine{
		*new(curve.G2Affine).Sub(
			acc.Params.G2Powers[1],
			new(curve.G2Affine).ScalarMultiplication(acc.Params.G2Gen, proof.Element.BigInt(new(big.Int))),
		),
		*acc.Params.G2Gen,
	})

	if err != nil {
		return false
	}
	return result
}

func (acc *Accumulator) VerifyNonMemProof(proof *NonMemProof) bool {
	// TODO：这里测试不通过，再检查检查看
	result, err := curve.PairingCheck([]curve.G1Affine{
		*acc.Digest,
		*proof.G1Beta,
		*new(curve.G1Affine).Neg(acc.Params.G1Gen),
	}, []curve.G2Affine{
		*new(curve.G2Affine).ScalarMultiplication(acc.Params.G2Gen, proof.Alpha.BigInt(new(big.Int))),
		*new(curve.G2Affine).Sub(
			acc.Params.G2Powers[1],
			new(curve.G2Affine).ScalarMultiplication(acc.Params.G2Gen, proof.Element.BigInt(new(big.Int))),
		),
		*acc.Params.G2Gen,
	})

	if err != nil {
		return false
	}
	return result
}
