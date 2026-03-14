package polynomial

import (
	"testing"

	fr "github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

func makePolynomial(coeffs ...uint64) []*fr.Element {
	poly := make([]*fr.Element, len(coeffs))
	for i, coeff := range coeffs {
		poly[i] = new(fr.Element).SetUint64(coeff)
	}
	return poly
}

func equalPolynomials(a, b []*fr.Element) bool {
	na := Normalize(a)
	nb := Normalize(b)
	if len(na) != len(nb) {
		return false
	}
	for i := range na {
		if !na[i].Equal(nb[i]) {
			return false
		}
	}
	return true
}

func TestNormalizeAndZero(t *testing.T) {
	if !IsZeroPolynomial(nil) {
		t.Fatal("nil polynomial should be zero")
	}
	if !IsZeroPolynomial([]*fr.Element{new(fr.Element)}) {
		t.Fatal("all-zero polynomial should be zero")
	}

	normalized := Normalize([]*fr.Element{
		new(fr.Element).SetUint64(1),
		new(fr.Element).SetUint64(0),
		new(fr.Element).SetUint64(0),
	})
	if !equalPolynomials(normalized, makePolynomial(1)) {
		t.Fatal("Normalize should trim trailing zero coefficients")
	}
}

func TestArithmeticAndEvaluation(t *testing.T) {
	a := makePolynomial(1, 2, 3)
	b := makePolynomial(3, 4)

	if !equalPolynomials(AddPolynomials(a, b), makePolynomial(4, 6, 3)) {
		t.Fatal("AddPolynomials returned the wrong result")
	}
	if !equalPolynomials(AddPolynomials(SubtractPolynomials(a, b), b), a) {
		t.Fatal("SubtractPolynomials should satisfy (a-b)+b=a")
	}
	if !equalPolynomials(MultiplyPolynomials(a, b), makePolynomial(3, 10, 17, 12)) {
		t.Fatal("MultiplyPolynomials returned the wrong result")
	}

	value := EvaluatePolynomial(a, new(fr.Element).SetUint64(2))
	expected := new(fr.Element).SetUint64(17)
	if !value.Equal(expected) {
		t.Fatalf("EvaluatePolynomial returned %s, want %s", value.String(), expected.String())
	}
}

func TestDivisionHelpers(t *testing.T) {
	// (x+1)(x+2)(x+3) = x^3 + 6x^2 + 11x + 6.
	dividend := makePolynomial(6, 11, 6, 1)
	divisor := makePolynomial(2, 1)

	quotient, remainder := DividePolynomial(dividend, divisor)
	if !equalPolynomials(quotient, makePolynomial(3, 4, 1)) {
		t.Fatal("DividePolynomial returned the wrong quotient")
	}
	if !IsZeroPolynomial(remainder) {
		t.Fatal("DividePolynomial should have zero remainder")
	}

	negativeTwo := new(fr.Element).Neg(new(fr.Element).SetUint64(2))
	linearQuotient, linearRemainder := DivideByLinearPolyWithRemainder(dividend, negativeTwo)
	if !equalPolynomials(linearQuotient, makePolynomial(3, 4, 1)) {
		t.Fatal("DivideByLinearPolyWithRemainder returned the wrong quotient")
	}
	if !linearRemainder.IsZero() {
		t.Fatal("DivideByLinearPolyWithRemainder should have zero remainder")
	}
}

func TestDifferentiateAndRoots(t *testing.T) {
	roots := []*fr.Element{
		new(fr.Element).SetUint64(1),
		new(fr.Element).SetUint64(2),
		new(fr.Element).SetUint64(3),
	}
	poly := ComputePolynomialFromRoots(roots)
	for _, root := range roots {
		value := EvaluatePolynomial(poly, root)
		if !value.IsZero() {
			t.Fatal("ComputePolynomialFromRoots should vanish at every root")
		}
	}

	derivative := Differentiate(makePolynomial(6, 11, 6, 1))
	if !equalPolynomials(derivative, makePolynomial(11, 12, 3)) {
		t.Fatal("Differentiate returned the wrong polynomial")
	}
}

func TestLagrangeInterpolation(t *testing.T) {
	pointsX := []*fr.Element{
		new(fr.Element).SetUint64(0),
		new(fr.Element).SetUint64(1),
		new(fr.Element).SetUint64(2),
	}
	pointsY := []*fr.Element{
		new(fr.Element).SetUint64(1),
		new(fr.Element).SetUint64(6),
		new(fr.Element).SetUint64(17),
	}

	poly := LagrangeInterpolation(pointsX, pointsY)
	if !equalPolynomials(poly, makePolynomial(1, 2, 3)) {
		t.Fatal("LagrangeInterpolation did not recover the original polynomial")
	}
}

func TestExtendedGCD(t *testing.T) {
	a := makePolynomial(2, 3, 1) // (x+1)(x+2)
	b := makePolynomial(3, 4, 1) // (x+1)(x+3)

	gcd, s, u := ExtendedGCD(a, b)
	if !equalPolynomials(gcd, makePolynomial(1, 1)) {
		t.Fatal("ExtendedGCD returned the wrong gcd")
	}

	left := AddPolynomials(MultiplyPolynomials(s, a), MultiplyPolynomials(u, b))
	if !equalPolynomials(left, gcd) {
		t.Fatal("ExtendedGCD Bezout identity does not hold")
	}
}
