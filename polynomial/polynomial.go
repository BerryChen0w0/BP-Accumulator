package polynomial

import (
	fr "github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

func zeroElement() *fr.Element {
	return new(fr.Element).SetZero()
}

func oneElement() *fr.Element {
	return new(fr.Element).SetOne()
}

func copyElement(e *fr.Element) *fr.Element {
	if e == nil {
		return zeroElement()
	}
	return new(fr.Element).Set(e)
}

func copyPolynomial(poly []*fr.Element) []*fr.Element {
	result := make([]*fr.Element, len(poly))
	for i, coeff := range poly {
		result[i] = copyElement(coeff)
	}
	return result
}

func Normalize(poly []*fr.Element) []*fr.Element {
	if len(poly) == 0 {
		return []*fr.Element{zeroElement()}
	}

	result := copyPolynomial(poly)
	last := len(result) - 1
	for last >= 0 && result[last].IsZero() {
		last--
	}
	if last < 0 {
		return []*fr.Element{zeroElement()}
	}
	return result[:last+1]
}

func IsZeroPolynomial(poly []*fr.Element) bool {
	normalized := Normalize(poly)
	return len(normalized) == 1 && normalized[0].IsZero()
}

func degree(poly []*fr.Element) int {
	return len(Normalize(poly)) - 1
}

func leadingCoefficient(poly []*fr.Element) *fr.Element {
	normalized := Normalize(poly)
	return normalized[len(normalized)-1]
}

func EvaluatePolynomial(poly []*fr.Element, x *fr.Element) *fr.Element {
	normalized := Normalize(poly)
	if IsZeroPolynomial(normalized) {
		return zeroElement()
	}

	result := copyElement(normalized[len(normalized)-1])
	for i := len(normalized) - 2; i >= 0; i-- {
		result.Mul(result, x)
		result.Add(result, normalized[i])
	}
	return result
}

func MultiPointEvaluation(poly []*fr.Element, points []*fr.Element) []*fr.Element {
	results := make([]*fr.Element, len(points))
	for i, point := range points {
		results[i] = EvaluatePolynomial(poly, point)
	}
	return results
}

func NegatePolynomial(poly []*fr.Element) []*fr.Element {
	normalized := Normalize(poly)
	result := make([]*fr.Element, len(normalized))
	for i := range normalized {
		result[i] = new(fr.Element).Neg(normalized[i])
	}
	return Normalize(result)
}

// InversePolynomial is only defined for non-zero constant polynomials over fr[X].
func InversePolynomial(poly []*fr.Element) []*fr.Element {
	normalized := Normalize(poly)
	if len(normalized) != 1 || normalized[0].IsZero() {
		panic("polynomial multiplicative inverse is only defined for non-zero constants")
	}
	return []*fr.Element{new(fr.Element).Inverse(normalized[0])}
}

func AddPolynomials(a, b []*fr.Element) []*fr.Element {
	na := Normalize(a)
	nb := Normalize(b)
	maxLen := len(na)
	if len(nb) > maxLen {
		maxLen = len(nb)
	}

	result := make([]*fr.Element, maxLen)
	for i := 0; i < maxLen; i++ {
		result[i] = zeroElement()
		if i < len(na) {
			result[i].Add(result[i], na[i])
		}
		if i < len(nb) {
			result[i].Add(result[i], nb[i])
		}
	}
	return Normalize(result)
}

func SubtractPolynomials(a, b []*fr.Element) []*fr.Element {
	na := Normalize(a)
	nb := Normalize(b)
	maxLen := len(na)
	if len(nb) > maxLen {
		maxLen = len(nb)
	}

	result := make([]*fr.Element, maxLen)
	for i := 0; i < maxLen; i++ {
		result[i] = zeroElement()
		if i < len(na) {
			result[i].Add(result[i], na[i])
		}
		if i < len(nb) {
			result[i].Sub(result[i], nb[i])
		}
	}
	return Normalize(result)
}

func MultiplyByScalar(poly []*fr.Element, scalar *fr.Element) []*fr.Element {
	normalized := Normalize(poly)
	if scalar.IsZero() || IsZeroPolynomial(normalized) {
		return []*fr.Element{zeroElement()}
	}

	result := make([]*fr.Element, len(normalized))
	for i := range normalized {
		result[i] = new(fr.Element).Mul(normalized[i], scalar)
	}
	return Normalize(result)
}

func MultiplyPolynomials(a, b []*fr.Element) []*fr.Element {
	na := Normalize(a)
	nb := Normalize(b)
	if IsZeroPolynomial(na) || IsZeroPolynomial(nb) {
		return []*fr.Element{zeroElement()}
	}

	result := make([]*fr.Element, len(na)+len(nb)-1)
	for i := range result {
		result[i] = zeroElement()
	}

	for i := 0; i < len(na); i++ {
		for j := 0; j < len(nb); j++ {
			temp := new(fr.Element).Mul(na[i], nb[j])
			result[i+j].Add(result[i+j], temp)
		}
	}
	return Normalize(result)
}

func DividePolynomial(dividend, divisor []*fr.Element) (quotient, remainder []*fr.Element) {
	ndividend := Normalize(dividend)
	ndivisor := Normalize(divisor)
	if IsZeroPolynomial(ndivisor) {
		panic("division by zero polynomial")
	}
	if IsZeroPolynomial(ndividend) {
		return []*fr.Element{zeroElement()}, []*fr.Element{zeroElement()}
	}
	if degree(ndividend) < degree(ndivisor) {
		return []*fr.Element{zeroElement()}, ndividend
	}

	remainder = copyPolynomial(ndividend)
	quotient = make([]*fr.Element, degree(ndividend)-degree(ndivisor)+1)
	for i := range quotient {
		quotient[i] = zeroElement()
	}

	divisorLeadInv := new(fr.Element).Inverse(leadingCoefficient(ndivisor))
	for degree(remainder) >= degree(ndivisor) && !IsZeroPolynomial(remainder) {
		shift := degree(remainder) - degree(ndivisor)
		coeff := new(fr.Element).Mul(leadingCoefficient(remainder), divisorLeadInv)
		quotient[shift].Set(coeff)

		for i := 0; i < len(ndivisor); i++ {
			temp := new(fr.Element).Mul(coeff, ndivisor[i])
			remainder[shift+i].Sub(remainder[shift+i], temp)
		}
		remainder = Normalize(remainder)
	}

	return Normalize(quotient), Normalize(remainder)
}

func DivideByLinearFactor(poly []*fr.Element, root *fr.Element) []*fr.Element {
	quotient, remainder := DivideByLinearPolyWithRemainder(poly, root)
	if !remainder.IsZero() {
		panic("polynomial is not divisible by the requested linear factor")
	}
	return quotient
}

func DivideByLinearPolyWithRemainder(poly []*fr.Element, point *fr.Element) (quotient []*fr.Element, remainder *fr.Element) {
	normalized := Normalize(poly)
	if IsZeroPolynomial(normalized) {
		panic("cannot divide zero polynomial")
	}

	divisor := []*fr.Element{new(fr.Element).Neg(point), oneElement()}
	quotient, remainderPoly := DividePolynomial(normalized, divisor)
	remainder = copyElement(remainderPoly[0])
	return quotient, remainder
}

func Differentiate(poly []*fr.Element) []*fr.Element {
	normalized := Normalize(poly)
	if len(normalized) <= 1 {
		return []*fr.Element{zeroElement()}
	}

	result := make([]*fr.Element, len(normalized)-1)
	for i := 1; i < len(normalized); i++ {
		multiplier := new(fr.Element).SetUint64(uint64(i))
		result[i-1] = new(fr.Element).Mul(normalized[i], multiplier)
	}
	return Normalize(result)
}

func ExtendedGCD(a, b []*fr.Element) (gcd, s, t []*fr.Element) {
	r0 := Normalize(a)
	r1 := Normalize(b)
	s0 := []*fr.Element{oneElement()}
	s1 := []*fr.Element{zeroElement()}
	t0 := []*fr.Element{zeroElement()}
	t1 := []*fr.Element{oneElement()}

	for !IsZeroPolynomial(r1) {
		q, r := DividePolynomial(r0, r1)
		r0, r1 = r1, r
		s0, s1 = s1, SubtractPolynomials(s0, MultiplyPolynomials(q, s1))
		t0, t1 = t1, SubtractPolynomials(t0, MultiplyPolynomials(q, t1))
	}

	if IsZeroPolynomial(r0) {
		return []*fr.Element{zeroElement()}, []*fr.Element{zeroElement()}, []*fr.Element{zeroElement()}
	}

	leadInv := new(fr.Element).Inverse(leadingCoefficient(r0))
	return MultiplyByScalar(r0, leadInv), MultiplyByScalar(s0, leadInv), MultiplyByScalar(t0, leadInv)
}

func LagrangeInterpolation(pointsX, pointsY []*fr.Element) []*fr.Element {
	if len(pointsX) != len(pointsY) {
		panic("pointsX and pointsY must have the same length")
	}
	if len(pointsX) == 0 {
		return []*fr.Element{zeroElement()}
	}

	n := len(pointsX)
	result := make([]*fr.Element, n)
	for i := range result {
		result[i] = zeroElement()
	}

	for i := 0; i < n; i++ {
		numerator := []*fr.Element{oneElement()}
		denominator := oneElement()

		for j := 0; j < n; j++ {
			if i == j {
				continue
			}

			negXj := new(fr.Element).Neg(pointsX[j])
			numerator = MultiplyPolynomials(numerator, []*fr.Element{negXj, oneElement()})

			diff := new(fr.Element).Sub(pointsX[i], pointsX[j])
			denominator.Mul(denominator, diff)
		}

		denominatorInv := new(fr.Element).Inverse(denominator)
		scaledBasis := MultiplyByScalar(numerator, new(fr.Element).Mul(pointsY[i], denominatorInv))
		result = AddPolynomials(result, scaledBasis)
	}

	return Normalize(result)
}

func ComputePolynomialFromRoots(roots []*fr.Element) []*fr.Element {
	if len(roots) == 0 {
		return []*fr.Element{oneElement()}
	}

	result := []*fr.Element{oneElement()}
	for _, root := range roots {
		negRoot := new(fr.Element).Neg(root)
		result = MultiplyPolynomials(result, []*fr.Element{negRoot, oneElement()})
	}
	return Normalize(result)
}
