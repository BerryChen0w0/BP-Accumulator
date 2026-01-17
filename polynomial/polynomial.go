package polynomial

import (
	fr "github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

// 这里写多项式的运算（乘法除法多点eval等等）【之后可以试着作为pr提交到gnark-crypto？】
// TODO： 这里现在的实现都是朴素的做法，之后可以考虑更高效的实现（FFT等）

func EvaluatePolynomial(poly []*fr.Element, x *fr.Element) *fr.Element {
	if len(poly) == 0 {
		return new(fr.Element)
	}

	// 使用 Horner's method: p(x) = a0 + x(a1 + x(a2 + ... + x*an))
	result := new(fr.Element).Set(poly[len(poly)-1])
	for i := len(poly) - 2; i >= 0; i-- {
		result.Mul(result, x)
		result.Add(result, poly[i])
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
	result := make([]*fr.Element, len(poly))
	for i := range poly {
		result[i] = new(fr.Element).Neg(poly[i])
	}
	return result
}

func AddPolynomials(a, b []*fr.Element) []*fr.Element {
	maxLen := len(a)
	if len(b) > maxLen {
		maxLen = len(b)
	}

	result := make([]*fr.Element, maxLen)
	for i := 0; i < maxLen; i++ {
		result[i] = new(fr.Element)
		if i < len(a) {
			result[i].Add(result[i], a[i])
		}
		if i < len(b) {
			result[i].Add(result[i], b[i])
		}
	}
	return result
}

func SubtractPolynomials(a, b []*fr.Element) []*fr.Element {
	maxLen := len(a)
	if len(b) > maxLen {
		maxLen = len(b)
	}

	result := make([]*fr.Element, maxLen)
	for i := 0; i < maxLen; i++ {
		result[i] = new(fr.Element)
		if i < len(a) {
			result[i].Add(result[i], a[i])
		}
		if i < len(b) {
			result[i].Sub(result[i], b[i])
		}
	}
	return result
}

func MultiplyByScalar(poly []*fr.Element, scalar *fr.Element) []*fr.Element {
	result := make([]*fr.Element, len(poly))
	for i := range poly {
		result[i] = new(fr.Element).Mul(poly[i], scalar)
	}
	return result
}

func MultiplyPolynomials(a, b []*fr.Element) []*fr.Element {
	if len(a) == 0 || len(b) == 0 {
		return []*fr.Element{}
	}

	// 结果多项式的次数是 deg(a) + deg(b)
	result := make([]*fr.Element, len(a)+len(b)-1)
	for i := range result {
		result[i] = new(fr.Element)
	}

	// 朴素乘法: (a0 + a1*x + ...) * (b0 + b1*x + ...)
	for i := 0; i < len(a); i++ {
		for j := 0; j < len(b); j++ {
			temp := new(fr.Element).Mul(a[i], b[j])
			result[i+j].Add(result[i+j], temp)
		}
	}
	return result
}

func DividePolynomial(dividend, divisor []*fr.Element) (quotient, remainder []*fr.Element) {
	if len(divisor) == 0 {
		panic("division by zero polynomial")
	}

	// 移除 divisor 的前导零
	divisorDeg := len(divisor) - 1
	for divisorDeg >= 0 && divisor[divisorDeg].IsZero() {
		divisorDeg--
	}
	if divisorDeg < 0 {
		panic("division by zero polynomial")
	}

	// 复制 dividend 作为 remainder
	remainder = make([]*fr.Element, len(dividend))
	for i := range dividend {
		remainder[i] = new(fr.Element).Set(dividend[i])
	}

	remainderDeg := len(remainder) - 1
	for remainderDeg >= 0 && remainder[remainderDeg].IsZero() {
		remainderDeg--
	}

	if remainderDeg < divisorDeg {
		// dividend 的次数小于 divisor，商为 0
		return []*fr.Element{new(fr.Element)}, remainder[:remainderDeg+1]
	}

	// 多项式长除法
	quotient = make([]*fr.Element, remainderDeg-divisorDeg+1)
	for i := range quotient {
		quotient[i] = new(fr.Element)
	}

	divisorLeading := divisor[divisorDeg]
	divisorLeadingInv := new(fr.Element).Inverse(divisorLeading)

	for remainderDeg >= divisorDeg {
		// 计算商的当前项
		coeff := new(fr.Element).Mul(remainder[remainderDeg], divisorLeadingInv)
		quotient[remainderDeg-divisorDeg].Set(coeff)

		// 从 remainder 中减去 coeff * divisor * x^(remainderDeg - divisorDeg)
		for i := 0; i <= divisorDeg; i++ {
			temp := new(fr.Element).Mul(coeff, divisor[i])
			remainder[remainderDeg-divisorDeg+i].Sub(remainder[remainderDeg-divisorDeg+i], temp)
		}

		// 更新 remainder 的次数
		remainderDeg--
		for remainderDeg >= 0 && remainder[remainderDeg].IsZero() {
			remainderDeg--
		}
	}

	if remainderDeg < 0 {
		remainder = []*fr.Element{new(fr.Element)}
	} else {
		remainder = remainder[:remainderDeg+1]
	}

	return quotient, remainder
}

func DivideByLinearFactor(poly []*fr.Element, root *fr.Element) []*fr.Element {
	if len(poly) == 0 {
		panic("cannot divide zero polynomial")
	}

	quotient := make([]*fr.Element, len(poly)-1)
	for i := range quotient {
		quotient[i] = new(fr.Element)
	}

	// 使用合成除法
	remainder := new(fr.Element).SetZero()
	for i := len(poly) - 1; i >= 0; i-- {
		current := new(fr.Element).Add(poly[i], remainder)
		if i > 0 {
			quotient[i-1].Set(current)
			remainder.Mul(current, root)
		}
	}

	return quotient
}

func DivideByLinearPolyWithRemainder(poly []*fr.Element, point *fr.Element) (quotient []*fr.Element, remainder *fr.Element) {
	if len(poly) == 0 {
		panic("cannot divide zero polynomial")
	}

	quotient = make([]*fr.Element, len(poly)-1)
	for i := range quotient {
		quotient[i] = new(fr.Element)
	}

	// 标准综合除法示例 (Q(x) = P(x) / (x - a))
	remainder = new(fr.Element).SetZero()
	for i := len(poly) - 1; i >= 1; i-- {
		// quotient[i-1] = poly[i] + remainder
		quotient[i-1].Add(poly[i], remainder)
		// 下一轮的位移量 = quotient[i-1] * point
		remainder.Mul(quotient[i-1], point)
	}
	remainder.Add(remainder, poly[0]) // 最后的余数

	return quotient, remainder
}

func LagrangeInterpolation(pointsX, pointsY []*fr.Element) []*fr.Element {
	if len(pointsX) != len(pointsY) {
		panic("pointsX and pointsY must have the same length")
	}
	if len(pointsX) == 0 {
		return []*fr.Element{}
	}

	n := len(pointsX)
	result := make([]*fr.Element, n)
	for i := range result {
		result[i] = new(fr.Element)
	}

	// L(x) = Σ yi * Li(x)
	// Li(x) = Π (x - xj) / (xi - xj) for j != i
	for i := 0; i < n; i++ {
		// 构建 Li(x) = Π (x - xj) for j != i
		one := new(fr.Element).SetOne()
		numerator := []*fr.Element{one}
		denominator := new(fr.Element).SetOne()

		for j := 0; j < n; j++ {
			if i == j {
				continue
			}

			// numerator *= (x - xj)
			negXj := new(fr.Element).Neg(pointsX[j])
			binomialOne := new(fr.Element).SetOne()
			binomial := []*fr.Element{negXj, binomialOne}
			numerator = MultiplyPolynomials(numerator, binomial)

			// denominator *= (xi - xj)
			diff := new(fr.Element).Sub(pointsX[i], pointsX[j])
			denominator.Mul(denominator, diff)
		}

		// Li(x) = numerator / denominator
		denominatorInv := new(fr.Element).Inverse(denominator)
		for k := range numerator {
			numerator[k].Mul(numerator[k], denominatorInv)
		}

		// result += yi * Li(x)
		for k := range numerator {
			temp := new(fr.Element).Mul(pointsY[i], numerator[k])
			result[k].Add(result[k], temp)
		}
	}

	return result
}

func ComputePolynomialFromRoots(roots []*fr.Element) []*fr.Element {
	if len(roots) == 0 {
		one := new(fr.Element).SetOne()
		return []*fr.Element{one}
	}

	// 构建多项式 (x - r1)(x - r2)...(x - rn)
	resultOne := new(fr.Element).SetOne()
	result := []*fr.Element{resultOne}

	for _, root := range roots {
		// result *= (x - root)
		negRoot := new(fr.Element).Neg(root)
		binomialOne := new(fr.Element).SetOne()
		binomial := []*fr.Element{negRoot, binomialOne}
		result = MultiplyPolynomials(result, binomial)
	}

	return result
}
