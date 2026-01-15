package polynomial

import (
	"testing"

	fr "github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

// 辅助函数：从 uint64 数组创建多项式
func makePolynomial(coeffs ...uint64) []*fr.Element {
	poly := make([]*fr.Element, len(coeffs))
	for i, c := range coeffs {
		elem := new(fr.Element).SetUint64(c)
		poly[i] = elem
	}
	return poly
}

// 辅助函数：比较两个多项式是否相等
func polynomialsEqual(a, b []*fr.Element) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !a[i].Equal(b[i]) {
			return false
		}
	}
	return true
}

// 辅助函数：打印多项式（用于调试）
func printPolynomial(t *testing.T, name string, poly []*fr.Element) {
	t.Logf("%s: [", name)
	for i, coeff := range poly {
		t.Logf("  x^%d: %s", i, coeff.String())
	}
	t.Logf("]")
}

func TestNegatePolynomial(t *testing.T) {
	// 测试 p(x) = 1 + 2x + 3x^2
	poly := makePolynomial(1, 2, 3)
	negated := NegatePolynomial(poly)

	// 结果应该是 -1 - 2x - 3x^2
	expected := []*fr.Element{
		new(fr.Element).Neg(new(fr.Element).SetUint64(1)),
		new(fr.Element).Neg(new(fr.Element).SetUint64(2)),
		new(fr.Element).Neg(new(fr.Element).SetUint64(3)),
	}

	if !polynomialsEqual(negated, expected) {
		printPolynomial(t, "Negated", negated)
		printPolynomial(t, "Expected", expected)
		t.Error("NegatePolynomial failed")
	}

	// 测试空多项式
	empty := []*fr.Element{}
	negEmpty := NegatePolynomial(empty)
	if len(negEmpty) != 0 {
		t.Error("Negating empty polynomial should return empty")
	}

	// 验证 -(-p) = p
	doubleNeg := NegatePolynomial(negated)
	if !polynomialsEqual(doubleNeg, poly) {
		t.Error("Double negation should return original polynomial")
	}
}

func TestAddPolynomials(t *testing.T) {
	// 测试 (1 + 2x) + (3 + 4x) = 4 + 6x
	a := makePolynomial(1, 2)
	b := makePolynomial(3, 4)
	sum := AddPolynomials(a, b)

	expected := makePolynomial(4, 6)
	if !polynomialsEqual(sum, expected) {
		printPolynomial(t, "Sum", sum)
		printPolynomial(t, "Expected", expected)
		t.Error("AddPolynomials failed for same degree")
	}

	// 测试不同次数 (1 + 2x) + (3 + 4x + 5x^2) = 4 + 6x + 5x^2
	c := makePolynomial(3, 4, 5)
	sum2 := AddPolynomials(a, c)
	expected2 := makePolynomial(4, 6, 5)
	if !polynomialsEqual(sum2, expected2) {
		printPolynomial(t, "Sum", sum2)
		printPolynomial(t, "Expected", expected2)
		t.Error("AddPolynomials failed for different degrees")
	}

	// 测试加零多项式
	zero := []*fr.Element{}
	sum3 := AddPolynomials(a, zero)
	if !polynomialsEqual(sum3, a) {
		t.Error("Adding zero polynomial should return original")
	}

	// 测试交换律 a + b = b + a
	sum4 := AddPolynomials(b, a)
	if !polynomialsEqual(sum4, sum) {
		t.Error("Addition should be commutative")
	}
}

func TestSubtractPolynomials(t *testing.T) {
	// 测试 (5 + 7x) - (2 + 3x) = 3 + 4x
	a := makePolynomial(5, 7)
	b := makePolynomial(2, 3)
	diff := SubtractPolynomials(a, b)

	expected := makePolynomial(3, 4)
	if !polynomialsEqual(diff, expected) {
		printPolynomial(t, "Difference", diff)
		printPolynomial(t, "Expected", expected)
		t.Error("SubtractPolynomials failed for same degree")
	}

	// 测试不同次数 (1 + 2x + 3x^2) - (1 + x) = x + 3x^2
	c := makePolynomial(1, 2, 3)
	d := makePolynomial(1, 1)
	diff2 := SubtractPolynomials(c, d)
	expected2 := makePolynomial(0, 1, 3)
	if !polynomialsEqual(diff2, expected2) {
		printPolynomial(t, "Difference", diff2)
		printPolynomial(t, "Expected", expected2)
		t.Error("SubtractPolynomials failed for different degrees")
	}

	// 测试减零多项式
	zero := []*fr.Element{}
	diff3 := SubtractPolynomials(a, zero)
	if !polynomialsEqual(diff3, a) {
		t.Error("Subtracting zero polynomial should return original")
	}

	// 测试 a - a = 0
	selfDiff := SubtractPolynomials(a, a)
	allZero := true
	for _, coeff := range selfDiff {
		if !coeff.IsZero() {
			allZero = false
			break
		}
	}
	if !allZero {
		t.Error("Subtracting polynomial from itself should give zero")
	}

	// 测试 a - b = -(b - a)
	diff4 := SubtractPolynomials(b, a)
	negDiff := NegatePolynomial(diff)
	if !polynomialsEqual(diff4, negDiff) {
		t.Error("a - b should equal -(b - a)")
	}
}

func TestEvaluatePolynomial(t *testing.T) {
	// 测试多项式 p(x) = 1 + 2x + 3x^2
	// p(0) = 1, p(1) = 6, p(2) = 17
	poly := makePolynomial(1, 2, 3)

	tests := []struct {
		x        uint64
		expected uint64
	}{
		{0, 1},  // p(0) = 1
		{1, 6},  // p(1) = 1 + 2 + 3 = 6
		{2, 17}, // p(2) = 1 + 4 + 12 = 17
		{3, 34}, // p(3) = 1 + 6 + 27 = 34
	}

	for _, tt := range tests {
		x := new(fr.Element).SetUint64(tt.x)
		result := EvaluatePolynomial(poly, x)
		expected := new(fr.Element).SetUint64(tt.expected)

		if !result.Equal(expected) {
			t.Errorf("EvaluatePolynomial(p, %d) = %s, expected %s", tt.x, result.String(), expected.String())
		}
	}

	// 测试空多项式
	emptyPoly := []*fr.Element{}
	fiveElem := new(fr.Element).SetUint64(5)
	result := EvaluatePolynomial(emptyPoly, fiveElem)
	if !result.IsZero() {
		t.Errorf("EvaluatePolynomial(empty, 5) should be 0, got %s", result.String())
	}
}

func TestMultiPointEvaluation(t *testing.T) {
	// 测试多项式 p(x) = 1 + 2x + 3x^2
	poly := makePolynomial(1, 2, 3)
	points := []*fr.Element{
		new(fr.Element).SetUint64(0),
		new(fr.Element).SetUint64(1),
		new(fr.Element).SetUint64(2),
	}

	expected := []*fr.Element{
		new(fr.Element).SetUint64(1),  // p(0) = 1
		new(fr.Element).SetUint64(6),  // p(1) = 6
		new(fr.Element).SetUint64(17), // p(2) = 17
	}

	results := MultiPointEvaluation(poly, points)

	if len(results) != len(expected) {
		t.Fatalf("MultiPointEvaluation returned %d results, expected %d", len(results), len(expected))
	}

	for i, result := range results {
		if !result.Equal(expected[i]) {
			t.Errorf("MultiPointEvaluation result[%d] = %s, expected %s", i, result.String(), expected[i].String())
		}
	}
}

func TestMultiplyPolynomials(t *testing.T) {
	// 测试 (1 + 2x) * (3 + 4x) = 3 + 10x + 8x^2
	a := makePolynomial(1, 2)            // 1 + 2x
	b := makePolynomial(3, 4)            // 3 + 4x
	expected := makePolynomial(3, 10, 8) // 3 + 10x + 8x^2

	result := MultiplyPolynomials(a, b)

	if !polynomialsEqual(result, expected) {
		printPolynomial(t, "Result", result)
		printPolynomial(t, "Expected", expected)
		t.Errorf("MultiplyPolynomials failed")
	}

	// 测试空多项式
	empty := []*fr.Element{}
	result = MultiplyPolynomials(a, empty)
	if len(result) != 0 {
		t.Errorf("MultiplyPolynomials with empty polynomial should return empty")
	}
}

func TestDividePolynomial(t *testing.T) {
	// 测试 (x^2 - 1) / (x - 1) = (x + 1), 余数 0
	// x^2 - 1 = -1 + 0x + x^2
	var one fr.Element
	one.SetOne()
	negOne := new(fr.Element).Neg(&one)
	zero := new(fr.Element)

	dividend := []*fr.Element{negOne, zero, &one} // -1 + 0x + x^2
	divisor := []*fr.Element{negOne, &one}        // -1 + x

	quotient, remainder := DividePolynomial(dividend, divisor)

	// 商应该是 1 + x
	expectedQuotient := []*fr.Element{&one, &one}
	if !polynomialsEqual(quotient, expectedQuotient) {
		printPolynomial(t, "Quotient", quotient)
		printPolynomial(t, "Expected Quotient", expectedQuotient)
		t.Errorf("DividePolynomial quotient incorrect")
	}

	// 余数应该是 0
	if len(remainder) != 1 || !remainder[0].IsZero() {
		printPolynomial(t, "Remainder", remainder)
		t.Errorf("DividePolynomial remainder should be 0")
	}

	// 测试有余数的情况: (x^2 + 1) / (x - 1)
	dividend2 := makePolynomial(1, 0, 1) // 1 + 0x + x^2
	one2 := new(fr.Element).SetUint64(1)
	negOne2 := new(fr.Element).Neg(one2)
	divisor2 := []*fr.Element{negOne2, one2} // -1 + x

	quotient2, remainder2 := DividePolynomial(dividend2, divisor2)

	// 验证：dividend = quotient * divisor + remainder
	product := MultiplyPolynomials(quotient2, divisor2)
	reconstructed := make([]*fr.Element, len(product))
	for i := range product {
		reconstructed[i] = new(fr.Element).Set(product[i])
	}
	for i := range remainder2 {
		if i < len(reconstructed) {
			reconstructed[i].Add(reconstructed[i], remainder2[i])
		} else {
			reconstructed = append(reconstructed, remainder2[i])
		}
	}

	// 移除高次的零项
	for len(reconstructed) > 1 && reconstructed[len(reconstructed)-1].IsZero() {
		reconstructed = reconstructed[:len(reconstructed)-1]
	}

	if !polynomialsEqual(reconstructed, dividend2) {
		printPolynomial(t, "Original dividend", dividend2)
		printPolynomial(t, "Reconstructed", reconstructed)
		printPolynomial(t, "Quotient", quotient2)
		printPolynomial(t, "Remainder", remainder2)
		t.Errorf("DividePolynomial: quotient * divisor + remainder != dividend")
	}
}

func TestLagrangeInterpolation(t *testing.T) {
	// 测试通过三个点插值得到二次多项式
	// 使用已知多项式 p(x) = 1 + 2x + 3x^2
	// 取三个点: (0,1), (1,6), (2,17)
	originalpoly := makePolynomial(1, 2, 3)

	pointsX := []*fr.Element{
		new(fr.Element).SetUint64(0),
		new(fr.Element).SetUint64(1),
		new(fr.Element).SetUint64(2),
	}

	pointsY := []*fr.Element{
		new(fr.Element).SetUint64(1),  // p(0)
		new(fr.Element).SetUint64(6),  // p(1)
		new(fr.Element).SetUint64(17), // p(2)
	}

	interpolated := LagrangeInterpolation(pointsX, pointsY)

	if !polynomialsEqual(interpolated, originalpoly) {
		printPolynomial(t, "Interpolated", interpolated)
		printPolynomial(t, "Original", originalpoly)
		t.Errorf("LagrangeInterpolation failed to reconstruct polynomial")
	}

	// 验证插值多项式在原点上的值
	for i, x := range pointsX {
		result := EvaluatePolynomial(interpolated, x)
		if !result.Equal(pointsY[i]) {
			t.Errorf("Interpolated polynomial at x=%s: got %s, expected %s",
				x.String(), result.String(), pointsY[i].String())
		}
	}
}

func TestComputePolynomialFromRoots(t *testing.T) {
	// 测试从根 {1, 2, 3} 构建多项式
	// (x-1)(x-2)(x-3) = x^3 - 6x^2 + 11x - 6
	roots := []*fr.Element{
		new(fr.Element).SetUint64(1),
		new(fr.Element).SetUint64(2),
		new(fr.Element).SetUint64(3),
	}

	poly := ComputePolynomialFromRoots(roots)

	// 验证在根处的值应该为 0
	for _, root := range roots {
		result := EvaluatePolynomial(poly, root)
		if !result.IsZero() {
			t.Errorf("Polynomial should be 0 at root %s, got %s", root.String(), result.String())
		}
	}

	// 验证多项式系数（手动计算）
	// (x-1)(x-2)(x-3) = (x-1)[(x-2)(x-3)]
	// (x-2)(x-3) = x^2 - 5x + 6
	// (x-1)(x^2 - 5x + 6) = x^3 - 5x^2 + 6x - x^2 + 5x - 6 = x^3 - 6x^2 + 11x - 6
	expected := []*fr.Element{
		new(fr.Element).Neg(new(fr.Element).SetUint64(6)), // -6
		new(fr.Element).SetUint64(11),                     // 11
		new(fr.Element).Neg(new(fr.Element).SetUint64(6)), // -6
		new(fr.Element).SetUint64(1),                      // 1
	}

	if !polynomialsEqual(poly, expected) {
		printPolynomial(t, "Result", poly)
		printPolynomial(t, "Expected", expected)
		t.Errorf("ComputePolynomialFromRoots coefficients incorrect")
	}

	// 测试空根列表（应返回常数多项式 1）
	emptyRoots := []*fr.Element{}
	poly = ComputePolynomialFromRoots(emptyRoots)
	expectedConstant := []*fr.Element{new(fr.Element).SetUint64(1)}
	if !polynomialsEqual(poly, expectedConstant) {
		t.Errorf("ComputePolynomialFromRoots with empty roots should return [1]")
	}
}

func TestPolynomialOperationsConsistency(t *testing.T) {
	// 综合测试：验证多项式运算的一致性
	// 创建两个多项式并进行各种运算，检查结果的一致性

	a := makePolynomial(1, 2, 3) // 1 + 2x + 3x^2
	b := makePolynomial(4, 5)    // 4 + 5x

	// 测试乘法和求值的一致性
	product := MultiplyPolynomials(a, b)
	testPoint := new(fr.Element).SetUint64(7)

	// 方法1：直接求值乘积
	result1 := EvaluatePolynomial(product, testPoint)

	// 方法2：分别求值再相乘
	evalA := EvaluatePolynomial(a, testPoint)
	evalB := EvaluatePolynomial(b, testPoint)
	result2 := new(fr.Element).Mul(evalA, evalB)

	if !result1.Equal(result2) {
		t.Errorf("Multiplication consistency check failed: %s != %s", result1.String(), result2.String())
	}
}

func TestDivideByLinearFactor(t *testing.T) {
	// 测试 (x^2 - 1) / (x - 1) = x + 1
	// x^2 - 1 = (x - 1)(x + 1)，所以除以 (x - 1) 应该得到 (x + 1)
	// 多项式: -1 + 0x + 1x^2
	poly := []*fr.Element{
		new(fr.Element).Neg(new(fr.Element).SetOne()), // -1
		new(fr.Element),          // 0
		new(fr.Element).SetOne(), // 1
	}
	root := new(fr.Element).SetUint64(1) // root = 1，除以 (x - 1)

	quotient := DivideByLinearFactor(poly, root)

	// 商应该是 1 + x (即 [1, 1])
	expected := []*fr.Element{
		new(fr.Element).SetOne(), // 1
		new(fr.Element).SetOne(), // 1
	}

	if !polynomialsEqual(quotient, expected) {
		printPolynomial(t, "Quotient", quotient)
		printPolynomial(t, "Expected", expected)
		t.Errorf("DivideByLinearFactor failed for (x^2 - 1) / (x - 1)")
	}

	// 验证：quotient * (x - root) + 0 = original polynomial
	negRoot := new(fr.Element).Neg(root)
	one := new(fr.Element).SetOne()
	divisor := []*fr.Element{negRoot, one} // (x - 1)

	product := MultiplyPolynomials(quotient, divisor)

	if !polynomialsEqual(product, poly) {
		printPolynomial(t, "Original", poly)
		printPolynomial(t, "Product", product)
		t.Errorf("DivideByLinearFactor: quotient * divisor != original")
	}

	// 测试 (x^3 - 6x^2 + 11x - 6) / (x - 1) = x^2 - 5x + 6
	// 这是 (x-1)(x-2)(x-3) / (x-1) = (x-2)(x-3)
	poly2 := []*fr.Element{
		new(fr.Element).Neg(new(fr.Element).SetUint64(6)), // -6
		new(fr.Element).SetUint64(11),                     // 11
		new(fr.Element).Neg(new(fr.Element).SetUint64(6)), // -6
		new(fr.Element).SetOne(),                          // 1
	}
	root2 := new(fr.Element).SetUint64(1)

	quotient2 := DivideByLinearFactor(poly2, root2)

	// 商应该是 x^2 - 5x + 6 (即 [6, -5, 1])
	expected2 := []*fr.Element{
		new(fr.Element).SetUint64(6),                      // 6
		new(fr.Element).Neg(new(fr.Element).SetUint64(5)), // -5
		new(fr.Element).SetOne(),                          // 1
	}

	if !polynomialsEqual(quotient2, expected2) {
		printPolynomial(t, "Quotient", quotient2)
		printPolynomial(t, "Expected", expected2)
		t.Errorf("DivideByLinearFactor failed for (x^3 - 6x^2 + 11x - 6) / (x - 1)")
	}

	// 验证商在根 2 和 3 处为零
	root2Val := new(fr.Element).SetUint64(2)
	root3Val := new(fr.Element).SetUint64(3)

	evalAt2 := EvaluatePolynomial(quotient2, root2Val)
	evalAt3 := EvaluatePolynomial(quotient2, root3Val)

	if !evalAt2.IsZero() {
		t.Errorf("Quotient should be 0 at x=2, got %s", evalAt2.String())
	}
	if !evalAt3.IsZero() {
		t.Errorf("Quotient should be 0 at x=3, got %s", evalAt3.String())
	}

	// 测试除以非根的情况，结果应该不精确（因为合成除法会有余数）
	poly3 := makePolynomial(1, 2, 3) // 1 + 2x + 3x^2
	nonRoot := new(fr.Element).SetUint64(5)

	quotient3 := DivideByLinearFactor(poly3, nonRoot)

	// 重构并检查（应该有误差，因为 5 不是根）
	negNonRoot := new(fr.Element).Neg(nonRoot)
	oneVal := new(fr.Element).SetOne()
	divisor3 := []*fr.Element{negNonRoot, oneVal}

	product3 := MultiplyPolynomials(quotient3, divisor3)

	// 原多项式在 x=5 的值
	originalEval := EvaluatePolynomial(poly3, nonRoot)
	// 乘积在 x=5 的值应该是 0（因为被 (x-5) 整除）
	productEval := EvaluatePolynomial(product3, nonRoot)

	// product3 和 poly3 应该相差一个常数项（余数）
	if polynomialsEqual(product3, poly3) {
		t.Errorf("DivideByLinearFactor by non-root should not give exact result")
	}

	// 计算余数
	remainder := new(fr.Element).Sub(originalEval, productEval)
	t.Logf("Remainder when dividing by non-root: %s", remainder.String())
}

func TestDivideByLinearFactorWithRemainder(t *testing.T) {
	// 测试 1: (x^2 - 1) / (x - 1) = (x + 1), 余数 0
	// x^2 - 1 = (x - 1)(x + 1)
	poly1 := []*fr.Element{
		new(fr.Element).Neg(new(fr.Element).SetOne()), // -1
		new(fr.Element),          // 0
		new(fr.Element).SetOne(), // 1
	}
	root1 := new(fr.Element).SetUint64(1)

	quotient1, remainder1 := DivideByLinearFactorWithRemainder(poly1, root1)

	// 商应该是 1 + x
	expectedQuotient1 := []*fr.Element{
		new(fr.Element).SetOne(), // 1
		new(fr.Element).SetOne(), // 1
	}

	if !polynomialsEqual(quotient1, expectedQuotient1) {
		printPolynomial(t, "Quotient", quotient1)
		printPolynomial(t, "Expected", expectedQuotient1)
		t.Errorf("DivideByLinearFactorWithRemainder quotient incorrect")
	}

	// 余数应该是 0（因为 1 是根）
	if !remainder1.IsZero() {
		t.Errorf("Remainder should be 0, got %s", remainder1.String())
	}

	// 测试 2: (x^2 + x + 1) / (x - 2)，2 不是根
	poly2 := makePolynomial(1, 1, 1) // 1 + x + x^2
	point2 := new(fr.Element).SetUint64(2)

	quotient2, remainder2 := DivideByLinearFactorWithRemainder(poly2, point2)

	// 验证余数定理：余数应该等于 p(2)
	expectedRemainder2 := EvaluatePolynomial(poly2, point2)

	if !remainder2.Equal(expectedRemainder2) {
		t.Errorf("Remainder theorem failed: remainder = %s, p(2) = %s",
			remainder2.String(), expectedRemainder2.String())
	}

	// 验证：quotient * (x - point) + remainder = original
	negPoint2 := new(fr.Element).Neg(point2)
	one := new(fr.Element).SetOne()
	divisor2 := []*fr.Element{negPoint2, one}

	product2 := MultiplyPolynomials(quotient2, divisor2)

	// 添加余数到乘积的常数项
	reconstructed2 := make([]*fr.Element, len(product2))
	for i := range product2 {
		reconstructed2[i] = new(fr.Element).Set(product2[i])
	}
	reconstructed2[0].Add(reconstructed2[0], remainder2)

	if !polynomialsEqual(reconstructed2, poly2) {
		printPolynomial(t, "Original", poly2)
		printPolynomial(t, "Reconstructed", reconstructed2)
		printPolynomial(t, "Quotient", quotient2)
		t.Errorf("Reconstruction failed: quotient * (x - point) + remainder != original")
	}

	// 测试 3: (x^3 - 6x^2 + 11x - 6) / (x - 3)，3 是根
	poly3 := []*fr.Element{
		new(fr.Element).Neg(new(fr.Element).SetUint64(6)), // -6
		new(fr.Element).SetUint64(11),                     // 11
		new(fr.Element).Neg(new(fr.Element).SetUint64(6)), // -6
		new(fr.Element).SetOne(),                          // 1
	}
	root3 := new(fr.Element).SetUint64(3)

	quotient3, remainder3 := DivideByLinearFactorWithRemainder(poly3, root3)

	// 余数应该是 0
	if !remainder3.IsZero() {
		t.Errorf("Remainder should be 0 when dividing by a root, got %s", remainder3.String())
	}

	// 商应该是 (x-1)(x-2) = x^2 - 3x + 2
	expectedQuotient3 := []*fr.Element{
		new(fr.Element).SetUint64(2),                      // 2
		new(fr.Element).Neg(new(fr.Element).SetUint64(3)), // -3
		new(fr.Element).SetOne(),                          // 1
	}

	if !polynomialsEqual(quotient3, expectedQuotient3) {
		printPolynomial(t, "Quotient", quotient3)
		printPolynomial(t, "Expected", expectedQuotient3)
		t.Errorf("DivideByLinearFactorWithRemainder quotient incorrect")
	}

	// 测试 4: 常数多项式除法
	poly4 := []*fr.Element{new(fr.Element).SetUint64(5)} // 常数 5
	point4 := new(fr.Element).SetUint64(7)

	quotient4, remainder4 := DivideByLinearFactorWithRemainder(poly4, point4)

	// 商应该是空多项式（长度为 0）
	if len(quotient4) != 0 {
		t.Errorf("Quotient of constant polynomial should be empty, got length %d", len(quotient4))
	}

	// 余数应该是常数 5
	expectedRemainder4 := new(fr.Element).SetUint64(5)
	if !remainder4.Equal(expectedRemainder4) {
		t.Errorf("Remainder should be 5, got %s", remainder4.String())
	}

	// 测试 5: 验证余数定理对随机点和多项式
	poly5 := makePolynomial(3, 7, 2, 5) // 3 + 7x + 2x^2 + 5x^3
	point5 := new(fr.Element).SetUint64(13)

	quotient5, remainder5 := DivideByLinearFactorWithRemainder(poly5, point5)

	// 余数应该等于 p(13)
	expectedRemainder5 := EvaluatePolynomial(poly5, point5)

	if !remainder5.Equal(expectedRemainder5) {
		t.Errorf("Remainder theorem failed: remainder = %s, p(13) = %s",
			remainder5.String(), expectedRemainder5.String())
	}

	// 验证完整重构
	negPoint5 := new(fr.Element).Neg(point5)
	oneVal := new(fr.Element).SetOne()
	divisor5 := []*fr.Element{negPoint5, oneVal}

	product5 := MultiplyPolynomials(quotient5, divisor5)
	reconstructed5 := make([]*fr.Element, len(product5))
	for i := range product5 {
		reconstructed5[i] = new(fr.Element).Set(product5[i])
	}
	reconstructed5[0].Add(reconstructed5[0], remainder5)

	if !polynomialsEqual(reconstructed5, poly5) {
		printPolynomial(t, "Original", poly5)
		printPolynomial(t, "Reconstructed", reconstructed5)
		t.Errorf("Full reconstruction failed")
	}
}
