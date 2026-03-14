package accumulator

import (
	"testing"

	"github.com/berrychen0w0/bp-accumulator/polynomial"
	fr "github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

func assertPolynomialVanishingAtNegativeElement(t *testing.T, poly []*fr.Element, element string) {
	t.Helper()
	value := polynomial.EvaluatePolynomial(poly, negateElement(StringToFrElement(element)))
	if !value.IsZero() {
		t.Fatalf("accumulator polynomial should vanish at -%s", element)
	}
}
