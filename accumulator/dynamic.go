package accumulator

import (
	"fmt"

	"github.com/berrychen0w0/bp-accumulator/kzg"
	"github.com/berrychen0w0/bp-accumulator/polynomial"
	curve "github.com/consensys/gnark-crypto/ecc/bn254"
	fr "github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

func cloneG1(point *curve.G1Affine) *curve.G1Affine {
	if point == nil {
		return nil
	}
	return new(curve.G1Affine).Set(point)
}

func cloneMemProof(proof *MemProof) *MemProof {
	if proof == nil {
		return nil
	}
	return &MemProof{
		Elements:          copyFrSlice(proof.Elements),
		WitnessPolynomial: copyFrSlice(proof.WitnessPolynomial),
		Witness:           cloneG1(proof.Witness),
	}
}

func cloneNonMemProof(proof *NonMemProof) *NonMemProof {
	if proof == nil {
		return nil
	}
	return &NonMemProof{
		Elements:        copyFrSlice(proof.Elements),
		AlphaPolynomial: copyFrSlice(proof.AlphaPolynomial),
		G2Alpha:         cloneG2(proof.G2Alpha),
		G1Beta:          cloneG1(proof.G1Beta),
	}
}

func cloneG2(point *curve.G2Affine) *curve.G2Affine {
	if point == nil {
		return nil
	}
	return new(curve.G2Affine).Set(point)
}

func makeLinearFactor(element string) []*fr.Element {
	return accumulatorPolynomial([]*fr.Element{StringToFrElement(element)})
}

func proofContainsElement(proofElements []*fr.Element, element string) bool {
	target := StringToFrElement(element)
	for _, proofElement := range proofElements {
		if proofElement.Equal(target) {
			return true
		}
	}
	return false
}

func applyUpdateMessage(acc *Accumulator, message *UpdateMessage) (*Accumulator, error) {
	if message == nil {
		return nil, fmt.Errorf("update message is nil")
	}

	temp := acc.Clone()
	for _, event := range message.Events {
		if event.PrevDigest != nil && !temp.Digest.Equal(event.PrevDigest) {
			return nil, fmt.Errorf("update message digest mismatch before %s %s", event.Type, event.Element)
		}

		var err error
		switch event.Type {
		case UpdateAdd:
			err = temp.Add(event.Element)
		case UpdateDelete:
			err = temp.Delete(event.Element)
		default:
			err = fmt.Errorf("unknown update type %s", event.Type)
		}
		if err != nil {
			return nil, err
		}

		if event.NextDigest != nil && !temp.Digest.Equal(event.NextDigest) {
			return nil, fmt.Errorf("update message digest mismatch after %s %s", event.Type, event.Element)
		}
	}
	return temp, nil
}

func (acc *Accumulator) Clone() *Accumulator {
	cloned := NewAccumulatorWithParams(acc.Params)
	cloned.Digest = cloneG1(acc.Digest)
	cloned.Polynomial = copyFrSlice(acc.Polynomial)
	for element, present := range acc.Elements {
		cloned.Elements[element] = present
	}
	return cloned
}

func (acc *Accumulator) Add(element string) error {
	if acc.Elements[element] {
		return fmt.Errorf("element %s already in accumulator", element)
	}
	acc.ensureCapacity(len(acc.Elements) + 1)

	value := StringToFrElement(element)
	acc.Polynomial = polynomial.MultiplyPolynomials(acc.Polynomial, accumulatorPolynomial([]*fr.Element{value}))
	acc.Digest = kzg.CommitToPolynomial(acc.Polynomial, acc.Params.G1Powers)
	acc.Elements[element] = true
	return nil
}

func (acc *Accumulator) AddWithUpdate(element string) (*UpdateMessage, error) {
	prevDigest := cloneG1(acc.Digest)
	if err := acc.Add(element); err != nil {
		return nil, err
	}
	return &UpdateMessage{
		Events: []UpdateEvent{{
			Type:       UpdateAdd,
			Element:    element,
			PrevDigest: prevDigest,
			NextDigest: cloneG1(acc.Digest),
		}},
	}, nil
}

func (acc *Accumulator) AddBatch(elements []string) error {
	if err := requireDistinctQuery(elements); err != nil {
		return err
	}
	fieldElements := make([]*fr.Element, len(elements))
	for i, element := range elements {
		if acc.Elements[element] {
			return fmt.Errorf("element %s already in accumulator", element)
		}
		fieldElements[i] = StringToFrElement(element)
	}
	acc.ensureCapacity(len(acc.Elements) + len(elements))

	acc.Polynomial = polynomial.MultiplyPolynomials(acc.Polynomial, accumulatorPolynomial(fieldElements))
	acc.Digest = kzg.CommitToPolynomial(acc.Polynomial, acc.Params.G1Powers)
	for _, element := range elements {
		acc.Elements[element] = true
	}
	return nil
}

func (acc *Accumulator) AddBatchWithUpdate(elements []string) (*UpdateMessage, error) {
	if err := requireDistinctQuery(elements); err != nil {
		return nil, err
	}

	events := make([]UpdateEvent, 0, len(elements))
	for _, element := range elements {
		prevDigest := cloneG1(acc.Digest)
		if err := acc.Add(element); err != nil {
			return nil, err
		}
		events = append(events, UpdateEvent{
			Type:       UpdateAdd,
			Element:    element,
			PrevDigest: prevDigest,
			NextDigest: cloneG1(acc.Digest),
		})
	}
	return &UpdateMessage{Events: events}, nil
}

func (acc *Accumulator) Delete(element string) error {
	if !acc.Elements[element] {
		return fmt.Errorf("element %s not in accumulator", element)
	}

	value := StringToFrElement(element)
	quotient, remainder := polynomial.DividePolynomial(acc.Polynomial, accumulatorPolynomial([]*fr.Element{value}))
	if !polynomial.IsZeroPolynomial(remainder) {
		return fmt.Errorf("element %s cannot be removed from accumulator polynomial", element)
	}

	delete(acc.Elements, element)
	acc.Polynomial = quotient
	acc.Digest = kzg.CommitToPolynomial(acc.Polynomial, acc.Params.G1Powers)
	return nil
}

func (acc *Accumulator) DeleteWithUpdate(element string) (*UpdateMessage, error) {
	prevDigest := cloneG1(acc.Digest)
	if err := acc.Delete(element); err != nil {
		return nil, err
	}
	return &UpdateMessage{
		Events: []UpdateEvent{{
			Type:       UpdateDelete,
			Element:    element,
			PrevDigest: prevDigest,
			NextDigest: cloneG1(acc.Digest),
		}},
	}, nil
}

func (acc *Accumulator) DeleteBatch(elements []string) error {
	if err := requireDistinctQuery(elements); err != nil {
		return err
	}
	fieldElements := make([]*fr.Element, len(elements))
	for i, element := range elements {
		if !acc.Elements[element] {
			return fmt.Errorf("element %s not in accumulator", element)
		}
		fieldElements[i] = StringToFrElement(element)
	}

	quotient, remainder := polynomial.DividePolynomial(acc.Polynomial, accumulatorPolynomial(fieldElements))
	if !polynomial.IsZeroPolynomial(remainder) {
		return fmt.Errorf("elements cannot be removed from accumulator polynomial")
	}

	for _, element := range elements {
		delete(acc.Elements, element)
	}
	acc.Polynomial = quotient
	acc.Digest = kzg.CommitToPolynomial(acc.Polynomial, acc.Params.G1Powers)
	return nil
}

func (acc *Accumulator) DeleteBatchWithUpdate(elements []string) (*UpdateMessage, error) {
	if err := requireDistinctQuery(elements); err != nil {
		return nil, err
	}

	events := make([]UpdateEvent, 0, len(elements))
	for _, element := range elements {
		prevDigest := cloneG1(acc.Digest)
		if err := acc.Delete(element); err != nil {
			return nil, err
		}
		events = append(events, UpdateEvent{
			Type:       UpdateDelete,
			Element:    element,
			PrevDigest: prevDigest,
			NextDigest: cloneG1(acc.Digest),
		})
	}
	return &UpdateMessage{Events: events}, nil
}

func (acc *Accumulator) UpdateMembershipProof(proof *MemProof, message *UpdateMessage) (*MemProof, error) {
	if proof == nil || proof.Witness == nil || len(proof.Elements) == 0 {
		return nil, fmt.Errorf("membership proof is nil or malformed")
	}
	if !acc.VerifyMemProof(proof) {
		return nil, fmt.Errorf("membership proof is invalid for the current accumulator")
	}

	updated := cloneMemProof(proof)
	for _, event := range message.Events {
		if proofContainsElement(updated.Elements, event.Element) {
			return nil, fmt.Errorf("query element %s is modified by the update", event.Element)
		}

		if len(updated.WitnessPolynomial) == 0 {
			return nil, fmt.Errorf("membership proof update requires local witness polynomial state")
		}

		switch event.Type {
		case UpdateAdd:
			updated.WitnessPolynomial = polynomial.MultiplyPolynomials(updated.WitnessPolynomial, makeLinearFactor(event.Element))
		case UpdateDelete:
			quotient, remainder := polynomial.DividePolynomial(updated.WitnessPolynomial, makeLinearFactor(event.Element))
			if !polynomial.IsZeroPolynomial(remainder) {
				return nil, fmt.Errorf("deleted element %s does not divide the witness polynomial", event.Element)
			}
			updated.WitnessPolynomial = quotient
		default:
			return nil, fmt.Errorf("unknown update type %s", event.Type)
		}
		updated.Witness = kzg.CommitToPolynomial(updated.WitnessPolynomial, acc.Params.G1Powers)
	}

	finalAcc, err := applyUpdateMessage(acc, message)
	if err != nil {
		return nil, err
	}
	if !finalAcc.VerifyMemProof(updated) {
		return nil, fmt.Errorf("updated membership proof failed verification")
	}
	return updated, nil
}

func (acc *Accumulator) UpdateMembershipProofAfterAddition(proof *MemProof, added string) (*MemProof, error) {
	temp := acc.Clone()
	message, err := temp.AddWithUpdate(added)
	if err != nil {
		return nil, err
	}
	return acc.UpdateMembershipProof(proof, message)
}

func (acc *Accumulator) UpdateMembershipProofAfterAdditions(proof *MemProof, additions []string) (*MemProof, error) {
	temp := acc.Clone()
	message, err := temp.AddBatchWithUpdate(additions)
	if err != nil {
		return nil, err
	}
	return acc.UpdateMembershipProof(proof, message)
}

func (acc *Accumulator) UpdateMembershipProofAfterDeletion(proof *MemProof, deleted string) (*MemProof, error) {
	temp := acc.Clone()
	message, err := temp.DeleteWithUpdate(deleted)
	if err != nil {
		return nil, err
	}
	return acc.UpdateMembershipProof(proof, message)
}

func (acc *Accumulator) UpdateMembershipProofAfterDeletions(proof *MemProof, deletions []string) (*MemProof, error) {
	temp := acc.Clone()
	message, err := temp.DeleteBatchWithUpdate(deletions)
	if err != nil {
		return nil, err
	}
	return acc.UpdateMembershipProof(proof, message)
}

func (acc *Accumulator) UpdateNonMembershipProof(proof *NonMemProof, message *UpdateMessage) (*NonMemProof, error) {
	if proof == nil || proof.G1Beta == nil || proof.G2Alpha == nil || len(proof.Elements) == 0 {
		return nil, fmt.Errorf("non-membership proof is nil or malformed")
	}
	if len(proof.AlphaPolynomial) == 0 {
		return nil, fmt.Errorf("non-membership proof update requires local alpha polynomial state")
	}
	if !acc.VerifyNonMemProof(proof) {
		return nil, fmt.Errorf("non-membership proof is invalid for the current accumulator")
	}

	updated := cloneNonMemProof(proof)
	queryPoly := accumulatorPolynomial(updated.Elements)

	for _, event := range message.Events {
		if proofContainsElement(updated.Elements, event.Element) {
			return nil, fmt.Errorf("query element %s is modified by the update", event.Element)
		}

		switch event.Type {
		case UpdateAdd:
			z := StringToFrElement(event.Element)
			gAtMinusZ := polynomial.EvaluatePolynomial(queryPoly, negateElement(z))
			if gAtMinusZ.IsZero() {
				return nil, fmt.Errorf("added element %s collides with the query set", event.Element)
			}
			alphaAtMinusZ := polynomial.EvaluatePolynomial(updated.AlphaPolynomial, negateElement(z))
			c := new(fr.Element).Mul(alphaAtMinusZ, new(fr.Element).Inverse(gAtMinusZ))
			numerator := polynomial.SubtractPolynomials(updated.AlphaPolynomial, polynomial.MultiplyByScalar(queryPoly, c))
			quotient, remainder := polynomial.DividePolynomial(numerator, makeLinearFactor(event.Element))
			if !polynomial.IsZeroPolynomial(remainder) {
				return nil, fmt.Errorf("alpha polynomial update failed for added element %s", event.Element)
			}
			updated.AlphaPolynomial = quotient
			updated.G2Alpha = kzg.CommitToPolynomialOnG2(updated.AlphaPolynomial, acc.Params.G2Powers)
			if event.PrevDigest == nil {
				return nil, fmt.Errorf("addition update requires the previous accumulator digest")
			}
			updated.G1Beta = addG1Points(updated.G1Beta, scaleG1(event.PrevDigest, c))
		case UpdateDelete:
			updated.AlphaPolynomial = polynomial.MultiplyPolynomials(updated.AlphaPolynomial, makeLinearFactor(event.Element))
			updated.G2Alpha = kzg.CommitToPolynomialOnG2(updated.AlphaPolynomial, acc.Params.G2Powers)
		default:
			return nil, fmt.Errorf("unknown update type %s", event.Type)
		}
	}

	finalAcc, err := applyUpdateMessage(acc, message)
	if err != nil {
		return nil, err
	}
	if !finalAcc.VerifyNonMemProof(updated) {
		return nil, fmt.Errorf("updated non-membership proof failed verification")
	}
	return updated, nil
}

func (acc *Accumulator) UpdateNonMembershipProofAfterAddition(proof *NonMemProof, added string) (*NonMemProof, error) {
	temp := acc.Clone()
	message, err := temp.AddWithUpdate(added)
	if err != nil {
		return nil, err
	}
	return acc.UpdateNonMembershipProof(proof, message)
}

func (acc *Accumulator) UpdateNonMembershipProofAfterAdditions(proof *NonMemProof, additions []string) (*NonMemProof, error) {
	temp := acc.Clone()
	message, err := temp.AddBatchWithUpdate(additions)
	if err != nil {
		return nil, err
	}
	return acc.UpdateNonMembershipProof(proof, message)
}

func (acc *Accumulator) UpdateNonMembershipProofAfterDeletion(proof *NonMemProof, deleted string) (*NonMemProof, error) {
	temp := acc.Clone()
	message, err := temp.DeleteWithUpdate(deleted)
	if err != nil {
		return nil, err
	}
	return acc.UpdateNonMembershipProof(proof, message)
}

func (acc *Accumulator) UpdateNonMembershipProofAfterDeletions(proof *NonMemProof, deletions []string) (*NonMemProof, error) {
	temp := acc.Clone()
	message, err := temp.DeleteBatchWithUpdate(deletions)
	if err != nil {
		return nil, err
	}
	return acc.UpdateNonMembershipProof(proof, message)
}
