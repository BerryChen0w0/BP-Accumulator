package accumulator

// BatchMemProve is an alias for MemProveForMultipleElements.
func (acc *Accumulator) BatchMemProve(elements []string) (*MemProof, error) {
	return acc.MemProveForMultipleElements(elements)
}

// BatchNonMemProve is an alias for NonMemProveForMultipleElements.
func (acc *Accumulator) BatchNonMemProve(elements []string) (*NonMemProof, error) {
	return acc.NonMemProveForMultipleElements(elements)
}

func (acc *Accumulator) BatchMemVerify(proof *MemProof) bool {
	return acc.VerifyMemProof(proof)
}

func (acc *Accumulator) BatchNonMemVerify(proof *NonMemProof) bool {
	return acc.VerifyNonMemProof(proof)
}
