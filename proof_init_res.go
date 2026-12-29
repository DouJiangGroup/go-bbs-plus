package bbs

import (
	"errors"
	"fmt"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

// ProofInitRes is the structured output shared by proof initialization,
// challenge calculation, and proof finalization.
type ProofInitRes struct {
	Abar                bls12381.G1Affine
	Bbar                bls12381.G1Affine
	D                   bls12381.G1Affine
	T1                  bls12381.G1Affine
	T2                  bls12381.G1Affine
	Domain              fr.Element
	L                   int
	DisclosedIndexes    []int
	DisclosedMessages   []fr.Element
	E                   *fr.Element
	UndisclosedMessages []fr.Element
	RandomScalars       []fr.Element
}

// ValidateInitRes validates the structural constraints defined for ProofInitRes.
func ValidateInitRes(r *ProofInitRes) error {
	if r == nil {
		return errors.New("INVALID: init_res is nil")
	}
	if r.L < 0 {
		return errors.New("INVALID: init_res L is negative")
	}
	if len(r.DisclosedIndexes) != len(r.DisclosedMessages) {
		return errors.New("INVALID: init_res disclosed fields")
	}
	for _, i := range r.DisclosedIndexes {
		if i > r.L-1 {
			return fmt.Errorf("INVALID: init_res disclosed index %d", i)
		}
	}
	if (r.RandomScalars == nil) != (r.UndisclosedMessages == nil) {
		return errors.New("INVALID: random_scalars and undisclosed_messages must be present together")
	}
	if r.RandomScalars != nil && r.UndisclosedMessages != nil {
		U := len(r.UndisclosedMessages)
		if len(r.RandomScalars) != U+5 {
			return errors.New("INVALID: init_res random_scalars length")
		}
	}
	return nil
}
