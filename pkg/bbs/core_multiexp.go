package bbs

import (
	"errors"
	"fmt"
	"github.com/consensys/gnark-crypto/ecc"
	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func MultiExponentiationG1(points []bls12381.G1Affine, scalars []fr.Element) (bls12381.G1Affine, error) {
	if len(points) != len(scalars) {
		return bls12381.G1Affine{}, fmt.Errorf("INVALID: multi-exponentiation input length mismatch: %d points, %d scalars", len(points), len(scalars))
	}
	if len(points) == 0 {
		return bls12381.G1Affine{}, errors.New("INVALID: multi-exponentiation inputs cannot be empty")
	}

	result, err := new(bls12381.G1Affine).MultiExp(points, scalars, ecc.MultiExpConfig{})
	if err != nil {
		return bls12381.G1Affine{}, fmt.Errorf("INVALID: multi-exponentiation failed: %w", err)
	}
	return *result, nil
}

// ================================================================
// Encoding utilities

// I2OSP converts an integer to an octet string of specified length
// As defined in RFC 3447, Section 4.1
