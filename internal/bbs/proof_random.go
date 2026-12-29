package bbs

import (
	"errors"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func calculateRandomScalars(count int) ([]fr.Element, error) {
	if count < 0 {
		return nil, errors.New("INVALID: negative count")
	}
	if count == 0 {
		return []fr.Element{}, nil
	}

	scalars := make([]fr.Element, count)
	for i := range count {
		scalar, err := randomScalar()
		if err != nil {
			return nil, err
		}
		scalars[i] = scalar
	}

	return scalars, nil
}

// ProofToOctets encodes a proof to an octet string. See BBS spec section 4.2.5.4
