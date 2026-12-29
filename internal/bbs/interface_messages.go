package bbs

import (
	"errors"
	"fmt"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"math"
)

func MessagesToScalars(messages [][]byte, apiID []byte) ([]fr.Element, error) {
	if apiID == nil {
		apiID = []byte{}
	}

	if len(messages) > math.MaxInt {
		return nil, errors.New("INVALID: too many messages")
	}

	dst := append(apiID, []byte(MAP_MSG_TO_SCALAR_AS_HASH_ID)...)
	scalars := make([]fr.Element, len(messages))

	for i, msg := range messages {
		msgCopy := append([]byte{}, msg...)
		scalar, err := HashToScalarlar(msgCopy, dst)
		if err != nil {
			return nil, fmt.Errorf("INVALID: hash_to_scalar failed for message %d: %w", i, err)
		}
		scalars[i] = scalar
	}

	return scalars, nil
}

// ================================================================
// Domain calculation utility

// CalculateDomain computes the domain scalar as per BBS spec 4.2.3
