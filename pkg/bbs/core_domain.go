package bbs

import (
	"errors"
	"fmt"
	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func CalculateDomain(pk []byte, generators []bls12381.G1Affine, header []byte, apiID []byte) (fr.Element, error) {
	if header == nil {
		header = []byte{}
	}
	if apiID == nil {
		apiID = []byte{}
	}

	if len(pk) != OCTET_POINT_LENGTH*2 {
		return fr.Element{}, errors.New("INVALID: public key length")
	}

	if len(generators) == 0 {
		return fr.Element{}, errors.New("INVALID: generators cannot be empty")
	}

	L := uint64(len(generators) - 1)
	for i, generator := range generators {
		if generator.IsInfinity() {
			return fr.Element{}, fmt.Errorf("INVALID: generator %d cannot be infinity", i)
		}
	}

	// Step 1: dom_array = (L, ...generators)
	domArray := make([]interface{}, 0, len(generators)+1)
	domArray = append(domArray, L)
	for _, generator := range generators {
		domArray = append(domArray, generator)
	}

	// Step 2: dom_octs = serialize(dom_array) || api_id
	domOcts, err := Serialize(domArray...)
	if err != nil {
		return fr.Element{}, err
	}
	domOcts = append(domOcts, apiID...)

	// Step 3: dom_input = PK || dom_octs || I2OSP(length(header), 8) || header
	domInput := append([]byte{}, pk...)
	domInput = append(domInput, domOcts...)
	domInput = append(domInput, I2OSP(len(header), 8)...)
	domInput = append(domInput, header...)

	// Step 4: hash_to_scalar_dst = api_id || "H2S_"
	HashToScalarlarDST := append(apiID, []byte("H2S_")...)

	// Step 5: return hash_to_scalar(dom_input, hash_to_scalar_dst)
	return HashToScalarlar(domInput, HashToScalarlarDST)
}

// ================================================================
// PRNG utilities
