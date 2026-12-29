package bbs

import (
	"errors"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func ProofFinalize(initRes *ProofInitRes, challenge fr.Element) ([]byte, error) {
	if err := ValidateInitRes(initRes); err != nil {
		return nil, err
	}
	if initRes.E == nil {
		return nil, errors.New("INVALID: init_res missing e_value")
	}
	if initRes.RandomScalars == nil {
		return nil, errors.New("INVALID: init_res missing random_scalars")
	}
	undisclosedMessages := initRes.UndisclosedMessages
	randomScalars := initRes.RandomScalars
	U := len(undisclosedMessages)
	r1, r2, eTilde, r1Tilde, r3Tilde := randomScalars[0], randomScalars[1], randomScalars[2], randomScalars[3], randomScalars[4]
	mTildes := randomScalars[5:]
	Abar, Bbar, D := initRes.Abar, initRes.Bbar, initRes.D
	eValue := *initRes.E

	// Procedure step 1: r3 = r2^-1 (mod r)
	var r3 fr.Element
	r3.Inverse(&r2)

	// Step 2: e^ = e~ + e_value * challenge
	var eHat fr.Element
	var eChal fr.Element
	eChal.Mul(&eValue, &challenge)
	eHat.Add(&eTilde, &eChal)

	// Step 3: r1^ = r1~ - r1 * challenge
	var r1Hat fr.Element
	var r1Chal fr.Element
	r1Chal.Mul(&r1, &challenge)
	r1Hat.Sub(&r1Tilde, &r1Chal)

	// Step 4: r3^ = r3~ - r3 * challenge
	var r3Hat fr.Element
	var r3Chal fr.Element
	r3Chal.Mul(&r3, &challenge)
	r3Hat.Sub(&r3Tilde, &r3Chal)

	// Step 5: for j in (1, ..., U): m^_j = m~_j + undisclosed_j * challenge (mod r)
	mHats := make([]fr.Element, U)
	for j := 0; j < U; j++ {
		var mChal fr.Element
		mChal.Mul(&undisclosedMessages[j], &challenge)
		mHats[j].Add(&mTildes[j], &mChal)
	}

	// Step 6: proof = (Abar, Bbar, D, e^, r1^, r3^, (m^_j1, ..., m^_jU), challenge)
	proof := make([]any, 0, 7+U)
	proof = append(proof, Abar, Bbar, D, eHat, r1Hat, r3Hat)
	for _, mHat := range mHats {
		proof = append(proof, mHat)
	}
	proof = append(proof, challenge)

	// Step 7: return proof_to_octets(proof)
	return ProofToOctets(proof)
}

// calculateRandomScalars generates the requested number of pseudo-random scalars. See BBS spec section 4.2.1
