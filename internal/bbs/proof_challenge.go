package bbs

import (
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func ProofChallengeCalculate(initRes *ProofInitRes, ph []byte, apiID []byte) (fr.Element, error) {
	if ph == nil {
		ph = []byte{}
	}
	if apiID == nil {
		apiID = []byte{}
	}

	var challenge fr.Element

	if err := ValidateInitRes(initRes); err != nil {
		return challenge, err
	}
	Abar, Bbar, D, T1, T2, domain := initRes.Abar, initRes.Bbar, initRes.D, initRes.T1, initRes.T2, initRes.Domain
	R := len(initRes.DisclosedIndexes)

	// ABORT conditions (simplified since impossible in practice)
	// The spec checks R > 2^64-1 and len(ph) > 2^64-1, but these are impossible in Go

	// Procedure step 1: c_arr = (R, i1, msg_i1, i2, msg_i2, ..., iR, msg_iR, Abar, Bbar, D, T1, T2, domain)
	cArr := make([]any, 0, 1+2*R+6)
	cArr = append(cArr, uint64(R))

	// Add disclosed index/message pairs
	for i := range R {
		cArr = append(cArr, uint64(initRes.DisclosedIndexes[i]))
		cArr = append(cArr, initRes.DisclosedMessages[i])
	}

	// Add points and domain
	cArr = append(cArr, Abar, Bbar, D, T1, T2, domain)

	// Step 2: c_octs = serialize(c_arr) || I2OSP(length(ph), 8) || ph
	cOcts, err := Serialize(cArr...)
	if err != nil {
		return challenge, err
	}

	phLenBytes := I2OSP(len(ph), 8)
	cOcts = append(cOcts, phLenBytes...)
	cOcts = append(cOcts, ph...)

	// Step 3: hash_to_scalar_dst = api_id || "H2S_"
	HashToScalarlarDST := append(apiID, []byte(H2S_ID)...)

	// Step 3: return hash_to_scalar(c_octs, hash_to_scalar_dst)
	challenge, err = HashToScalarlar(cOcts, HashToScalarlarDST)
	if err != nil {
		return challenge, err
	}

	return challenge, nil
}

// ProofFinalize finalizes the proof calculation. See BBS spec section 3.7.3
