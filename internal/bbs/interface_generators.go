package bbs

import (
	"encoding/hex"
	"errors"
	"fmt"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"

	shake256 "github.com/crisbon/go-bbs/internal/bbs/ciphersuite/bls12381_shake256"
)

var (
	_, _, _, g2Aff = bls12381.Generators()
)

func CreateP1() (bls12381.G1Affine, error) {
	ciphersuiteID := []byte(CIPHERSUITE_ID)

	seedDST := append(ciphersuiteID, []byte(H2G_HM2S_ID+SIG_GENERATOR_SEED_ID)...)
	generatorDST := append(ciphersuiteID, []byte(H2G_HM2S_ID+SIG_GENERATOR_DST_ID)...)
	generatorSeed := append(ciphersuiteID, []byte(H2G_HM2S_ID+BP_MESSAGE_GENERATOR_SEED_ID)...)

	v := ExpandMessageXOF(generatorSeed, seedDST, EXPAND_LEN)
	v = ExpandMessageXOF(append(v, I2OSP(1, 8)...), seedDST, EXPAND_LEN)

	p1, err := shake256.HashToG1(v, generatorDST, ExpandMessageXOF)
	if err != nil {
		return bls12381.G1Affine{}, fmt.Errorf("INVALID: hash_to_curve failed: %w", err)
	}

	if p1.IsInfinity() {
		return bls12381.G1Affine{}, errors.New("INVALID: P1 cannot be infinity")
	}

	return p1, nil
}

// More efficient, cached version
func GetP1() bls12381.G1Affine {
	p1Bytes, _ := hex.DecodeString(shake256.P1Hex)
	var p1 bls12381.G1Affine
	p1.SetBytes(p1Bytes)
	return p1
}

func CreateGenerators(count uint64, apiID []byte) ([]bls12381.G1Affine, error) {
	if apiID == nil {
		apiID = []byte{}
	}

	if count == 0 {
		return []bls12381.G1Affine{}, nil
	}

	seedDST := append(apiID, []byte(SIG_GENERATOR_SEED_ID)...)
	generatorDST := append(apiID, []byte(SIG_GENERATOR_DST_ID)...)
	generatorSeed := append(apiID, []byte(MESSAGE_GENERATOR_SEED_ID)...)

	v := ExpandMessageXOF(generatorSeed, seedDST, EXPAND_LEN)
	generators := make([]bls12381.G1Affine, 0, count)

	for i := uint64(1); i <= count; i++ {
		v = ExpandMessageXOF(append(v, I2OSP(int(i), 8)...), seedDST, EXPAND_LEN)
		generatorI, err := shake256.HashToG1(v, generatorDST, ExpandMessageXOF)
		if err != nil {
			return generators, fmt.Errorf("INVALID: hash_to_curve failed at index %d: %w", i-1, err)
		}

		if generatorI.IsInfinity() {
			return generators, fmt.Errorf("INVALID: generator %d is infinity", i-1)
		}

		generators = append(generators, generatorI)
	}
	return generators, nil
}
