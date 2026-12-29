package bbs

import (
	"crypto/rand"
	"fmt"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"math/big"
)

func randomScalar() (fr.Element, error) {
	var s fr.Element

	b := make([]byte, EXPAND_LEN)
	_, err := rand.Read(b)
	if err != nil {
		return s, fmt.Errorf("failed to generate random bytes: %w", err)
	}

	bigInt := new(big.Int).SetBytes(b)

	// Reduce modulo the field order r to ensure result is in valid range
	modulus := fr.Modulus()
	bigInt.Mod(bigInt, modulus)

	s.SetBigInt(bigInt)

	return s, nil
}
