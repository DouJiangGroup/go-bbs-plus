package bls12381_shake256

import (
	"errors"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fp"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/hash_to_curve"
)

// P1Hex is the BBS base generator for BLS12-381-SHAKE-256.
const P1Hex = "8929dfbc7e6642c4ed9cba0856e493f8b9d7d5fcb0c31ef8fdcd34d50648a56c795e106e9eada6e0bda386b414150755"

// HashToG1 hashes a message to G1 using the BLS12-381-SHAKE-256 ciphersuite.
func HashToG1(msg, dst []byte, expand func([]byte, []byte, int) []byte) (bls12381.G1Affine, error) {
	if len(dst) == 0 {
		return bls12381.G1Affine{}, errors.New("INVALID: empty domain separation tag")
	}

	const fieldInputLength = 64
	uniformBytes := expand(msg, dst, 2*fieldInputLength)

	var u [2]fp.Element
	for i := range u {
		u[i].SetBytes(uniformBytes[i*fieldInputLength : (i+1)*fieldInputLength])
	}

	q0 := bls12381.MapToCurve1(&u[0])
	q1 := bls12381.MapToCurve1(&u[1])
	hash_to_curve.G1Isogeny(&q0.X, &q0.Y)
	hash_to_curve.G1Isogeny(&q1.X, &q1.Y)

	var sum, point bls12381.G1Jac
	sum.FromAffine(&q0)
	point.FromAffine(&q1).AddAssign(&sum)
	point.ClearCofactor(&point)

	var result bls12381.G1Affine
	result.FromJacobian(&point)
	if result.IsInfinity() {
		return result, errors.New("INVALID: hash_to_curve resulted in infinity")
	}
	return result, nil
}
