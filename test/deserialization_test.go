package test

import (
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	bbs "github.com/crisbon/go-bbs/internal/bbs"
	"github.com/stretchr/testify/require"
)

const frModulusHex = "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001"

func deserializationTestScalarOne() fr.Element {
	var scalar fr.Element
	scalar.SetBytes([]byte{1})
	return scalar
}

func deserializationTestPointBytes(firstByte byte) []byte {
	point := make([]byte, bbs.OCTET_POINT_LENGTH)
	point[0] = firstByte
	return point
}

func deserializationTestSignature(t *testing.T) []byte {
	t.Helper()

	signature, err := bbs.SignatureToOctets(bbs.GetP1(), deserializationTestScalarOne())
	require.NoError(t, err)
	return signature
}

func deserializationTestProof(t *testing.T) []byte {
	t.Helper()

	one := deserializationTestScalarOne()
	proof, err := bbs.Serialize(bbs.GetP1(), bbs.GetP1(), bbs.GetP1(), one, one, one, one)
	require.NoError(t, err)
	return proof
}

func TestOctetsToSignatureRejectsInvalidPointAndScalar(t *testing.T) {
	t.Run("identity point", func(t *testing.T) {
		signature := deserializationTestSignature(t)
		copy(signature[:bbs.OCTET_POINT_LENGTH], deserializationTestPointBytes(0xc0))

		_, _, err := bbs.OctetsToSignature(signature)
		require.Error(t, err)
	})

	t.Run("non-subgroup point", func(t *testing.T) {
		signature := deserializationTestSignature(t)
		copy(signature[:bbs.OCTET_POINT_LENGTH], deserializationTestPointBytes(0x80))

		_, _, err := bbs.OctetsToSignature(signature)
		require.Error(t, err)
	})

	t.Run("zero scalar", func(t *testing.T) {
		signature := deserializationTestSignature(t)
		for i := bbs.OCTET_POINT_LENGTH; i < len(signature); i++ {
			signature[i] = 0
		}

		_, _, err := bbs.OctetsToSignature(signature)
		require.Error(t, err)
	})

	t.Run("non-canonical scalar", func(t *testing.T) {
		signature := deserializationTestSignature(t)
		modulus, err := hex.DecodeString(frModulusHex)
		require.NoError(t, err)
		copy(signature[bbs.OCTET_POINT_LENGTH:], modulus)

		_, _, err = bbs.OctetsToSignature(signature)
		require.Error(t, err)
	})
}

func TestOctetsToProofRejectsInvalidPoints(t *testing.T) {
	for _, point := range []struct {
		name string
		data []byte
	}{
		{name: "identity", data: deserializationTestPointBytes(0xc0)},
		{name: "non-subgroup", data: deserializationTestPointBytes(0x80)},
	} {
		for i := 0; i < 3; i++ {
			t.Run(fmt.Sprintf("%s point %d", point.name, i), func(t *testing.T) {
				proof := deserializationTestProof(t)
				start := i * bbs.OCTET_POINT_LENGTH
				copy(proof[start:start+bbs.OCTET_POINT_LENGTH], point.data)

				_, err := bbs.OctetsToProof(proof)
				require.Error(t, err)
			})
		}
	}
}

func TestOctetsToProofRejectsInvalidScalars(t *testing.T) {
	modulus, err := hex.DecodeString(frModulusHex)
	require.NoError(t, err)

	for i := 0; i < 4; i++ {
		t.Run(fmt.Sprintf("zero scalar %d", i), func(t *testing.T) {
			proof := deserializationTestProof(t)
			start := 3*bbs.OCTET_POINT_LENGTH + i*bbs.OCTET_SCALAR_LENGTH
			for j := 0; j < bbs.OCTET_SCALAR_LENGTH; j++ {
				proof[start+j] = 0
			}

			_, err := bbs.OctetsToProof(proof)
			require.Error(t, err)
		})

		t.Run(fmt.Sprintf("non-canonical scalar %d", i), func(t *testing.T) {
			proof := deserializationTestProof(t)
			start := 3*bbs.OCTET_POINT_LENGTH + i*bbs.OCTET_SCALAR_LENGTH
			copy(proof[start:start+bbs.OCTET_SCALAR_LENGTH], modulus)

			_, err := bbs.OctetsToProof(proof)
			require.Error(t, err)
		})
	}
}
