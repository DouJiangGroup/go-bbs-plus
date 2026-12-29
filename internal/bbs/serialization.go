package bbs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func I2OSP(val int, length int) []byte {
	if length <= 0 {
		return nil
	}

	result := make([]byte, length)
	switch length {
	case 1:
		result[0] = byte(val)
	case 2:
		binary.BigEndian.PutUint16(result, uint16(val))
	case 4:
		binary.BigEndian.PutUint32(result, uint32(val))
	case 8:
		binary.BigEndian.PutUint64(result, uint64(val))
	default:
		// For other lengths, handle manually
		for i := length - 1; i >= 0; i-- {
			result[i] = byte(val & 0xFF)
			val >>= 8
		}
	}

	return result
}

// PointToOctetsG1 converts a G1 point to octets using compression

func PointToOctetsG1(p bls12381.G1Affine) []byte {
	bytes := p.Bytes()
	return bytes[:]
}

// PointToOctetsG2 converts a G2 point to octets using compression

func PointToOctetsG2(p bls12381.G2Affine) []byte {
	bytes := p.Bytes()
	return bytes[:]
}

// OctetsToPointG1 converts octets to a G1 point

func OctetsToPointG1(bytes []byte) (bls12381.G1Affine, error) {
	var point bls12381.G1Affine
	_, err := point.SetBytes(bytes)
	return point, err
}

// OctetsToPointG2 converts octets to a G2 point

func OctetsToPointG2(bytes []byte) (bls12381.G2Affine, error) {
	var point bls12381.G2Affine
	_, err := point.SetBytes(bytes)
	return point, err
}

// OctetsToPublicKey decodes an octet string representing a public key,
// validates it and returns the corresponding point in G2.
// Implements Section 4.7.6 of the BBS specification.

func OctetsToPublicKey(pk []byte) (bls12381.G2Affine, error) {
	// 1. W = octets_to_point_g2(PK)
	W, err := OctetsToPointG2(pk)

	// 2. If W is INVALID, return INVALID
	if err != nil {
		return bls12381.G2Affine{}, errors.New("INVALID: cannot decode G2 point")
	}

	// 3. if subgroup_check(W) is INVALID, return INVALID
	if !W.IsInSubGroup() {
		return bls12381.G2Affine{}, errors.New("INVALID: point not in correct subgroup")
	}

	// 4. If W == Identity_G2, return INVALID
	if W.IsInfinity() {
		return bls12381.G2Affine{}, errors.New("INVALID: public key is identity element")
	}

	// 5. return W
	return W, nil
}

// ================================================================
// Serialization utility

// Serialize serializes an array of elements (G1/G2 points, scalars, ASCII strings, or integers) to a single octet string.

func Serialize(inputArray ...interface{}) ([]byte, error) {
	octetsResult := []byte{}
	for _, el := range inputArray {
		switch v := el.(type) {
		case bls12381.G1Affine:
			if !v.IsOnCurve() {
				return nil, fmt.Errorf("INVALID: G1 point not on curve")
			}
			octetsResult = append(octetsResult, PointToOctetsG1(v)...)
		case bls12381.G2Affine:
			if !v.IsOnCurve() {
				return nil, fmt.Errorf("INVALID: G2 point not on curve")
			}
			octetsResult = append(octetsResult, PointToOctetsG2(v)...)
		case fr.Element:
			// Use the fr.Element's native Bytes() method
			bytes := v.Bytes() // Should be exactly 32 bytes
			octetsResult = append(octetsResult, bytes[:]...)
		case []byte:
			octetsResult = append(octetsResult, v...)
		case string:
			octetsResult = append(octetsResult, []byte(v)...)
		case int:
			octetsResult = append(octetsResult, I2OSP(v, 8)...)
		case uint64:
			octetsResult = append(octetsResult, I2OSP(int(v), 8)...)
		default:
			return nil, errors.New("INVALID: unsupported type in serialize")
		}
	}
	return octetsResult, nil
}

// ================================================================
// Signature serialization utilities

// SignatureToOctets encodes a signature (A, e) to an octet string as per BBS spec 4.7.2

func SignatureToOctets(A bls12381.G1Affine, e fr.Element) ([]byte, error) {
	return Serialize(A, e)
}

// OctetsToSignature decodes an octet string to a signature (A, e) as per BBS spec 4.7.3

func OctetsToSignature(signatureOctets []byte) (bls12381.G1Affine, fr.Element, error) {
	expectedLen := OCTET_POINT_LENGTH + OCTET_SCALAR_LENGTH // 48 + 32 = 80 bytes
	if len(signatureOctets) != expectedLen {
		return bls12381.G1Affine{}, fr.Element{}, errors.New("INVALID: signature octet length")
	}

	A_octets := signatureOctets[:OCTET_POINT_LENGTH]
	A, err := OctetsToPointG1(A_octets)
	if err != nil {
		return bls12381.G1Affine{}, fr.Element{}, errors.New("INVALID: cannot decode G1 point")
	}
	if A.IsInfinity() {
		return bls12381.G1Affine{}, fr.Element{}, errors.New("INVALID: G1 point is identity")
	}
	if !A.IsInSubGroup() {
		return bls12381.G1Affine{}, fr.Element{}, errors.New("INVALID: G1 point not in correct subgroup")
	}

	index := OCTET_POINT_LENGTH
	endIndex := index + OCTET_SCALAR_LENGTH
	eBytes := signatureOctets[index:endIndex]
	var e fr.Element
	e.SetBytes(eBytes)
	eCanonicalBytes := e.Bytes()
	if e.IsZero() || !bytes.Equal(eBytes, eCanonicalBytes[:]) {
		return bls12381.G1Affine{}, fr.Element{}, errors.New("INVALID: scalar e is zero or out of range")
	}

	return A, e, nil
}

// ================================================================
// Scalar representation utilities

// ExpandMessageXOF implements expand_message_xof as defined in
// RFC 9380, Section 5.3.3 for SHAKE-256
