package bbs

import (
	"bytes"
	"errors"
	"fmt"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func ProofToOctets(proof []any) ([]byte, error) {
	if len(proof) < 7 {
		return nil, errors.New("INVALID: proof format")
	}

	// Extract components: (Abar, Bbar, D, e^, r1^, r3^, (m^_1, ..., m^_U), challenge)
	return Serialize(proof...)
}

func OctetsToProof(proofOctets []byte) ([]interface{}, error) {
	// Minimum length: 3 points + 4 scalars
	minLen := 3*OCTET_POINT_LENGTH + 4*OCTET_SCALAR_LENGTH
	if len(proofOctets) < minLen {
		return nil, errors.New("INVALID: proof octets too short")
	}

	// Calculate number of commitment scalars
	remainingLen := len(proofOctets) - minLen
	if remainingLen%OCTET_SCALAR_LENGTH != 0 {
		return nil, errors.New("INVALID: proof octets length")
	}
	U := remainingLen / OCTET_SCALAR_LENGTH

	proof := make([]interface{}, 0, 7+U)
	offset := 0

	// Extract 3 G1 points: Abar, Bbar, D
	for i := 0; i < 3; i++ {
		pointBytes := proofOctets[offset : offset+OCTET_POINT_LENGTH]
		point, err := OctetsToPointG1(pointBytes)
		if err != nil {
			return nil, fmt.Errorf("INVALID: failed to deserialize point %d: %w", i, err)
		}
		if point.IsInfinity() {
			return nil, fmt.Errorf("INVALID: proof point %d is identity", i)
		}
		if !point.IsInSubGroup() {
			return nil, fmt.Errorf("INVALID: proof point %d not in correct subgroup", i)
		}
		proof = append(proof, point)
		offset += OCTET_POINT_LENGTH
	}

	// Extract 3 + U scalars: e^, r1^, r3^, commitments..., challenge
	totalScalars := 3 + U + 1 // e^, r1^, r3^, commitments, challenge
	for i := 0; i < totalScalars; i++ {
		scalarBytes := proofOctets[offset : offset+OCTET_SCALAR_LENGTH]
		var scalar fr.Element
		scalar.SetBytes(scalarBytes)
		scalarCanonicalBytes := scalar.Bytes()
		if scalar.IsZero() || !bytes.Equal(scalarBytes, scalarCanonicalBytes[:]) {
			return nil, fmt.Errorf("INVALID: proof scalar %d is zero or out of range", i)
		}
		proof = append(proof, scalar)
		offset += OCTET_SCALAR_LENGTH
	}

	return proof, nil
}

// verifyPairing checks the pairing equation: e(Abar, W) = e(Bbar, BP2)
// where BP2 = -P2 (the negative of the G2 generator)
