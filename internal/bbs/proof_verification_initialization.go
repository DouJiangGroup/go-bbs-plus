package bbs

import (
	"errors"
	"fmt"
	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"math/big"
)

func ProofVerifyInit(pkBytes []byte, proof []interface{}, generators []bls12381.G1Affine, header []byte, disclosedMessages []fr.Element, disclosedIndexes []int, apiID []byte) (*ProofInitRes, error) {
	if header == nil {
		header = []byte{}
	}
	if disclosedMessages == nil {
		disclosedMessages = []fr.Element{}
	}
	if disclosedIndexes == nil {
		disclosedIndexes = []int{}
	}
	if apiID == nil {
		apiID = []byte{}
	}

	if len(proof) < 7 {
		return nil, errors.New("INVALID: proof format")
	}

	Abar, ok := proof[0].(bls12381.G1Affine)
	if !ok {
		return nil, errors.New("INVALID: proof Abar")
	}
	Bbar, ok := proof[1].(bls12381.G1Affine)
	if !ok {
		return nil, errors.New("INVALID: proof Bbar")
	}
	D, ok := proof[2].(bls12381.G1Affine)
	if !ok {
		return nil, errors.New("INVALID: proof D")
	}
	eHat, ok := proof[3].(fr.Element)
	if !ok {
		return nil, errors.New("INVALID: proof e^")
	}
	r1Hat, ok := proof[4].(fr.Element)
	if !ok {
		return nil, errors.New("INVALID: proof r1^")
	}
	r3Hat, ok := proof[5].(fr.Element)
	if !ok {
		return nil, errors.New("INVALID: proof r3^")
	}

	// Extract commitments (m^_j1, ..., m^_jU)
	commitments := make([]fr.Element, 0)
	for i := 6; i < len(proof)-1; i++ {
		commitment, ok := proof[i].(fr.Element)
		if !ok {
			return nil, fmt.Errorf("INVALID: proof commitment %d", i-6)
		}
		commitments = append(commitments, commitment)
	}

	c, ok := proof[len(proof)-1].(fr.Element)
	if !ok {
		return nil, errors.New("INVALID: proof challenge")
	}

	U := len(commitments)
	R := len(disclosedIndexes)
	L := R + U

	for pos, i := range disclosedIndexes {
		if i < 0 || i > L-1 {
			return nil, fmt.Errorf("INVALID: disclosed index %d out of range [0,%d]", i, L-1)
		}
		if pos > 0 && disclosedIndexes[pos-1] >= i {
			return nil, errors.New("INVALID: disclosed indexes must be in strictly ascending order")
		}
	}

	if len(disclosedMessages) != R {
		return nil, errors.New("INVALID: disclosed messages length mismatch")
	}

	if len(generators) != L+1 {
		return nil, fmt.Errorf("INVALID: generators length %d, expected %d", len(generators), L+1)
	}

	// Step 1: domain = calculate_domain(PK, generators, header, api_id)
	domain, err := CalculateDomain(pkBytes, generators, header, apiID)
	if err != nil {
		return nil, err
	}

	var T1 bls12381.G1Jac

	// Bbar * c
	var BbarC bls12381.G1Jac
	BbarC.FromAffine(&Bbar)
	BbarC.ScalarMultiplication(&BbarC, c.BigInt(new(big.Int)))
	T1.Set(&BbarC)

	// Abar * e^
	var AbarEHat bls12381.G1Jac
	AbarEHat.FromAffine(&Abar)
	AbarEHat.ScalarMultiplication(&AbarEHat, eHat.BigInt(new(big.Int)))
	T1.AddAssign(&AbarEHat)

	// D * r1^
	var Dr1Hat bls12381.G1Jac
	Dr1Hat.FromAffine(&D)
	Dr1Hat.ScalarMultiplication(&Dr1Hat, r1Hat.BigInt(new(big.Int)))
	T1.AddAssign(&Dr1Hat)

	var T1Affine bls12381.G1Affine
	T1Affine.FromJacobian(&T1)

	// Bv = P1 + Q_1 * domain + H_i1 * msg_i1 + ... + H_iR * msg_iR
	var Bv bls12381.G1Jac
	P1 := GetP1()
	Bv.FromAffine(&P1)

	// Q_1 * domain
	var Q1Domain bls12381.G1Jac
	Q1Domain.FromAffine(&generators[0])
	Q1Domain.ScalarMultiplication(&Q1Domain, domain.BigInt(new(big.Int)))
	Bv.AddAssign(&Q1Domain)

	// H_i * msg_i for disclosed messages
	for i, idx := range disclosedIndexes {
		var HiMsgi bls12381.G1Jac
		HiJac := bls12381.G1Jac{}
		HiJac.FromAffine(&generators[idx+1])
		HiMsgi.ScalarMultiplication(&HiJac, disclosedMessages[i].BigInt(new(big.Int)))
		Bv.AddAssign(&HiMsgi)
	}

	var BvAffine bls12381.G1Affine
	BvAffine.FromJacobian(&Bv)

	// T2 = Bv * c + D * r3^ + H_j1 * m^_j1 + ... +  H_jU * m^_jU
	var T2 bls12381.G1Jac

	// Bv * c
	var BvC bls12381.G1Jac
	BvC.FromAffine(&BvAffine)
	BvC.ScalarMultiplication(&BvC, c.BigInt(new(big.Int)))
	T2.Set(&BvC)

	// D * r3^
	var Dr3Hat bls12381.G1Jac
	Dr3Hat.FromAffine(&D)
	Dr3Hat.ScalarMultiplication(&Dr3Hat, r3Hat.BigInt(new(big.Int)))
	T2.AddAssign(&Dr3Hat)

	// Calculate undisclosed indexes
	disclosedSet := make(map[int]bool)
	for _, idx := range disclosedIndexes {
		disclosedSet[idx] = true
	}
	undisclosedIndexes := make([]int, 0, U)
	for i := 0; i < L; i++ {
		if !disclosedSet[i] {
			undisclosedIndexes = append(undisclosedIndexes, i)
		}
	}

	// H_j * m^_j for undisclosed messages
	for i, j := range undisclosedIndexes {
		var HjMHatj bls12381.G1Jac
		HjJac := bls12381.G1Jac{}
		HjJac.FromAffine(&generators[j+1])
		HjMHatj.ScalarMultiplication(&HjJac, commitments[i].BigInt(new(big.Int)))
		T2.AddAssign(&HjMHatj)
	}

	var T2Affine bls12381.G1Affine
	T2Affine.FromJacobian(&T2)

	result := &ProofInitRes{Abar: Abar, Bbar: Bbar, D: D, T1: T1Affine, T2: T2Affine, Domain: domain, L: L, DisclosedIndexes: append([]int(nil), disclosedIndexes...), DisclosedMessages: append([]fr.Element(nil), disclosedMessages...)}
	if err := ValidateInitRes(result); err != nil {
		return nil, err
	}
	return result, nil
}

// OctetsToProof deserializes a proof from octets. See BBS spec section 4.2.4.5
