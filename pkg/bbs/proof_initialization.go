package bbs

import (
	"errors"
	"fmt"
	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"math/big"
)

func ProofInit(pkBytes []byte, signature []any, generators []bls12381.G1Affine, header []byte, messages []fr.Element, disclosedIndexes []int, apiID []byte) (*ProofInitRes, error) {
	if header == nil {
		header = []byte{}
	}
	if messages == nil {
		messages = []fr.Element{}
	}
	if disclosedIndexes == nil {
		disclosedIndexes = []int{}
	}
	if apiID == nil {
		apiID = []byte{}
	}

	// Deserialization
	// 1.  (A, e) = signature
	if len(signature) != 2 {
		return nil, errors.New("INVALID: signature format")
	}
	A, ok := signature[0].(bls12381.G1Affine)
	if !ok {
		return nil, errors.New("INVALID: signature A component")
	}
	e, ok := signature[1].(fr.Element)
	if !ok {
		return nil, errors.New("INVALID: signature e component")
	}

	// 2.  L = length(messages)
	L := len(messages)
	// 3.  R = length(disclosed_indexes)
	R := len(disclosedIndexes)
	// 4.  if R > L, return INVALID
	if R > L {
		return nil, fmt.Errorf("INVALID: more disclosed indexes than messages, %d > %d", R, L)
	}
	// 5.  U = L - R
	U := L - R

	if len(generators) != L+1 {
		return nil, fmt.Errorf("INVALID: generators length %d, expected %d", len(generators), L+1)
	}

	// 6.  for i in disclosed_indexes, if i < 0 or i > L - 1, return INVALID
	// 7.  undisclosed_indexes = (0, 1, ..., L - 1) \ disclosed_indexes
	// 8.  (i1, ..., iR) = disclosed_indexes
	// 9.  (j1, ..., jU) = undisclosed_indexes

	// The disclosed indexes are specified in ascending order. Their ordered
	// complement determines the undisclosed messages and generators.
	disclosedSet := make(map[int]bool, R)
	for pos, idx := range disclosedIndexes {
		if idx < 0 || idx >= L {
			return nil, fmt.Errorf("INVALID: disclosed index %d out of range [0,%d]", idx, L-1)
		}
		if pos > 0 && disclosedIndexes[pos-1] >= idx {
			return nil, errors.New("INVALID: disclosed indexes must be in strictly ascending order")
		}
		disclosedSet[idx] = true
	}

	undisclosedIndexes := make([]int, 0, U)
	for i := range L {
		if !disclosedSet[i] {
			undisclosedIndexes = append(undisclosedIndexes, i)
		}
	}

	// 10. disclosed_messages = (messages[i1], ..., messages[iR])
	disclosedMessages := make([]fr.Element, R)
	for i, idx := range disclosedIndexes {
		disclosedMessages[i] = messages[idx]
	}

	// 11. undisclosed_messages = (messages[j1], ..., messages[jU])
	undisclosedMessages := make([]fr.Element, U)
	for i, idx := range undisclosedIndexes {
		undisclosedMessages[i] = messages[idx]
	}

	// 12. undisclosed_generators = (generators[j1+1], ..., generators[jU+1])
	undisclosedGenerators := make([]bls12381.G1Affine, U)
	for i, idx := range undisclosedIndexes {
		undisclosedGenerators[i] = generators[idx+1]
	}

	// Step 1: random_scalars = calculate_random_scalars(5+U)
	randomScalars, err := calculateRandomScalars(5 + U)
	if err != nil {
		return nil, err
	}
	// Step 2: (r1, r2, e~, r1~, r3~, m~_j1, ..., m~_jU) = random_scalars
	r1 := randomScalars[0]
	r2 := randomScalars[1]
	eTilde := randomScalars[2]
	r1Tilde := randomScalars[3]
	r3Tilde := randomScalars[4]
	mTildes := randomScalars[5:]

	// Step 3: domain = calculate_domain(PK, generators, header, api_id)
	domain, err := CalculateDomain(pkBytes, generators, header, apiID)
	if err != nil {
		return nil, err
	}

	// Step 4: B = multi_exponentiation_g1((P1, ...generators), (1, domain, ...messages))
	bPoints := make([]bls12381.G1Affine, 0, L+2)
	bPoints = append(bPoints, GetP1())
	bPoints = append(bPoints, generators...)
	bScalars := make([]fr.Element, 0, L+2)
	var one fr.Element
	one.SetOne()
	bScalars = append(bScalars, one, domain)
	bScalars = append(bScalars, messages...)
	BAffine, err := MultiExponentiationG1(bPoints, bScalars)
	if err != nil {
		return nil, err
	}

	// Step 5: D = B * r2
	var D bls12381.G1Jac
	D.FromAffine(&BAffine)
	D.ScalarMultiplication(&D, r2.BigInt(new(big.Int)))
	var DAffine bls12381.G1Affine
	DAffine.FromJacobian(&D)

	// Step 6: Abar = A * (r1 * r2)
	var r1r2 fr.Element
	r1r2.Mul(&r1, &r2)
	var Abar bls12381.G1Jac
	AJac := bls12381.G1Jac{}
	AJac.FromAffine(&A)
	Abar.ScalarMultiplication(&AJac, r1r2.BigInt(new(big.Int)))
	var AbarAffine bls12381.G1Affine
	AbarAffine.FromJacobian(&Abar)

	// Step 7: Bbar = multi_exponentiation_g1((D, Abar), (r1, -e))
	var negE fr.Element
	negE.Neg(&e)
	BbarAffine, err := MultiExponentiationG1(
		[]bls12381.G1Affine{DAffine, AbarAffine},
		[]fr.Element{r1, negE},
	)
	if err != nil {
		return nil, err
	}

	// Step 8: T1 = multi_exponentiation_g1((Abar, D), (e~, r1~))
	T1Affine, err := MultiExponentiationG1(
		[]bls12381.G1Affine{AbarAffine, DAffine},
		[]fr.Element{eTilde, r1Tilde},
	)
	if err != nil {
		return nil, err
	}

	// Step 9: T2 = multi_exponentiation_g1((D, ...undisclosed_generators), (r3~, m~_j1, ..., m~_jU))
	t2Points := make([]bls12381.G1Affine, 0, U+1)
	t2Points = append(t2Points, DAffine)
	t2Points = append(t2Points, undisclosedGenerators...)
	t2Scalars := make([]fr.Element, 0, U+1)
	t2Scalars = append(t2Scalars, r3Tilde)
	t2Scalars = append(t2Scalars, mTildes...)
	T2Affine, err := MultiExponentiationG1(t2Points, t2Scalars)
	if err != nil {
		return nil, err
	}

	// Step 10: return the ProofInitRes object.
	result := &ProofInitRes{Abar: AbarAffine, Bbar: BbarAffine, D: DAffine, T1: T1Affine, T2: T2Affine, Domain: domain, L: L, DisclosedIndexes: append([]int(nil), disclosedIndexes...), DisclosedMessages: disclosedMessages, E: &e, UndisclosedMessages: undisclosedMessages, RandomScalars: append([]fr.Element(nil), randomScalars...)}
	if err := ValidateInitRes(result); err != nil {
		return nil, err
	}
	return result, nil
}

// ProofChallengeCalculate computes the challenge scalar. See BBS spec section 3.7.5
