package bbs

import (
	"errors"
	"fmt"
	"math/big"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

// ProofGen creates a BBS proof with selective disclosure. See BBS spec section 3.5.3
func ProofGen(pkBytes []byte, signature []byte, header []byte, ph []byte, messages [][]byte, disclosedIndexes []int) ([]byte, error) {
	if header == nil {
		header = []byte{}
	}
	if ph == nil {
		ph = []byte{}
	}
	if messages == nil {
		messages = [][]byte{}
	}
	if disclosedIndexes == nil {
		disclosedIndexes = []int{}
	}

	// Validate input lengths
	if len(pkBytes) != OCTET_POINT_LENGTH*2 {
		return nil, errors.New("INVALID: public key length")
	}
	if len(signature) != OCTET_POINT_LENGTH+OCTET_SCALAR_LENGTH {
		return nil, errors.New("INVALID: signature length")
	}

	apiID := []byte(CIPHERSUITE_ID + H2G_HM2S_ID)

	// Step 1: message_scalars = messages_to_scalars(messages, api_id)
	messageScalars, err := MessagesToScalars(messages, apiID)
	if err != nil {
		return nil, fmt.Errorf("failed to convert messages to scalars: %w", err)
	}

	// Step 2: generators = create_generators(length(messages) + 1, api_id)
	generators, err := CreateGenerators(uint64(len(messages))+1, apiID)
	if err != nil {
		return nil, err
	}

	// Step 3: proof = CoreProofGen(PK, signature, generators, header, ph, message_scalars, disclosed_indexes, api_id)
	proof, err := CoreProofGen(pkBytes, signature, generators, header, ph, messageScalars, disclosedIndexes, apiID)
	if err != nil {
		return nil, err
	}

	return proof, nil
}

// CoreProofGen computes a zero-knowledge proof-of-knowledge of a signature. See BBS spec section 3.6.3
func CoreProofGen(pkBytes []byte, signature []byte, generators []bls12381.G1Affine, header []byte, ph []byte, messages []fr.Element, disclosedIndexes []int, apiID []byte) ([]byte, error) {
	if header == nil {
		header = []byte{}
	}
	if ph == nil {
		ph = []byte{}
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

	A, e, err := OctetsToSignature(signature)
	if err != nil {
		return nil, err
	}

	initRes, err := ProofInit(pkBytes, []any{A, e}, generators, header, messages, disclosedIndexes, apiID)
	if err != nil {
		return nil, err
	}

	if err := ValidateInitRes(initRes); err != nil {
		return nil, err
	}

	challenge, err := ProofChallengeCalculate(initRes, ph, apiID)
	if err != nil {
		return nil, err
	}

	proof, err := ProofFinalize(initRes, challenge)
	if err != nil {
		return nil, err
	}

	return proof, nil
}

// ProofInit initializes the proof generation. See BBS spec section 3.7.2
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
func calculateRandomScalars(count int) ([]fr.Element, error) {
	if count < 0 {
		return nil, errors.New("INVALID: negative count")
	}
	if count == 0 {
		return []fr.Element{}, nil
	}

	scalars := make([]fr.Element, count)
	for i := range count {
		scalar, err := randomScalar()
		if err != nil {
			return nil, err
		}
		scalars[i] = scalar
	}

	return scalars, nil
}

// ProofToOctets encodes a proof to an octet string. See BBS spec section 4.2.5.4
func ProofToOctets(proof []any) ([]byte, error) {
	if len(proof) < 7 {
		return nil, errors.New("INVALID: proof format")
	}

	// Extract components: (Abar, Bbar, D, e^, r1^, r3^, (m^_1, ..., m^_U), challenge)
	return Serialize(proof...)
}
