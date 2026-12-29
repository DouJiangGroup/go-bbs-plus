package bbs

import (
	"errors"
	"fmt"
)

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

func ProofVerify(pkBytes []byte, proof []byte, header []byte, ph []byte, disclosedMessages [][]byte, disclosedIndexes []int) (bool, error) {
	if header == nil {
		header = []byte{}
	}
	if ph == nil {
		ph = []byte{}
	}
	if disclosedMessages == nil {
		disclosedMessages = [][]byte{}
	}
	if disclosedIndexes == nil {
		disclosedIndexes = []int{}
	}

	apiID := []byte(CIPHERSUITE_ID + H2G_HM2S_ID)

	proofLenFloor := 3*OCTET_POINT_LENGTH + 4*OCTET_SCALAR_LENGTH
	if len(proof) < proofLenFloor {
		return false, errors.New("INVALID: proof too short")
	}
	U := (len(proof) - proofLenFloor) / OCTET_SCALAR_LENGTH
	R := len(disclosedIndexes)

	messageScalars, err := MessagesToScalars(disclosedMessages, apiID)
	if err != nil {
		return false, fmt.Errorf("failed to convert messages to scalars: %w", err)
	}

	// Step 2: generators = create_generators(U + R + 1, api_id)
	generators, err := CreateGenerators(uint64(U+R+1), apiID)
	if err != nil {
		return false, err
	}

	// Step 3: result = CoreProofVerify(PK, proof, generators, header, ph, message_scalars, disclosed_indexes, api_id)
	valid, err := CoreProofVerify(pkBytes, proof, generators, header, ph, messageScalars, disclosedIndexes, apiID)
	if err != nil {
		return false, err
	}

	return valid, nil
}

// CoreProofVerify performs the core proof verification. See BBS spec section 3.6.4
