package bbs

import (
	"errors"
	"fmt"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func Sign(sk fr.Element, pkBytes []byte, header []byte, messages [][]byte) ([]byte, error) {
	if header == nil {
		header = []byte{}
	}
	if messages == nil {
		messages = [][]byte{}
	}

	if sk.IsZero() {
		return nil, errors.New("INVALID: secret key cannot be zero")
	}
	if len(pkBytes) != OCTET_POINT_LENGTH*2 {
		return nil, errors.New("INVALID: public key length")
	}

	apiID := []byte(CIPHERSUITE_ID + H2G_HM2S_ID)

	messageScalars, err := MessagesToScalars(messages, apiID)
	if err != nil {
		return nil, fmt.Errorf("failed to convert messages to scalars: %w", err)
	}

	generators, err := CreateGenerators(uint64(len(messages))+1, apiID)
	if err != nil {
		return nil, err
	}

	return CoreSign(sk, pkBytes, generators, header, messageScalars, apiID)
}

// CoreSign computes a deterministic signature. See BBS spec section 3.6.1

func Verify(pkBytes []byte, signature []byte, header []byte, messages [][]byte) (bool, error) {
	if header == nil {
		header = []byte{}
	}
	if messages == nil {
		messages = [][]byte{}
	}

	if len(pkBytes) != OCTET_POINT_LENGTH*2 {
		return false, errors.New("INVALID: public key length")
	}
	if len(signature) != OCTET_POINT_LENGTH+OCTET_SCALAR_LENGTH {
		return false, errors.New("INVALID: signature length")
	}

	apiID := []byte(CIPHERSUITE_ID + H2G_HM2S_ID)

	messageScalars, err := MessagesToScalars(messages, apiID)
	if err != nil {
		return false, fmt.Errorf("failed to convert messages to scalars: %w", err)
	}

	generators, err := CreateGenerators(uint64(len(messages))+1, apiID)
	if err != nil {
		return false, err
	}

	return CoreVerify(pkBytes, signature, generators, header, messageScalars, apiID)
}

// CoreVerify checks that a signature is valid. See BBS spec section 3.6.2
