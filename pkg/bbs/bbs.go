// Package bbs provides the BBS signature and selective-disclosure proof
// application interface defined by draft-irtf-cfrg-bbs-signatures-15.
package bbs

import (
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	internalbbs "github.com/crisbon/go-bbs/internal/bbs"
)

// KeyGen derives a secret key from key material.
func KeyGen(keyMaterial []byte, keyInfo []byte, keyDst []byte) (fr.Element, error) {
	return internalbbs.KeyGen(keyMaterial, keyInfo, keyDst)
}

// SkToPk derives the serialized public key corresponding to sk.
func SkToPk(sk fr.Element) ([]byte, error) {
	return internalbbs.SkToPk(sk)
}

// Sign creates a BBS signature over messages and header.
func Sign(sk fr.Element, pkBytes []byte, header []byte, messages [][]byte) ([]byte, error) {
	return internalbbs.Sign(sk, pkBytes, header, messages)
}

// Verify verifies a BBS signature over messages and header.
func Verify(pkBytes []byte, signature []byte, header []byte, messages [][]byte) (bool, error) {
	return internalbbs.Verify(pkBytes, signature, header, messages)
}

// ProofGen creates a selective-disclosure proof for a BBS signature.
func ProofGen(pkBytes []byte, signature []byte, header []byte, ph []byte, messages [][]byte, disclosedIndexes []int) ([]byte, error) {
	return internalbbs.ProofGen(pkBytes, signature, header, ph, messages, disclosedIndexes)
}

// ProofVerify verifies a selective-disclosure BBS proof.
func ProofVerify(pkBytes []byte, proof []byte, header []byte, ph []byte, disclosedMessages [][]byte, disclosedIndexes []int) (bool, error) {
	return internalbbs.ProofVerify(pkBytes, proof, header, ph, disclosedMessages, disclosedIndexes)
}
