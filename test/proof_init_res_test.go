package test

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	bbs "github.com/crisbon/go-bbs/internal/bbs"
)

func TestValidateInitResDraft15(t *testing.T) {
	valid := func() *bbs.ProofInitRes {
		return &bbs.ProofInitRes{
			L:                 2,
			DisclosedIndexes:  []int{0},
			DisclosedMessages: make([]fr.Element, 1),
		}
	}

	tests := []struct {
		name    string
		initRes *bbs.ProofInitRes
		wantErr bool
	}{
		{name: "nil result", wantErr: true},
		{name: "verification result", initRes: valid()},
		{
			name: "disclosed array lengths differ",
			initRes: &bbs.ProofInitRes{
				L:                2,
				DisclosedIndexes: []int{0},
			},
			wantErr: true,
		},
		{
			name: "index exceeds L minus one",
			initRes: &bbs.ProofInitRes{
				L:                 2,
				DisclosedIndexes:  []int{2},
				DisclosedMessages: make([]fr.Element, 1),
			},
			wantErr: true,
		},
		{
			name: "negative L",
			initRes: &bbs.ProofInitRes{
				L: -1,
			},
			wantErr: true,
		},
		{
			name: "duplicate indexes and count beyond L are not additional validator checks",
			initRes: &bbs.ProofInitRes{
				L:                 1,
				DisclosedIndexes:  []int{0, 0},
				DisclosedMessages: make([]fr.Element, 2),
			},
		},
		{
			name: "negative index is not checked by the specified upper-bound rule",
			initRes: &bbs.ProofInitRes{
				L:                 1,
				DisclosedIndexes:  []int{-1},
				DisclosedMessages: make([]fr.Element, 1),
			},
		},
		{
			name: "generation arrays use undisclosed message length",
			initRes: &bbs.ProofInitRes{
				L:                   2,
				DisclosedIndexes:    []int{0},
				DisclosedMessages:   make([]fr.Element, 1),
				UndisclosedMessages: make([]fr.Element, 2),
				RandomScalars:       make([]fr.Element, 7),
			},
		},
		{
			name: "generation array length mismatch",
			initRes: &bbs.ProofInitRes{
				L:                   2,
				UndisclosedMessages: make([]fr.Element, 1),
				RandomScalars:       make([]fr.Element, 5),
			},
			wantErr: true,
		},
		{
			name: "random scalars without undisclosed messages",
			initRes: &bbs.ProofInitRes{
				L:             2,
				RandomScalars: make([]fr.Element, 5),
			},
			wantErr: true,
		},
		{
			name: "undisclosed messages without random scalars",
			initRes: &bbs.ProofInitRes{
				L:                   2,
				UndisclosedMessages: make([]fr.Element, 1),
			},
			wantErr: true,
		},
		{
			name: "empty undisclosed messages with five random scalars",
			initRes: &bbs.ProofInitRes{
				UndisclosedMessages: []fr.Element{},
				RandomScalars:       make([]fr.Element, 5),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := bbs.ValidateInitRes(tt.initRes)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidateInitRes() error = %v, wantErr %t", err, tt.wantErr)
			}
		})
	}
}
