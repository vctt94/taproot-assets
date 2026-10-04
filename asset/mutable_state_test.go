package asset

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/internal/test"
	"github.com/lightningnetwork/lnd/tlv"
	"github.com/stretchr/testify/require"
)

func stateTestAsset(t *testing.T) *Asset {
	t.Helper()
	a := NewAssetNoErr(t, RandGenesis(t, Collectible), 1, 0, 0,
		NewScriptKey(
			test.RandPrivKey().PubKey(),
		), nil, WithAssetVersion(V1))
	hash := sha256.Sum256([]byte("level=7"))
	key := NewScriptKey(test.RandPrivKey().PubKey())
	a.StateCommitment, a.StateScriptKey = &hash, &key
	return a
}

func TestMutableStateIdentityAndEncoding(t *testing.T) {
	a := stateTestAsset(t)
	require.NoError(t, a.Validate())
	baseLeaf, err := a.Leaf()
	require.NoError(t, err)
	for _, field := range []string{"commitment", "authority"} {
		t.Run(field, func(t *testing.T) {
			b := a.Copy()
			if field == "commitment" {
				*b.StateCommitment = sha256.Sum256(
					[]byte("level=8"),
				)
			} else {
				key := test.RandPrivKey()
				b.StateScriptKey.PubKey = key.PubKey()
			}
			require.Equal(t, a.ID(), b.ID())
			require.Equal(t, a.Genesis, b.Genesis)
			leaf, err := b.Leaf()
			require.NoError(t, err)
			require.NotEqual(
				t, baseLeaf.NodeHash(), leaf.NodeHash(),
			)
			require.False(t, a.DeepEqual(b))
		})
	}

	// Use a transition witness rather than genesis: state witnesses at
	// genesis are deliberately forbidden.
	a.PrevWitnesses[0].PrevID = &PrevID{ID: a.ID()}
	a.PrevWitnesses[0].TxWitness = wire.TxWitness{{1, 2}}
	a.PrevWitnesses[0].StateTxWitness = wire.TxWitness{{3, 4}, {5}}
	var encoded bytes.Buffer
	require.NoError(t, a.Encode(&encoded))
	var decoded Asset
	require.NoError(t, decoded.Decode(bytes.NewReader(encoded.Bytes())))
	require.True(t, a.DeepEqual(&decoded))
	copyAsset := a.Copy()
	copyAsset.PrevWitnesses[0].StateTxWitness[0][0] ^= 1
	require.Equal(t, byte(3), a.PrevWitnesses[0].StateTxWitness[0][0])
	require.False(t, a.DeepEqual(copyAsset))
	require.True(t, a.DeepEqualAllowSegWitIgnoreTxWitness(copyAsset))
	leaf1, err := a.Leaf()
	require.NoError(t, err)
	leaf2, err := copyAsset.Leaf()
	require.NoError(t, err)
	require.Equal(t, leaf1.NodeHash(), leaf2.NodeHash())
}

func TestMutableStateShape(t *testing.T) {
	mutators := map[string]func(*Asset){
		"missing commitment": func(a *Asset) {
			a.StateCommitment = nil
		},
		"missing authority": func(a *Asset) {
			a.StateScriptKey = nil
		},
		"nil key": func(a *Asset) {
			a.StateScriptKey.PubKey = nil
		},
		"fungible": func(a *Asset) {
			a.Type = Normal
		},
		"v0": func(a *Asset) {
			a.Version = V0
		},
		"script version": func(a *Asset) {
			a.ScriptVersion = 1
		},
		"amount zero": func(a *Asset) {
			a.Amount = 0
		},
		"amount two": func(a *Asset) {
			a.Amount = 2
		},
		"grouped": func(a *Asset) {
			a.GroupKey = &GroupKey{}
		},
		"no witness": func(a *Asset) {
			a.PrevWitnesses = nil
		},
		"two inputs": func(a *Asset) {
			a.PrevWitnesses = append(
				a.PrevWitnesses, a.PrevWitnesses[0],
			)
		},
		"nil prev id": func(a *Asset) {
			a.PrevWitnesses[0].PrevID = nil
		},
		"split witness": func(a *Asset) {
			a.PrevWitnesses[0].SplitCommitment = &SplitCommitment{}
		},
		"genesis state witness": func(a *Asset) {
			a.PrevWitnesses[0].StateTxWitness = wire.TxWitness{{1}}
		},
		"stateless state witness": func(a *Asset) {
			a.StateCommitment, a.StateScriptKey = nil, nil
			a.PrevWitnesses[0].StateTxWitness = wire.TxWitness{{1}}
		},
	}
	for name, mutate := range mutators {
		t.Run(name, func(t *testing.T) {
			a := stateTestAsset(t)
			mutate(a)
			require.Error(t, a.ValidateState())
			require.Error(t, a.Validate())
			_, err := a.Leaf()
			require.Error(t, err)
		})
	}
	a := stateTestAsset(t)
	*a.StateCommitment = [32]byte{}
	require.NoError(
		t, a.ValidateState(), "opaque zero commitment is present state",
	)
}

func TestMutableStateLegacyDecoders(t *testing.T) {
	a := stateTestAsset(t)
	var encoded bytes.Buffer
	require.NoError(t, a.Encode(&encoded))
	var legacy Asset
	var records []tlv.Record
	for _, r := range legacy.DecodeRecords() {
		if r.Type() != LeafStateCommitment &&
			r.Type() != LeafStateScriptKey {

			records = append(records, r)
		}
	}
	stream, err := tlv.NewStream(records...)
	require.NoError(t, err)
	known := fn.NewSet(LeafVersion, LeafGenesis, LeafType, LeafAmount,
		LeafLockTime, LeafRelativeLockTime, LeafPrevWitness,
		LeafSplitCommitmentRoot, LeafScriptVersion, LeafScriptKey,
		LeafGroupKey,
	)
	_, err = TlvStrictDecode(
		stream, bytes.NewReader(encoded.Bytes()), known,
	)
	var unknown ErrUnknownType
	require.ErrorAs(t, err, &unknown)
	require.Contains(
		t, []tlv.Type{LeafStateCommitment, LeafStateScriptKey},
		unknown.UnknownType,
	)

	// The ordinary nested decoder silently skips unknown type 6. The
	// security boundary for old clients is therefore the asset TLVs.
	w := Witness{
		PrevID:         &PrevID{ID: a.ID()},
		StateTxWitness: wire.TxWitness{{1}},
	}
	encoded.Reset()
	require.NoError(t, w.Encode(&encoded))
	var oldWitness Witness
	stream, err = tlv.NewStream(NewWitnessPrevIDRecord(&oldWitness.PrevID),
		NewWitnessTxWitnessRecord(&oldWitness.TxWitness),
		NewWitnessSplitCommitmentRecord(&oldWitness.SplitCommitment))
	require.NoError(t, err)
	require.NoError(t, stream.Decode(bytes.NewReader(encoded.Bytes())))
	require.Equal(t, w.PrevID, oldWitness.PrevID)
	require.Empty(t, oldWitness.StateTxWitness)
}

func TestMutableStateAbsentEncodingUnchanged(t *testing.T) {
	a := stateTestAsset(t)
	a.StateCommitment, a.StateScriptKey = nil, nil
	var actual, legacy bytes.Buffer
	require.NoError(t, a.Encode(&actual))
	// Reproduce the pre-POC record list for this ungrouped genesis asset.
	stream, err := tlv.NewStream(NewLeafVersionRecord(&a.Version),
		NewLeafGenesisRecord(&a.Genesis), NewLeafTypeRecord(&a.Type),
		NewLeafAmountRecord(&a.Amount),
		NewLeafPrevWitnessRecord(&a.PrevWitnesses, EncodeNormal),
		NewLeafScriptVersionRecord(&a.ScriptVersion),
		NewLeafScriptKeyRecord(&a.ScriptKey.PubKey))
	require.NoError(t, err)
	require.NoError(t, stream.Encode(&legacy))
	require.Equal(t, legacy.Bytes(), actual.Bytes())
}
