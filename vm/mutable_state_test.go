package vm

import (
	"crypto/sha256"
	"fmt"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/commitment"
	"github.com/lightninglabs/taproot-assets/internal/test"
	"github.com/lightninglabs/taproot-assets/mssmt"
	"github.com/lightninglabs/taproot-assets/tapscript"
	"github.com/stretchr/testify/require"
)

type stateFixture struct {
	prev, next       *asset.Asset
	owner, authority *btcec.PrivateKey
	inputs           commitment.InputSet
}

func newStateFixture(t *testing.T) *stateFixture {
	t.Helper()
	owner, authority := test.RandPrivKey(), test.RandPrivKey()
	prev := asset.NewAssetNoErr(t, asset.RandGenesis(t, asset.Collectible),
		1, 0, 0, asset.NewScriptKey(
			txscript.ComputeTaprootKeyNoScript(owner.PubKey()),
		),
		nil, asset.WithAssetVersion(asset.V1))
	hash := sha256.Sum256([]byte("level=7"))
	key := asset.NewScriptKey(
		txscript.ComputeTaprootKeyNoScript(authority.PubKey()),
	)
	prev.StateCommitment, prev.StateScriptKey = &hash, &key
	f := fixtureFromPrevious(t, prev, owner, authority)
	*f.next.StateCommitment = sha256.Sum256([]byte("level=8"))
	return f
}

func fixtureFromPrevious(t *testing.T, prev *asset.Asset,
	owner, authority *btcec.PrivateKey) *stateFixture {

	t.Helper()
	next := prev.CopySpendTemplate()
	prevID := asset.PrevID{ID: prev.ID(), ScriptKey: asset.ToSerialized(
		prev.ScriptKey.PubKey,
	)}
	prevID.OutPoint.Hash[0] = 42
	next.PrevWitnesses = []asset.Witness{{PrevID: &prevID}}
	return &stateFixture{prev: prev, next: next, owner: owner,
		authority: authority, inputs: commitment.InputSet{prevID: prev}}
}

func (f *stateFixture) tx(t *testing.T) *wire.MsgTx {
	t.Helper()
	tx, _, err := tapscript.VirtualTx(f.next, f.inputs)
	require.NoError(t, err)
	return tx
}

func (f *stateFixture) signOwner(t *testing.T) {
	t.Helper()
	f.next.PrevWitnesses[0].TxWitness = genTaprootKeySpend(t, *f.owner,
		f.tx(t), f.prev, f.next, 0)
}

func (f *stateFixture) signState(t *testing.T, key *btcec.PrivateKey,
	mode txscript.SigHashType) {
	f.signStateRoot(t, key, mode, nil)
}

func (f *stateFixture) signStateRoot(t *testing.T, key *btcec.PrivateKey,
	mode txscript.SigHashType, root []byte) {

	t.Helper()
	hash, err := tapscript.StateKeySpendSigHash(
		f.tx(t), f.prev, f.next, 0, mode,
	)
	require.NoError(t, err)
	tweaked := txscript.TweakTaprootPrivKey(*key, root)
	sig, err := schnorr.Sign(tweaked, hash)
	require.NoError(t, err)
	encoded := sig.Serialize()
	if mode != txscript.SigHashDefault {
		encoded = append(encoded, byte(mode))
	}
	f.next.PrevWitnesses[0].StateTxWitness = wire.TxWitness{encoded}
}

func (f *stateFixture) check(t *testing.T, valid bool, opts ...NewEngineOpt) {
	t.Helper()
	options := append(
		[]NewEngineOpt{WithChainLookup(&mockChainLookup{})}, opts...,
	)
	engine, err := New(f.next, nil, f.inputs, options...)
	require.NoError(t, err)
	err = engine.Execute()
	if valid {
		require.NoError(t, err)
		require.NoError(t, ValidateWitnesses(f.next, nil, f.inputs))
	} else {
		require.Error(t, err)
		require.Error(t, ValidateWitnesses(f.next, nil, f.inputs))
	}
}

func TestMutableStateAuthorizationAndBinding(t *testing.T) {
	tests := []struct {
		name   string
		valid  bool
		mutate func(*testing.T, *stateFixture)
	}{
		{"mutation", true,
			func(t *testing.T, f *stateFixture) {}},
		{"owner only transfer", true,
			func(t *testing.T, f *stateFixture) {
				hash := *f.prev.StateCommitment
				f.next.StateCommitment = &hash
				f.next.ScriptKey = asset.NewScriptKey(
					test.RandPrivKey().PubKey(),
				)
				f.next.PrevWitnesses[0].StateTxWitness = nil
				f.signOwner(t)
			}},
		{"transfer and mutation", true,
			func(t *testing.T, f *stateFixture) {
				f.next.ScriptKey = asset.NewScriptKey(
					test.RandPrivKey().PubKey(),
				)
				f.signOwner(t)
				f.signState(
					t, f.authority, txscript.SigHashDefault,
				)
			}},
		{"missing authority", false,
			func(t *testing.T, f *stateFixture) {
				f.next.PrevWitnesses[0].StateTxWitness = nil
			}},
		{"wrong authority", false,
			func(t *testing.T, f *stateFixture) {
				f.signState(
					t, test.RandPrivKey(),
					txscript.SigHashDefault,
				)
			}},
		{"invalid owner", false,
			func(t *testing.T, f *stateFixture) {
				f.next.PrevWitnesses[0].TxWitness[0][0] ^= 1
			}},
		{"authority only", false,
			func(t *testing.T, f *stateFixture) {
				f.next.PrevWitnesses[0].TxWitness = nil
			}},
		{"invalid owner transfer", false,
			func(t *testing.T, f *stateFixture) {
				hash := *f.prev.StateCommitment
				f.next.StateCommitment = &hash
				f.next.PrevWitnesses[0].StateTxWitness = nil
			}},
		{"commitment after state signature", false,
			func(t *testing.T, f *stateFixture) {
				*f.next.StateCommitment = sha256.Sum256(
					[]byte("level=999"),
				)
				f.signOwner(t)
			}},
		{"authority after state signature", false,
			func(t *testing.T, f *stateFixture) {
				key := test.RandPrivKey()
				f.next.StateScriptKey.PubKey = key.PubKey()
				f.signOwner(t)
			}},
		{"recipient after state signature", false,
			func(t *testing.T, f *stateFixture) {
				f.next.ScriptKey = asset.NewScriptKey(
					test.RandPrivKey().PubKey(),
				)
				f.signOwner(t)
			}},
		{"another anchor replay", false,
			func(t *testing.T, f *stateFixture) {
				id := *f.next.PrevWitnesses[0].PrevID
				id.OutPoint.Hash[1] = 1
				f.next.PrevWitnesses[0].PrevID = &id
				f.inputs = commitment.InputSet{id: f.prev}
				f.signOwner(t)
			}},
		{"another previous state replay", false,
			func(t *testing.T, f *stateFixture) {
				*f.prev.StateCommitment = sha256.Sum256(
					[]byte("level=6"),
				)
				f.signOwner(t)
			}},
		{"identity change with valid signatures", false,
			func(t *testing.T, f *stateFixture) {
				f.next.Genesis.MetaHash[0] ^= 1
				f.signOwner(t)
				f.signState(
					t, f.authority, txscript.SigHashDefault,
				)
			}},
		{"invalid optional state witness", false,
			func(t *testing.T, f *stateFixture) {
				hash := *f.prev.StateCommitment
				f.next.StateCommitment = &hash
				f.signOwner(t)
			}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newStateFixture(t)
			f.signState(t, f.authority, txscript.SigHashDefault)
			f.signOwner(t)
			tc.mutate(t, f)
			f.check(t, tc.valid)
		})
	}
}

func TestMutableStateWitnessIndependence(t *testing.T) {
	f := newStateFixture(t)
	tx := f.tx(t)
	f.signOwner(t)
	require.Equal(t, tx.TxOut, f.tx(t).TxOut)
	f.signState(t, f.authority, txscript.SigHashDefault)
	require.Equal(t, tx.TxOut, f.tx(t).TxOut)
	f.check(t, true)
	f.next.PrevWitnesses[0].TxWitness = nil
	f.next.PrevWitnesses[0].StateTxWitness = nil
	f.signState(t, f.authority, txscript.SigHashDefault)
	f.signOwner(t)
	f.check(t, true)
	ownerHash, err := tapscript.InputKeySpendSigHash(
		tx, f.prev, f.next, 0, txscript.SigHashDefault,
	)
	require.NoError(t, err)
	stateHash, err := tapscript.StateKeySpendSigHash(
		tx, f.prev, f.next, 0, txscript.SigHashDefault,
	)
	require.NoError(t, err)
	require.NotEqual(t, ownerHash, stateHash)
}

func TestMutableStateAuthorityLifecycle(t *testing.T) {
	f := newStateFixture(t)
	q2 := test.RandPrivKey()
	hash := *f.prev.StateCommitment
	f.next.StateCommitment = &hash
	f.next.StateScriptKey.PubKey = txscript.ComputeTaprootKeyNoScript(
		q2.PubKey(),
	)
	f.signOwner(t)
	f.signState(t, q2, txscript.SigHashDefault)
	f.check(t, false)
	f.signState(t, f.authority, txscript.SigHashDefault)
	f.check(t, true)
	require.Equal(t, f.prev.ID(), f.next.ID())

	bob := test.RandPrivKey()
	transfer := fixtureFromPrevious(t, f.next, f.owner, q2)
	transfer.next.ScriptKey = asset.NewScriptKey(
		txscript.ComputeTaprootKeyNoScript(bob.PubKey()),
	)
	transfer.signOwner(t)
	transfer.check(t, true)
	require.True(t, transfer.prev.StateEqual(transfer.next))

	update := fixtureFromPrevious(t, transfer.next, bob, q2)
	*update.next.StateCommitment = sha256.Sum256([]byte("level=999"))
	update.signOwner(t)
	update.check(t, false)
	update.signState(t, f.authority, txscript.SigHashDefault)
	update.check(t, false)
	update.signState(t, q2, txscript.SigHashDefault)
	update.check(t, true)
	require.Equal(t, f.prev.ID(), update.next.ID())
}

func TestMutableStateLifecycleAndShapes(t *testing.T) {
	for _, name := range []string{
		"add", "remove", "group", "split", "split root",
		"genesis witness",
	} {
		t.Run(name, func(t *testing.T) {
			f := newStateFixture(t)
			f.signOwner(t)
			switch name {
			case "add":
				f.prev.StateCommitment = nil
				f.prev.StateScriptKey = nil
				f.signOwner(t)
			case "remove":
				f.next.StateCommitment = nil
				f.next.StateScriptKey = nil
				f.signOwner(t)
			case "group":
				f.next.GroupKey = &asset.GroupKey{}
			case "split":
				w := &f.next.PrevWitnesses[0]
				w.SplitCommitment = &asset.SplitCommitment{}
			case "split root":
				f.next.SplitCommitmentRoot = mssmt.NewLeafNode(
					nil, 1,
				)
			case "genesis witness":
				f.next = f.prev.Copy()
				f.inputs = nil
				w := &f.next.PrevWitnesses[0]
				w.StateTxWitness = wire.TxWitness{{1}}
			}
			f.check(t, false)
		})
	}
	f := newStateFixture(t)
	genesis, err := New(f.prev, nil, nil)
	require.NoError(t, err)
	require.NoError(t, genesis.Execute())
}

func TestMutableStateKeyPathSighash(t *testing.T) {
	for _, mode := range []txscript.SigHashType{
		txscript.SigHashDefault, txscript.SigHashAll,
		txscript.SigHashNone,
		txscript.SigHashSingle,
		txscript.SigHashAll | txscript.SigHashAnyOneCanPay,
		txscript.SigHashNone | txscript.SigHashAnyOneCanPay,
		txscript.SigHashSingle | txscript.SigHashAnyOneCanPay,
	} {
		t.Run(modeName(mode), func(t *testing.T) {
			f := newStateFixture(t)
			f.signOwner(t)
			f.signState(t, f.authority, mode)
			f.check(
				t,
				mode == txscript.SigHashDefault ||
					mode == txscript.SigHashAll,
			)
		})
	}
}

func modeName(mode txscript.SigHashType) string {
	return fmt.Sprintf("sighash_%02x", byte(mode))
}

func stateRecoveryTree(t *testing.T, f *stateFixture,
	leaf txscript.TapLeaf) (*txscript.ControlBlock, []byte) {

	t.Helper()
	tree := txscript.AssembleTaprootScriptTree(leaf)
	root := tree.RootNode.TapHash()
	key := txscript.ComputeTaprootOutputKey(f.authority.PubKey(), root[:])
	f.prev.StateScriptKey.PubKey = key
	f.next.StateScriptKey.PubKey = key
	control := tree.LeafMerkleProofs[0].ToControlBlock(f.authority.PubKey())
	return &control, root[:]
}

func signStateRecovery(t *testing.T, f *stateFixture, leaf txscript.TapLeaf,
	control *txscript.ControlBlock, keys []*btcec.PrivateKey,
	mode txscript.SigHashType) {

	t.Helper()
	hash, err := tapscript.StateScriptSpendSigHash(
		f.tx(t), f.prev, f.next, 0, mode, &leaf,
	)
	require.NoError(t, err)
	witness := make(wire.TxWitness, len(keys))
	for i, key := range keys {
		if key == nil {
			continue
		}
		sig, err := schnorr.Sign(key, hash)
		require.NoError(t, err)
		encoded := sig.Serialize()
		if mode != txscript.SigHashDefault {
			encoded = append(encoded, byte(mode))
		}
		witness[len(keys)-1-i] = encoded
	}
	controlBytes, err := control.ToBytes()
	require.NoError(t, err)
	f.next.PrevWitnesses[0].StateTxWitness = append(
		witness, leaf.Script, controlBytes,
	)
}

func TestMutableStateRecovery(t *testing.T) {
	for _, threshold := range []bool{false, true} {
		for _, name := range []string{
			"default", "all", "none", "single", "anyonecanpay",
			"wrong signature", "insufficient signatures",
			"control block", "wrong leaf", "key path",
		} {
			t.Run(fmt.Sprintf(
				"threshold_%v/%s", threshold, name,
			), func(t *testing.T) {
				f := newStateFixture(t)
				keys := []*btcec.PrivateKey{test.RandPrivKey()}
				builder := txscript.NewScriptBuilder().AddData(
					schnorr.SerializePubKey(
						keys[0].PubKey(),
					),
				).AddOp(txscript.OP_CHECKSIG)
				if threshold {
					keys = append(
						keys, test.RandPrivKey(),
						test.RandPrivKey(),
					)
					for _, key := range keys[1:] {
						builder.AddData(
							schnorr.SerializePubKey(
								key.PubKey(),
							),
						).AddOp(txscript.OP_CHECKSIGADD)
					}
					builder.AddInt64(
						2,
					).AddOp(txscript.OP_NUMEQUAL)
				}
				script, err := builder.Script()
				require.NoError(t, err)
				leaf := txscript.NewBaseTapLeaf(script)
				control, root := stateRecoveryTree(t, f, leaf)
				f.signOwner(t)
				mode := txscript.SigHashDefault
				switch name {
				case "all":
					mode = txscript.SigHashAll
				case "none":
					mode = txscript.SigHashNone
				case "single":
					mode = txscript.SigHashSingle
				case "anyonecanpay":
					mode = txscript.SigHashAll |
						txscript.SigHashAnyOneCanPay
				}
				signers := append(
					[]*btcec.PrivateKey(nil), keys...,
				)
				if threshold {
					signers[2] = nil
				}
				if name == "wrong signature" {
					signers[0] = test.RandPrivKey()
				}
				if name == "insufficient signatures" {
					signers[0] = nil
				}
				signStateRecovery(
					t, f, leaf, control, signers, mode,
				)
				w := f.next.PrevWitnesses[0].StateTxWitness
				if name == "control block" {
					w[len(w)-1][1] ^= 1
				}
				if name == "wrong leaf" {
					w[len(w)-2][1] ^= 1
				}
				if name == "key path" {
					f.signStateRoot(
						t, f.authority,
						txscript.SigHashDefault, root,
					)
				}
				f.check(
					t,
					name == "default" || name == "all" ||
						name == "key path",
				)
			})
		}
	}
}

func TestMutableStateRecoveryTimeLocks(t *testing.T) {
	for _, op := range []byte{
		txscript.OP_CHECKLOCKTIMEVERIFY,
		txscript.OP_CHECKSEQUENCEVERIFY,
	} {
		t.Run(fmt.Sprintf("opcode_%02x", op), func(t *testing.T) {
			f := newStateFixture(t)
			key := test.RandPrivKey()
			lock := uint64(10)
			if op == txscript.OP_CHECKLOCKTIMEVERIFY {
				lock = 250
				f.next.LockTime = lock
			} else {
				f.next.RelativeLockTime = lock
			}
			script, err := txscript.NewScriptBuilder().AddInt64(
				int64(lock),
			).AddOp(op).
				AddOp(txscript.OP_DROP).AddData(
				schnorr.SerializePubKey(key.PubKey()),
			).AddOp(txscript.OP_CHECKSIG).Script()
			require.NoError(t, err)
			leaf := txscript.NewBaseTapLeaf(script)
			control, _ := stateRecoveryTree(t, f, leaf)
			f.signOwner(t)
			signStateRecovery(
				t, f, leaf, control, []*btcec.PrivateKey{key},
				txscript.SigHashDefault,
			)
			boundary := uint32(lock)
			if op == txscript.OP_CHECKSEQUENCEVERIFY {
				boundary += mockInputTxBlockHeight
			}
			heights := []uint32{
				boundary - 1, boundary, boundary + 1,
			}
			for _, height := range heights {
				engine, err := New(
					f.next, nil, f.inputs,
					WithChainLookup(&mockChainLookup{}),
					WithBlockHeight(height),
				)
				require.NoError(t, err)
				if height < boundary {
					require.Error(t, engine.Execute())
				} else {
					require.NoError(t, engine.Execute())
				}
			}
			require.NoError(
				t, ValidateWitnesses(f.next, nil, f.inputs),
			)

			// Make both signatures valid for a tx that does not satisfy
			// the script lock: the ordinary Engine must reject it.
			if op == txscript.OP_CHECKLOCKTIMEVERIFY {
				f.next.LockTime--
			} else {
				f.next.RelativeLockTime--
			}
			f.signOwner(t)
			signStateRecovery(
				t, f, leaf, control, []*btcec.PrivateKey{key},
				txscript.SigHashDefault,
			)
			require.Error(
				t, ValidateWitnesses(f.next, nil, f.inputs),
			)
		})
	}
}

func TestMutableStateRejectsUnsupportedPolicies(t *testing.T) {
	for _, script := range [][]byte{
		{txscript.OP_TRUE}, {txscript.OP_RESERVED},
		{txscript.OP_DROP, txscript.OP_TRUE},
		{txscript.OP_0, txscript.OP_IF, txscript.OP_ENDIF,
			txscript.OP_TRUE},
	} {
		f := newStateFixture(t)
		leaf := txscript.NewBaseTapLeaf(script)
		control, _ := stateRecoveryTree(t, f, leaf)
		f.signOwner(t)
		cb, err := control.ToBytes()
		require.NoError(t, err)
		w := &f.next.PrevWitnesses[0]
		w.StateTxWitness = wire.TxWitness{{1}, script, cb}
		require.Error(t, validateStateWitnessPolicy(w.StateTxWitness))
		if script[0] == txscript.OP_DROP {
			// This script is valid Tapscript. Only the POC template
			// policy rejects it, independently of cryptographic VM
			// validation or malformed witness shape.
			engine, err := New(f.next, nil, f.inputs)
			require.NoError(t, err)
			fetcher, err := statePrevOutFetcher(f.prev)
			require.NoError(t, err)
			require.NoError(t, engine.validateTaprootWitness(
				f.tx(t), 0, w.StateTxWitness, fetcher,
			))
		}
		f.check(t, false)
	}
	for _, signature := range [][]byte{
		nil, make([]byte, 63), make([]byte, 65),
		append(make([]byte, 64), 0x40),
	} {
		require.Error(
			t,
			validateStateWitnessPolicy(wire.TxWitness{signature}),
		)
	}
}
