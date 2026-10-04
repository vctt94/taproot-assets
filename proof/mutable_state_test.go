package proof

import (
	"bytes"
	"context"
	"crypto/sha256"
	"testing"

	"github.com/btcsuite/btcd/blockchain"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/commitment"
	"github.com/lightninglabs/taproot-assets/internal/test"
	"github.com/lightninglabs/taproot-assets/tapscript"
	"github.com/lightninglabs/taproot-assets/vm"
	"github.com/stretchr/testify/require"
)

// anchorMutableState builds real asset/STXO commitments and Bitcoin Merkle
// proofs, independently of whether the virtual authorization is valid.
func anchorMutableState(t *testing.T, a *asset.Asset, prev *Proof) *Proof {
	t.Helper()
	assetCommitment, err := commitment.NewAssetCommitment(a)
	require.NoError(t, err)
	tapCommitment, err := commitment.NewTapCommitment(nil, assetCommitment)
	require.NoError(t, err)
	prevOut, height := a.Genesis.FirstPrevOut, uint32(1)
	var parent chainhash.Hash
	if prev != nil {
		prevOut = prev.OutPoint()
		height = prev.BlockHeight + 1
		parent = prev.BlockHeader.BlockHash()
		stxo, err := asset.MakeSpentAsset(a.PrevWitnesses[0])
		require.NoError(t, err)
		require.NoError(
			t,
			tapCommitment.MergeAltLeaves(
				asset.ToAltLeaves([]*asset.Asset{stxo}),
			),
		)
	}
	internalKey := test.RandPrivKey().PubKey()
	root := tapCommitment.TapscriptRoot(nil)
	script, err := txscript.PayToTaprootScript(
		txscript.ComputeTaprootOutputKey(internalKey, root[:]),
	)
	require.NoError(t, err)
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(wire.NewTxIn(&prevOut, nil, nil))
	tx.AddTxOut(wire.NewTxOut(330, script))
	merkle := blockchain.BuildMerkleTreeStore(
		[]*btcutil.Tx{btcutil.NewTx(tx)}, false,
	)
	header := wire.NewBlockHeader(0, &parent, merkle[len(merkle)-1], 0, 0)
	p, err := CreateTransitionProof(prevOut, &TransitionParams{
		BaseProofParams: BaseProofParams{
			Block: &wire.MsgBlock{
				Header:       *header,
				Transactions: []*wire.MsgTx{tx},
			},
			BlockHeight: height, Tx: tx, TxIndex: 0, OutputIndex: 0,
			InternalKey:      internalKey,
			TaprootAssetRoot: tapCommitment,
		},
		NewAsset: a,
	}, WithVersion(TransitionV1))
	require.NoError(t, err)
	if prev == nil {
		genesis := a.Genesis
		p.GenesisReveal = &genesis
	}
	return p
}

func mutableStateGenesis(t *testing.T) (
	*Proof, *btcec.PrivateKey, *btcec.PrivateKey) {

	t.Helper()
	owner, authority := test.RandPrivKey(), test.RandPrivKey()
	genesis := asset.RandGenesis(t, asset.Collectible)
	genesis.OutputIndex, genesis.MetaHash = 0, [32]byte{}
	a := asset.NewAssetNoErr(t, genesis, 1, 0, 0,
		asset.NewScriptKeyBip86(test.PubToKeyDesc(owner.PubKey())),
		nil, asset.WithAssetVersion(asset.V1))
	hash := sha256.Sum256([]byte("level=7"))
	key := asset.NewScriptKey(
		txscript.ComputeTaprootKeyNoScript(authority.PubKey()),
	)
	a.StateCommitment, a.StateScriptKey = &hash, &key
	return anchorMutableState(t, a, nil), owner, authority
}

func signMutableStateProof(t *testing.T, prev *Proof, next *asset.Asset,
	key *btcec.PrivateKey) {

	t.Helper()
	inputs := commitment.InputSet{
		*next.PrevWitnesses[0].PrevID: &prev.Asset,
	}
	tx, _, err := tapscript.VirtualTx(next, inputs)
	require.NoError(t, err)
	hash, err := tapscript.StateKeySpendSigHash(
		tx, &prev.Asset, next, 0, txscript.SigHashDefault,
	)
	require.NoError(t, err)
	sig, err := schnorr.Sign(txscript.TweakTaprootPrivKey(*key, nil), hash)
	require.NoError(t, err)
	next.PrevWitnesses[0].StateTxWitness = wire.TxWitness{sig.Serialize()}
}

func stateProofVerifierContext() VerifierCtx {
	ctx := MockVerifierCtx
	ctx.MerkleVerifier = DefaultMerkleVerifier
	return ctx
}

func TestMutableStateProofLineage(t *testing.T) {
	genesis, owner, authority := mutableStateGenesis(t)
	file := NewEmptyFile(V0)
	require.NoError(t, file.AppendProof(*genesis))
	prev := genesis
	q2, bob := test.RandPrivKey(), test.RandPrivKey()
	for _, step := range []string{
		"evolve", "rotate", "transfer", "evolve with Q2", "withdraw",
	} {
		next := prev.Asset.CopySpendTemplate()
		switch step {
		case "evolve":
			*next.StateCommitment = sha256.Sum256([]byte("level=8"))
		case "rotate":
			next.StateScriptKey.PubKey =
				txscript.ComputeTaprootKeyNoScript(q2.PubKey())
		case "transfer", "withdraw":
			next.ScriptKey = asset.NewScriptKeyBip86(
				test.PubToKeyDesc(bob.PubKey()),
			)
			if step == "withdraw" {
				next.ScriptKey = asset.NewScriptKeyBip86(
					test.PubToKeyDesc(
						test.RandPrivKey().PubKey(),
					),
				)
				*next.StateCommitment = sha256.Sum256(
					[]byte("level=10"),
				)
			}
		case "evolve with Q2":
			*next.StateCommitment = sha256.Sum256([]byte("level=9"))
		}
		signAssetTransfer(t, prev, next, owner, nil)
		if !prev.Asset.StateEqual(next) {
			signMutableStateProof(t, prev, next, authority)
		}
		p := anchorMutableState(t, next, prev)
		require.Equal(t, genesis.Asset.ID(), p.Asset.ID())
		require.Equal(t, genesis.Asset.Genesis, p.Asset.Genesis)
		require.NoError(t, file.AppendProof(*p))
		require.NoError(
			t,
			DefaultMerkleVerifier(
				&p.AnchorTx, &p.TxMerkleProof,
				p.BlockHeader.MerkleRoot,
			),
		)
		if step == "rotate" {
			authority = q2
		}
		if step == "transfer" {
			owner = bob
		}
		prev = p
	}
	var encoded bytes.Buffer
	require.NoError(t, file.Encode(&encoded))
	decoded := NewEmptyFile(V0)
	require.NoError(t, decoded.Decode(bytes.NewReader(encoded.Bytes())))
	for i := 0; i < decoded.NumProofs(); i++ {
		before, err := file.ProofAt(uint32(i))
		require.NoError(t, err)
		after, err := decoded.ProofAt(uint32(i))
		require.NoError(t, err)
		require.True(t, before.Asset.DeepEqual(&after.Asset))
	}
	snapshot, err := decoded.Verify(
		context.Background(), stateProofVerifierContext(),
	)
	require.NoError(t, err)
	require.True(t, prev.Asset.DeepEqual(snapshot.Asset))
}

func TestMutableStateProofRejectsUnauthorizedTransitions(t *testing.T) {
	for _, mode := range []string{
		"missing", "wrong authority", "state binding",
		"authority binding", "recipient binding",
	} {
		t.Run(mode, func(t *testing.T) {
			genesis, owner, authority := mutableStateGenesis(t)
			next := genesis.Asset.CopySpendTemplate()
			*next.StateCommitment = sha256.Sum256([]byte("level=8"))
			signAssetTransfer(t, genesis, next, owner, nil)
			signMutableStateProof(t, genesis, next, authority)
			stateWitness := next.PrevWitnesses[0].StateTxWitness
			switch mode {
			case "missing":
				stateWitness = nil
			case "wrong authority":
				signMutableStateProof(
					t, genesis, next, test.RandPrivKey(),
				)
				w := &next.PrevWitnesses[0]
				stateWitness = w.StateTxWitness
			case "state binding":
				*next.StateCommitment = sha256.Sum256(
					[]byte("level=999"),
				)
			case "authority binding":
				key := test.RandPrivKey()
				next.StateScriptKey.PubKey = key.PubKey()
			case "recipient binding":
				next.ScriptKey = asset.NewScriptKey(
					test.RandPrivKey().PubKey(),
				)
			}
			// Re-sign ownership only; keep the old authority's
			// witness.
			signAssetTransfer(t, genesis, next, owner, nil)
			next.PrevWitnesses[0].StateTxWitness = stateWitness
			bad := anchorMutableState(t, next, genesis)
			_, err := bad.verifyInclusionProof()
			require.NoError(
				t, err,
				"rebuilt output inclusion must be valid",
			)
			require.NoError(
				t,
				DefaultMerkleVerifier(
					&bad.AnchorTx, &bad.TxMerkleProof,
					bad.BlockHeader.MerkleRoot,
				),
			)
			file, err := NewFile(V0, *genesis, *bad)
			require.NoError(t, err)
			var encoded bytes.Buffer
			require.NoError(t, file.Encode(&encoded))
			decoded := NewEmptyFile(V0)
			require.NoError(
				t,
				decoded.Decode(
					bytes.NewReader(encoded.Bytes()),
				),
			)
			_, err = decoded.Verify(
				context.Background(),
				stateProofVerifierContext(),
			)
			var vmErr vm.Error
			require.ErrorAs(t, err, &vmErr)
			require.Equal(t, vm.ErrInvalidStateWitness, vmErr.Kind)
		})
	}
}
