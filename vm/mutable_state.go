package vm

import (
	"bytes"
	"fmt"

	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/tapscript"
)

func ownershipPrevOutFetcher(prev *asset.Asset) (
	*txscript.CannedPrevOutputFetcher, error) {

	return tapscript.InputPrevOutFetcher(*prev)
}

func statePrevOutFetcher(prev *asset.Asset) (
	*txscript.CannedPrevOutputFetcher, error) {

	return tapscript.StatePrevOutFetcher(*prev)
}

// validateStateAssets runs before genesis/split special handling and in both
// public VM entry points. Stateless assets retain their existing rules.
func (vm *Engine) validateStateAssets() error {
	assets := []*asset.Asset{vm.newAsset}
	for _, prev := range vm.prevAssets {
		assets = append(assets, prev)
	}
	for _, split := range vm.splitAssets {
		if split == nil {
			return newErrInner(
				ErrInvalidStateTransition,
				fmt.Errorf("nil split asset"),
			)
		}
		assets = append(assets, &split.Asset)
	}
	for _, a := range assets {
		if err := a.ValidateState(); err != nil {
			return newErrInner(ErrInvalidStateTransition, err)
		}
		if a.HasMutableState() && len(vm.splitAssets) != 0 {
			return newErrInner(
				ErrInvalidStateTransition,
				fmt.Errorf("mutable state cannot split"),
			)
		}
		for _, w := range a.PrevWitnesses {
			if w.SplitCommitment != nil &&
				w.SplitCommitment.RootAsset.HasMutableState() {

				return newErrInner(
					ErrInvalidStateTransition,
					fmt.Errorf("split root has "+
						"mutable state"),
				)
			}
		}
	}
	return nil
}

func (vm *Engine) validateStateAuthorization(tx *wire.MsgTx, idx uint32,
	w *asset.Witness, prev *asset.Asset) error {

	if prev.HasMutableState() != vm.newAsset.HasMutableState() {
		return newErrInner(
			ErrInvalidStateTransition,
			fmt.Errorf("state cannot be added or removed "+
				"after genesis"),
		)
	}
	if !prev.HasMutableState() {
		return nil
	}
	if vm.newAsset.ID() != prev.ID() {
		return newErrInner(
			ErrInvalidStateTransition,
			fmt.Errorf("state asset identity changed"),
		)
	}
	changed := !prev.StateEqual(vm.newAsset)
	if len(w.StateTxWitness) == 0 {
		if changed {
			return newErrInner(
				ErrInvalidStateWitness,
				fmt.Errorf("missing state witness"),
			)
		}
		return nil
	}
	if err := validateStateWitnessPolicy(w.StateTxWitness); err != nil {
		return newErrInner(ErrInvalidStateWitness, err)
	}
	fetcher, err := statePrevOutFetcher(prev)
	if err != nil {
		return newErrInner(ErrInvalidStateWitness, err)
	}
	err = vm.validateTaprootWitness(tx, idx, w.StateTxWitness, fetcher)
	if err != nil {
		return newErrInner(ErrInvalidStateWitness, err)
	}
	return nil
}

// validateStateWitnessPolicy is deliberately a template gate, not a script
// interpreter. Only known signature argument positions are inspected; normal
// txscript execution still checks signatures, threshold and control blocks.
// These restrictions are POC implementation safety measures, not a proposed
// protocol-wide limitation on Tapscript.
func validateStateWitnessPolicy(w wire.TxWitness) error {
	if len(w) == 1 {
		return validateStateSignatureMode(w[0], false)
	}
	if len(w) < 3 {
		return fmt.Errorf("unsupported state witness shape")
	}
	// Annex signing/transport is outside the minimal state templates.
	if len(w[len(w)-1]) > 0 && w[len(w)-1][0] == 0x50 {
		return fmt.Errorf("state witness annex unsupported in POC")
	}
	control, err := txscript.ParseControlBlock(w[len(w)-1])
	if err != nil {
		return err
	}
	if control.LeafVersion != txscript.BaseLeafVersion {
		return fmt.Errorf("unsupported state tapleaf version")
	}
	keys, err := stateTemplateSignatureCount(w[len(w)-2])
	if err != nil {
		return err
	}
	if len(w)-2 != keys {
		return fmt.Errorf("state template requires %d signature "+
			"arguments", keys)
	}
	for _, sig := range w[:len(w)-2] {
		if err := validateStateSignatureMode(sig, true); err != nil {
			return err
		}
	}
	return nil
}

func validateStateSignatureMode(sig []byte, allowEmpty bool) error {
	switch {
	case allowEmpty && len(sig) == 0:
		return nil
	case len(sig) == 64:
		return nil // SIGHASH_DEFAULT.
	case len(sig) == 65 && sig[64] == byte(txscript.SigHashAll):
		return nil
	default:
		return fmt.Errorf("state signatures require DEFAULT or ALL")
	}
}

type stateToken struct {
	op   byte
	data []byte
}

func stateInteger(t stateToken) (int64, error) {
	if t.op >= txscript.OP_1 && t.op <= txscript.OP_16 {
		return int64(t.op - txscript.OP_1 + 1), nil
	}
	if t.op > txscript.OP_PUSHDATA4 || len(t.data) == 0 {
		return 0, fmt.Errorf("expected positive state template integer")
	}
	n, err := txscript.MakeScriptNum(t.data, true, 5)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("invalid state template integer")
	}
	return int64(n), nil
}

// stateTemplateSignatureCount recognizes canonical CLTV/CSV prefixes followed
// by pk CHECKSIG, or pk CHECKSIG (pk CHECKSIGADD)* m NUMEQUAL. Rebuilding the
// script checks minimal encodings without evaluating any opcode.
func stateTemplateSignatureCount(script []byte) (int, error) {
	var tokens []stateToken
	tokenizer := txscript.MakeScriptTokenizer(0, script)
	for tokenizer.Next() {
		tokens = append(tokens, stateToken{
			tokenizer.Opcode(), tokenizer.Data(),
		})
	}
	if err := tokenizer.Err(); err != nil {
		return 0, err
	}
	bad := fmt.Errorf("unsupported state script template")
	builder := txscript.NewScriptBuilder()
	i := 0
	seenLocks := make(map[byte]bool)
	for len(tokens)-i >= 3 &&
		(tokens[i+1].op == txscript.OP_CHECKLOCKTIMEVERIFY ||
			tokens[i+1].op == txscript.OP_CHECKSEQUENCEVERIFY) {

		n, err := stateInteger(tokens[i])
		lockOp := tokens[i+1].op
		if err != nil || seenLocks[lockOp] ||
			tokens[i+2].op != txscript.OP_DROP {

			return 0, bad
		}
		seenLocks[lockOp] = true
		builder.AddInt64(n).AddOp(lockOp).AddOp(txscript.OP_DROP)
		i += 3
	}
	keys := 0
	for len(tokens)-i >= 2 {
		op := byte(txscript.OP_CHECKSIG)
		if keys > 0 {
			op = txscript.OP_CHECKSIGADD
		}
		if len(tokens[i].data) != 32 || tokens[i+1].op != op {
			break
		}
		builder.AddData(tokens[i].data).AddOp(op)
		keys++
		i += 2
	}
	if keys == 0 {
		return 0, bad
	}
	if i != len(tokens) || keys != 1 {
		if len(tokens)-i != 2 ||
			tokens[i+1].op != txscript.OP_NUMEQUAL {

			return 0, bad
		}
		m, err := stateInteger(tokens[i])
		if err != nil || m > int64(keys) {
			return 0, bad
		}
		builder.AddInt64(m).AddOp(txscript.OP_NUMEQUAL)
	}
	canonical, err := builder.Script()
	if err != nil || !bytes.Equal(canonical, script) {
		return 0, bad
	}
	return keys, nil
}
