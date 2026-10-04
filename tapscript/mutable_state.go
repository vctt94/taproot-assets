package tapscript

import (
	"fmt"

	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightninglabs/taproot-assets/asset"
)

// StatePrevOutFetcher builds the experimental state authority's synthetic
// prevout. Like InputPrevOutFetcher, the prevout value is the asset amount.
func StatePrevOutFetcher(prevAsset asset.Asset) (
	*txscript.CannedPrevOutputFetcher, error) {

	if err := prevAsset.ValidateState(); err != nil {
		return nil, err
	}
	if !prevAsset.HasMutableState() {
		return nil, fmt.Errorf("asset has no state authority")
	}
	pkScript, err := txscript.PayToTaprootScript(
		prevAsset.StateScriptKey.PubKey,
	)
	if err != nil {
		return nil, err
	}
	return txscript.NewCannedPrevOutputFetcher(
		pkScript, int64(prevAsset.Amount),
	), nil
}

// StateKeySpendSigHash uses the existing Taproot sighash machinery with the
// previous state authority's prevout and the same virtual output as ownership.
func StateKeySpendSigHash(virtualTx *wire.MsgTx, input, newAsset *asset.Asset,
	idx uint32, hashType txscript.SigHashType) ([]byte, error) {

	fetcher, err := StatePrevOutFetcher(*input)
	if err != nil {
		return nil, err
	}
	return keySpendSigHash(virtualTx, newAsset, idx, hashType, fetcher)
}

// StateScriptSpendSigHash uses the same machinery for script-path state spends.
func StateScriptSpendSigHash(virtualTx *wire.MsgTx,
	input, newAsset *asset.Asset, idx uint32,
	hashType txscript.SigHashType, leaf *txscript.TapLeaf) ([]byte, error) {

	fetcher, err := StatePrevOutFetcher(*input)
	if err != nil {
		return nil, err
	}
	return scriptSpendSigHash(
		virtualTx, newAsset, idx, hashType, fetcher, leaf,
	)
}

// Both authority domains use these same preparation and sighash functions.
func keySpendSigHash(virtualTx *wire.MsgTx, next *asset.Asset, idx uint32,
	hashType txscript.SigHashType,
	fetcher *txscript.CannedPrevOutputFetcher) ([]byte, error) {

	tx := asset.VirtualTxWithInput(
		virtualTx, next.LockTime, next.RelativeLockTime, idx, nil,
	)
	return txscript.CalcTaprootSignatureHash(
		txscript.NewTxSigHashes(tx, fetcher), hashType, tx, zeroIndex,
		fetcher,
	)
}

func scriptSpendSigHash(virtualTx *wire.MsgTx, next *asset.Asset, idx uint32,
	hashType txscript.SigHashType,
	fetcher *txscript.CannedPrevOutputFetcher,
	leaf *txscript.TapLeaf) ([]byte, error) {

	tx := asset.VirtualTxWithInput(
		virtualTx, next.LockTime, next.RelativeLockTime, idx, nil,
	)
	return txscript.CalcTapscriptSignaturehash(
		txscript.NewTxSigHashes(tx, fetcher), hashType, tx, zeroIndex,
		fetcher, *leaf,
	)
}
