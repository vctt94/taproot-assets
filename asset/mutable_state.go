package asset

import (
	"fmt"
	"io"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightningnetwork/lnd/tlv"
)

// HasMutableState detects either experimental state field, including malformed
// partial configuration. It must not be used instead of ValidateState.
func (a *Asset) HasMutableState() bool {
	return a.StateCommitment != nil || a.StateScriptKey != nil
}

// ValidateState checks only the experimental state shape, leaving legacy asset
// validation unchanged. Transition authorization is enforced by the VM.
func (a *Asset) ValidateState() error {
	if a == nil {
		return fmt.Errorf("nil asset")
	}
	if !a.HasMutableState() {
		for _, w := range a.PrevWitnesses {
			if len(w.StateTxWitness) != 0 {
				return fmt.Errorf("state witness without " +
					"mutable state")
			}
		}
		return nil
	}
	if a.StateCommitment == nil || a.StateScriptKey == nil ||
		a.StateScriptKey.PubKey == nil {

		return fmt.Errorf("mutable state requires commitment " +
			"and public key")
	}
	// Parse the serialized key as well: a non-nil zero-value PublicKey is
	// not a usable authority (legacy decoding permits that sentinel).
	keyBytes := a.StateScriptKey.PubKey.SerializeCompressed()
	if _, err := btcec.ParsePubKey(keyBytes); err != nil {
		return fmt.Errorf("invalid state script key: %w", err)
	}
	if a.Type != Collectible || a.Version != V1 ||
		a.ScriptVersion != ScriptV0 || a.Amount != 1 ||
		a.GroupKey != nil || a.SplitCommitmentRoot != nil {

		return fmt.Errorf("mutable state requires ungrouped, unsplit " +
			"collectible V1/ScriptV0 amount 1")
	}
	if len(a.PrevWitnesses) != 1 || a.PrevWitnesses[0].PrevID == nil ||
		a.PrevWitnesses[0].SplitCommitment != nil {

		return fmt.Errorf("mutable state requires one non-split " +
			"previous witness")
	}
	w := a.PrevWitnesses[0]
	if *w.PrevID == ZeroPrevID && len(w.StateTxWitness) != 0 {
		return fmt.Errorf("genesis cannot have state witness")
	}
	return nil
}

// StateEqual compares committed application-state fields, not local key
// derivation information. Presence is significant even for an all-zero hash.
func (a *Asset) StateEqual(other *Asset) bool {
	if (a.StateCommitment == nil) != (other.StateCommitment == nil) ||
		(a.StateScriptKey == nil) != (other.StateScriptKey == nil) {

		return false
	}
	if a.StateCommitment != nil &&
		*a.StateCommitment != *other.StateCommitment {

		return false
	}
	if a.StateScriptKey == nil {
		return true
	}
	aKey, bKey := a.StateScriptKey.PubKey, other.StateScriptKey.PubKey
	if aKey == nil || bKey == nil {
		return aKey == bKey
	}
	return aKey.IsEqual(bKey)
}

func copyStateWitness(w wire.TxWitness) wire.TxWitness {
	if w == nil {
		return nil
	}
	result := make(wire.TxWitness, len(w))
	for i := range w {
		result[i] = append([]byte(nil), w[i]...)
	}
	return result
}

func NewLeafStateCommitmentRecord(value **[32]byte) tlv.Record {
	return tlv.MakeStaticRecord(LeafStateCommitment, value, 32,
		func(w io.Writer, v any, b *[8]byte) error {
			return tlv.EBytes32(w, *v.(**[32]byte), b)
		},
		func(r io.Reader, v any, b *[8]byte, l uint64) error {
			var hash [32]byte
			if err := tlv.DBytes32(r, &hash, b, l); err != nil {
				return err
			}
			*v.(**[32]byte) = &hash
			return nil
		})
}

func NewLeafStateScriptKeyRecord(value **ScriptKey) tlv.Record {
	return tlv.MakeStaticRecord(LeafStateScriptKey, value, 33,
		func(w io.Writer, v any, b *[8]byte) error {
			return CompressedPubKeyEncoder(
				w, &(*v.(**ScriptKey)).PubKey, b,
			)
		},
		func(r io.Reader, v any, b *[8]byte, l uint64) error {
			if l != btcec.PubKeyBytesLenCompressed {
				return fmt.Errorf("state script key must be " +
					"33 bytes")
			}
			var keyBytes [33]byte
			if err := tlv.DBytes33(r, &keyBytes, b, l); err != nil {
				return err
			}
			key, err := btcec.ParsePubKey(keyBytes[:])
			if err != nil {
				return err
			}
			*v.(**ScriptKey) = &ScriptKey{PubKey: key}
			return nil
		})
}

func NewWitnessStateTxWitnessRecord(value *wire.TxWitness) tlv.Record {
	return tlv.MakeDynamicRecord(WitnessStateTxWitness, value,
		func() uint64 { return uint64((*value).SerializeSize()) },
		TxWitnessEncoder, TxWitnessDecoder)
}
