# Authenticated mutable state for Collectible assets (experimental POC)

## P0: baseline and integration map

Branch: `poc-state-commitment`. Baseline: `85679bf7`.
Before implementation, `go test -mod=readonly ./asset ./commitment
./tapscript ./vm ./proof` passed. No upstream fixtures were regenerated.

The existing integration points are:

* `asset/asset.go`: `Genesis.ID`, `Asset`, `Witness`, copy/equality,
  genesis/split witness classification, TLV record selection and `Leaf`.
  V1 leaves use `EncodeNoWitness`; normal encoding transports witnesses.
* `asset/records.go` and `asset/encoding.go`: leaf and nested witness TLVs.
  `Asset.Decode` uses `TlvStrictDecode`; `Witness.Decode` uses ordinary
  `tlv.Stream.Decode`.
* `tapscript/tx.go`: `VirtualTx` has one physical input and output.
  `virtualTxOut` strips ownership witnesses before committing the new leaf.
  `InputPrevOutFetcher` supplies an ownership P2TR script and asset amount.
* `asset/tx.go`: `VirtualTxWithInput` binds the logical asset input index
  through the synthetic outpoint and supplies locktime/sequence.
* `vm/vm.go`: `validateWitnessV0` validates ownership using a fresh sighash
  cache and `txscript.NewEngine`, executing physical input zero. Both
  `Execute` and `ValidateWitnesses` need state enforcement. Grouped genesis
  has a separate prevout and execution path.
* `proof/records.go`, `proof/encoding.go` and `proof/verifier.go`: resulting
  assets travel through ordinary asset encoding, and lineage validation
  calls the existing VM. `proof/append_test.go` provides anchor/proof fixtures.
* `vm/vm_test.go`: existing key-path, script-path, locktime and non-default
  sighash tests establish the ownership behavior to preserve.

## Experimental boundaries

State assets are ungrouped Collectible V1/ScriptV0 assets of amount one.
State is configured at genesis; later addition/removal, split/merge and
grouped assets are intentionally unspecified and rejected. Every mutation
requires owner authorization AND authorization by the previous state key.
Genesis and MetaHash remain unchanged. Application bytes and their meaning
are outside the protocol.

This branch is a consensus experiment, not a release-compatible protocol
proposal. RPC, database storage, wallet signing, PSBT/VPacket transport,
Universe indexing, StateReveal, authority-only mutation and freeze semantics
are outside the experiment. Stock wallet/database code must not be used to
issue or persist these experimental assets.

## P1–P4: data model and commitments

`Asset.StateCommitment *[32]byte` and `Asset.StateScriptKey *ScriptKey`
are separate from Genesis and ownership. `Witness.StateTxWitness` reuses
`wire.TxWitness`. Only the state authority's public output key is serialized;
local derivation metadata is neither committed nor compared for transitions.
An all-zero commitment is valid opaque state, distinct from absent state.
Copies clone the commitment, authority and all state-witness items.

Temporary TLV assignments in this branch:

| Stream | Type | Value |
| --- | --- | --- |
| Asset leaf | 18 | StateCommitment, 32 bytes |
| Asset leaf | 20 | StateScriptKey, 33-byte compressed public key |
| Previous witness | 6 | StateTxWitness, existing witness encoding |

The asset's strict legacy decoder rejects unknown even types 18/20.
`TestMutableStateLegacyDecoders` recreates that decoder and confirms rejection.
It also recreates the ordinary nested witness decoder **without** type 6:
that decoder accepts the stream and silently skips the state witness.
Therefore, type 6 alone is not an old-client enforcement boundary.

Normal asset/proof encoding includes both witnesses. V1 leaf encoding excludes
both witnesses but includes both state fields, PrevID and other existing
committed fields. The virtual output builder explicitly strips both witness
vectors before computing its output leaf. Signing ownership first or state
first produces the same virtual output; adding signatures does not change it.
Changing the commitment, authority or recipient does change that output.
Existing stateless encodings and upstream test vectors are preserved.

## P3–P6: shared Taproot authorization

The VM uses the same `validateTaprootWitness` implementation for both domains:

```text
                    same VirtualTx
                         |
              +----------+----------+
              |                     |
       ownershipPrevOutFetcher  statePrevOutFetcher
       P2TR(previous ScriptKey) P2TR(previous StateScriptKey)
       value = previous amount value = previous amount
              |                     |
           TxWitness          StateTxWitness
              |                     |
              +--- txscript.Engine -+
```

Each execution has its own prevout fetcher and `TxSigHashes` cache. The logical
asset input index is placed in the virtual outpoint; execution and signature
hashing use physical input zero. Locktime and sequence are identical in both
contexts. With different output keys, the two signature hashes differ because
Taproot commits to the synthetic prevout script; they still authenticate the
same new asset output. No extra Bitcoin input or output is created.

Ownership and state signing helpers share `keySpendSigHash` and
`scriptSpendSigHash`, which call the existing Taproot/Tapscript sighash
functions. There is no new signature format, cryptographic scheme or VM.
References: [BIP341](https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki)
and [BIP342](https://github.com/bitcoin/bips/blob/master/bip-0342.mediawiki).

Both `Engine.Execute` and `ValidateWitnesses` check experimental asset shapes
before genesis/split handling. Stateful grouped genesis is rejected before
the legacy special group-key path. Transitions require unchanged state
presence and exactly equal old/new Genesis IDs. Ownership is always verified.
If either state field changes, a state witness must satisfy the **previous**
authority. An optional witness on an unchanged-state transfer is validated
if present. State witnesses on stateless assets or at genesis are rejected.

### Experimental script policy

The POC gates state witnesses before ordinary Engine execution:

* Key-path: 64-byte DEFAULT or 65-byte ALL Schnorr signature.
* Script-path: `<key> CHECKSIG`, or `<key> CHECKSIG
  (<key> CHECKSIGADD)* <m> NUMEQUAL` with a positive achievable threshold.
* Optional canonical positive CLTV/CSV prefixes, each at most once, followed
  by DROP. Existing chain lookup validates actual finality.
* Public keys are 32-byte x-only script arguments. Witness arguments must
  match the recognized signature positions; empty signatures are allowed
  for non-participating threshold keys.
* NONE, SINGLE and all ANYONECANPAY combinations are rejected. Annex and
  future tapleaf versions are outside these minimal state templates.

The template parser does not execute CHECKSIG, CHECKSIGADD or timelocks.
It only identifies arguments and permits DEFAULT/ALL. The existing Engine
checks cryptography, control blocks, threshold and script conditions. Rebuilding
the recognized script enforces canonical push/integer encodings.

**The restriction is an implementation safety measure in the POC, not a
proposed protocol-level restriction on Tapscript.** Ownership keeps its
existing script and sighash behavior, including upstream NONE/SINGLE tests.

## P7–P10: demonstrated scenarios

| Block | Tests | Demonstration |
| --- | --- | --- |
| A: Identity | `asset.TestMutableStateIdentityAndEncoding`, `vm.TestMutableStateWitnessIndependence` | Same ID/Genesis; different state leaf; segregated witnesses; independent signing order |
| B: Authorization | `vm.TestMutableStateAuthorizationAndBinding`, `vm.TestMutableStateLifecycleAndShapes` | Owner-only transfer; both authorizations for mutation; invalid/missing authorization and unsupported shapes rejected |
| C: Binding | `vm.TestMutableStateAuthorizationAndBinding`, `proof.TestMutableStateProofRejectsUnauthorizedTransitions` | State, authority or recipient cannot change after authority signing even when ownership is re-signed; anchor and previous-state replay rejected |
| D: Authority lifecycle | `vm.TestMutableStateAuthorityLifecycle`, `vm.TestMutableStateRecovery`, `vm.TestMutableStateRecoveryTimeLocks` | Q1→Q2; old key rejected; CHECKSIG and 2-of-3 recovery; key-path on a tree; CLTV/CSV boundaries |
| E: Proof lineage | `proof.TestMutableStateProofLineage` | Mint→evolve→rotate→transfer→evolve with Q2→transfer+evolve; encode/decode and full verification |

Proof fixtures construct real asset and STXO commitments, anchor scripts and
Bitcoin transaction Merkle proofs. Full verification uses the real
`DefaultMerkleVerifier`; chain headers are mocked, so no chain deployment is
claimed. Negative proof tests rebuild output commitments/anchors, verify their
inclusion, re-encode the file and assert `vm.ErrInvalidStateWitness`. The failure
is state authorization, not an inconsistent leaf, checksum or anchor.

The proof pipeline transports the current state and verifies every transition
against its predecessor without additional proof fields. It does not establish
the application meaning or correctness of the initial mint state. Universe
behavior is not tested; carrying opaque proof bytes is a hypothesis for later
integration, not a conclusion of this experiment.

### Reproduction

Run all POC tests:

```sh
go test -mod=readonly ./asset ./vm ./proof -run MutableState -count=1
```

Run core regression tests and the repository's unit-test tags:

```sh
mkdir -p /tmp/taproot-mutable-state-tests
TMPDIR=/tmp/taproot-mutable-state-tests go test -p=1 -mod=readonly \
  -tags='dev monitoring nolog' -timeout=60m ./...
```

A private TMPDIR avoids interference from the LND harness's global
`rpctest-port.lock`. Sequential compilation reduces peak temporary disk usage.
The first full parallel attempt passed the core packages (including proof)
but exhausted temporary disk quota while compiling several other packages;
that attempt is not counted as a full-suite pass.

### Validation results

* All mutable-state tests passed after the final shared-sighash refactor.
* The complete repository unit suite passed with `-p=1` and the tags above,
  including all existing asset, VM, proof, PSBT, DB and Universe tests.
  No legacy fixtures or dependency manifests were changed.
* `git diff --check` and Go formatting passed.
* Local `golangci-lint` could not analyze the packages: the installed binary
  is v1.59.1, built with Go 1.22.2, and reports unsupported Go 1.26 export data.
  This lint attempt is not counted as a pass; the Go test runs include the
  standard vet checks. No toolchain installation was performed by the POC.

## Discussion draft

**Authenticated mutable state for Collectible assets using a second Taproot
authorization key**

We built an experimental ungrouped Collectible POC separating immutable
Genesis identity, ownership (`ScriptKey`/`TxWitness`), and opaque mutable
application state (`StateCommitment`/`StateScriptKey`/`StateTxWitness`).

When the state commitment or authority changes, the existing ownership
authorization and a second authorization satisfying the previous state key
are required. Both authenticate the same virtual transaction output through
the existing Taproot sighash and txscript machinery. The authority can rotate
without changing identity; ordinary transfers preserve state without needing
authority participation. Tests cover state/authority/recipient binding,
threshold recovery, timelocks, rotation and full proof lineage round-trip.

This demonstrates architectural feasibility within the stated experimental
limits. It does not propose the temporary V1/TLV semantics as a final protocol.
Grouped assets and fungible split/merge state semantics remain unspecified.

Questions for maintainers:

1. Does authenticated application state belong in the TAP VM, or should it
   remain application-level?
2. Does the ownership/state-authority separation fit the protocol model?
3. What asset/script version boundary would provide safe native enforcement?
4. Is existing proof lineage the appropriate transport for this state?
5. Are there related designs or planned primitives?
6. Is an initial ungrouped Collectible-only capability a useful starting point?

Authority-only transitions, authority removal/freeze, generalized state-script
policy enforcement, StateReveal and final wallet transport remain separate
design questions. No upstream Discussion has been published by this POC.
