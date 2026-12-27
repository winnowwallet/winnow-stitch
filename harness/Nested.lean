/-
Static nested quorums (`Members`, `Member.all`, threshold `Member`, `makeNestedDescriptor`,
`members`, `recoveryMembers`, `recoveryMemberCount`, `policySummary`) and their full PSBT spend
lifecycle (fund, createSpend, sign across multi-leaf trees, combine, travel, tamper, review,
finalize + node-level BIP341/342 verification).

Parser-vs-serializer invariants:
  1. Writer-vs-reader containment: any descriptor `makeNestedDescriptor` accepts and writes MUST be
     accepted by `MultisigAccount.make`, round-trip through `AnyMultisigAccount.parse`, and derive
     identical scripts/addresses.
  2. Structural readback consistency: whenever `account.members` reads back `some m` from the
     flattened leaf family, re-encoding `m` via `makeNestedDescriptor` (with no recovery) MUST
     succeed and produce an account with identical serialized descriptor and addresses; and
     `recoveryMemberCount` must never exceed the number of signers' members.
  3. End-to-end nested PSBT signing & finalization: finalizing a spend over any leaf (signers' or
     timelocked recovery) must pass independent BIP341/342 verification and fail under 1-bit flip.
-/
import Stitch
import Common
open Stitch Winnow Winnow.Keys TestKit TestKit.Stitch WinnowHarness

namespace NestedHarness

/-- Pool of pre-warmed distinct masters for nested members (up to 9 distinct keys + stranger). -/
def nestedPoolBytes : Array UInt8 := #[0xA1, 0xB2, 0xC3, 0xA4, 0xD4, 0xD5, 0xD6, 0xE5, 0x20]
def extraRecoveryBytes : Array UInt8 := #[0x21, 0x22, 0x23]

structure NestedVault where
  v : TestKit.Stitch.Vault
  memberCount : Nat
  memberThreshold : Nat
  hasRecovery : Bool

structure NestedCoins where
  c : TestKit.Stitch.Coins

structure NestedSpend where
  s : TestKit.Stitch.Spend

instance : Object NestedVault := ⟨"NestedAccount"⟩
instance : Object NestedCoins := ⟨"NestedCoins"⟩
instance : Object NestedSpend := ⟨"NestedSpend"⟩

private def bareToSignerExpr (k : Descriptor.SingleKey) : String :=
  Descriptor.serializeSingle { k with derivation := { elements := MultisigAccount.signerSuffix } }

private def verifyNestedInvariants (desc : Descriptor) (hasRecovery : Bool) : Stub MultisigAccount := do
  -- Writer-vs-reader containment: `makeNestedDescriptor` MUST never produce a descriptor `make` rejects.
  let account ← match MultisigAccount.make desc .signet with
    | .ok a => pure a
    | .error e =>
      log s!"descriptor: {desc.serialized}"
      check false s!"makeNestedDescriptor produced a descriptor MultisigAccount.make refuses: {e.name}"
      bail "unreachable"
  -- Canonical serialized descriptor round-trip.
  match AnyMultisigAccount.parse account.descriptor.serialized .signet with
  | .error e =>
    log s!"descriptor: {account.descriptor.serialized}"
    check false s!"nested account descriptor does not parse back: {e.name}"
  | .ok again =>
    check (again.serialized == account.descriptor.serialized)
      "nested account descriptor round-trip changed serialized form"
    for choice in [0, 1] do
      let a0 := (account.scriptPubKey 0 choice).toOption
      let b0 := (again.scriptPubKey 0 choice).toOption
      check (a0 == b0 && a0.isSome) "nested account read back derives a different script"
  -- Policy summary must never panic and must be non-empty.
  let summary := account.policySummary
  check (!summary.isEmpty) "nested account policySummary is empty"
  -- Structural readback consistency: if `members` recovers `some m`, re-encoding `m` (without recovery)
  -- must be accepted and produce an identical signers' descriptor when the account has no recovery.
  if let some m := account.members then
    check (1 ≤ m.threshold && m.threshold ≤ m.groups.size)
      "account.members returned threshold outside [1, groups.size]"
    check (m.groups.size == m.thresholds.size)
      "account.members groups/thresholds length mismatch"
    for h : i in [0:m.groups.size] do
      let g := m.groups[i]
      let t := m.thresholds[i]!
      check (1 ≤ t && t ≤ g.size) "account.members group threshold out of bounds"
    if !hasRecovery then
      let rebuiltMembers : Array MultisigAccount.Member := (Array.range m.groups.size).map fun i =>
        { keys := m.groups[i]!.map bareToSignerExpr, threshold := Int.ofNat m.thresholds[i]! }
      match MultisigAccount.makeNestedDescriptor rebuiltMembers m.threshold none .signet with
      | .error e =>
        log s!"original: {account.descriptor.serialized}"
        check false s!"account.members readback is rejected by makeNestedDescriptor: {e.name}"
      | .ok d2 =>
        match MultisigAccount.make d2 .signet with
        | .error e =>
          check false s!"rebuilt nested descriptor rejected by MultisigAccount.make: {e.name}"
        | .ok a2 =>
          if a2.descriptor.serialized != account.descriptor.serialized then
            log s!"orig={account.descriptor.serialized}\nrebuilt={a2.descriptor.serialized}"
            check false "account.members -> makeNestedDescriptor did not round-trip to the same descriptor"
          check ((a2.scriptPubKey 0 0).toOption == (account.scriptPubKey 0 0).toOption)
            "account.members -> makeNestedDescriptor changed address 0"
  -- Recovery member count must never outnumber the account's own signers' members.
  if let (some m, some rc) := (account.members, account.recoveryMemberCount) then
    check (rc ≤ m.groups.size) "recoveryMemberCount exceeds account.members.groups.size"
  return account

end NestedHarness

open NestedHarness

/-- Build a nested Taproot account from fuzzed member shapes (both `Member.all` and threshold
members), threshold, and optional recovery plan (`none`, `fewerSigners`, `separateKeys`). -/
endpoint nested_account (spec : Choices 64) (recovery_kind : Pick 3) (blocks : Between 1 65535) :
    Stub (New NestedVault) := do
  let s := spec.source
  let nMembers ← s.range 2 4
  let nMembers := nMembers.toNat
  let mut cursor : Nat := 0
  let mut members : Array MultisigAccount.Member := #[]
  let mut usedMasters : Array HDKey := #[]
  for _ in [0:nMembers] do
    let remaining := nestedPoolBytes.size - cursor
    if remaining == 0 then bail "exhausted key pool"
    let maxK := min 3 remaining
    let kSize ← s.range 1 (Int.ofNat maxK)
    let kSize := kSize.toNat
    let mut keys : Array String := #[]
    for _ in [0:kSize] do
      let b := nestedPoolBytes[cursor]!
      let m ← TestKit.master (n := IO) b
      cursor := cursor + 1
      usedMasters := usedMasters.push m
      keys := keys.push (← cachedKeyExpression b)
    let useAll ← s.coin 0.5
    let member : MultisigAccount.Member ←
      if useAll then pure (.all keys)
      else do
        let t ← s.range 1 (Int.ofNat kSize)
        pure { keys, threshold := t }
    members := members.push member
  let threshold ← s.range 1 (Int.ofNat nMembers)
  let mut recMasters : Array HDKey := #[]
  let recovery : Option MultisigAccount.RecoveryPlan ← match recovery_kind.val with
    | 0 => pure none
    | 1 =>
      let rt ← s.range 1 (Int.ofNat nMembers)
      pure (some (.fewerSigners rt blocks.val.toNat.toUInt32))
    | _ =>
      let rc ← s.range 1 3
      let rc := rc.toNat
      let rt ← s.range 1 (Int.ofNat rc)
      let mut rKeys : Array String := #[]
      for j in [0:rc] do
        let b := extraRecoveryBytes[j]!
        let m ← TestKit.master (n := IO) b
        recMasters := recMasters.push m
        rKeys := rKeys.push (← cachedKeyExpression b)
      pure (some (.separateKeys rt rKeys blocks.val.toNat.toUInt32))
  let desc ← match MultisigAccount.makeNestedDescriptor members threshold recovery .signet with
    | .ok d => pure d
    | .error e => bail e.name
  let account ← verifyNestedInvariants desc recovery.isSome
  let stranger ← TestKit.master (n := IO) TestKit.Stitch.strangerByte
  let vault : TestKit.Stitch.Vault :=
    { account := .taproot account, masters := usedMasters ++ recMasters ++ #[stranger] }
  return ⟨{ v := vault, memberCount := nMembers, memberThreshold := threshold.toNat, hasRecovery := recovery.isSome }⟩

endpoint nested_reread (account : Borrow NestedVault) (index : Between 0 9) := do
  runCM (TestKit.Stitch.reread account.val.v index.val.toNat.toUInt32)

endpoint nested_fund (account : Borrow NestedVault) (mantissa : Between 1 9999) (exponent : Between 3 11)
    (chain : Pick 2) (index : Between 0 9) (height : Between 0 100000) (coinbase : Bool) (salt : UInt8) :
    Stub (New NestedCoins) := do
  return ⟨⟨← runCM (TestKit.Stitch.fund account.val.v (amountOf mantissa.val exponent.val)
    chain.val.toUInt8 index.val.toNat.toUInt32 height.val.toNat.toUInt32 coinbase salt)⟩⟩

endpoint nested_fund_more (coins : Borrow NestedCoins) (mantissa : Between 1 9999) (exponent : Between 3 11)
    (chain : Pick 2) (index : Between 0 9) (height : Between 0 100000) (coinbase : Bool) (salt : UInt8) :
    Stub (New NestedCoins) := do
  return ⟨⟨← runCM (TestKit.Stitch.fundMore coins.val.c (amountOf mantissa.val exponent.val)
    chain.val.toUInt8 index.val.toNat.toUInt32 height.val.toNat.toUInt32 coinbase salt)⟩⟩

endpoint nested_spend (coins : Borrow NestedCoins) (percent : Between 1 105) (fee_rate : Between 1 200)
    (ahead : Between 0 70000) (path : Between 0 31) (change_index : Between 0 9) (to_self : Bool) :
    Stub (New NestedSpend) := do
  return ⟨⟨← runCM (TestKit.Stitch.createSpend coins.val.c percent.val.toNat.toUInt32
    fee_rate.val.toNat.toUInt32 ahead.val.toNat.toUInt32 path.val.toNat.toUInt32
    change_index.val.toNat.toUInt32 to_self)⟩⟩

endpoint nested_sign (spend : Borrow NestedSpend) (who : Flags 12) (aux : UInt8) : Stub (New NestedSpend) := do
  return ⟨⟨← runCM (TestKit.Stitch.sign spend.val.s who.val.toUInt32 aux)⟩⟩

endpoint nested_combine (a : Borrow NestedSpend) (b : Borrow NestedSpend) : Stub (New NestedSpend) := do
  return ⟨⟨← runCM (TestKit.Stitch.combine a.val.s b.val.s)⟩⟩

endpoint nested_travel (spend : Borrow NestedSpend) (form : Between 0 2) : Stub (New NestedSpend) := do
  return ⟨⟨← runCM (TestKit.Stitch.travel spend.val.s form.val.toNat.toUInt8)⟩⟩

endpoint nested_review (spend : Borrow NestedSpend) := do
  runCM (TestKit.Stitch.review spend.val.s)

endpoint nested_finalize (spend : Borrow NestedSpend) := do
  discard (runCM (TestKit.Stitch.finalize spend.val.s))

endpoint nested_tamper_drop (spend : Borrow NestedSpend) (map : Between 0 15) (entry : Between 0 31) :
    Stub (New NestedSpend) := do
  return ⟨⟨← runCM (TestKit.Stitch.tamperDrop spend.val.s map.val.toNat.toUInt32 entry.val.toNat.toUInt32)⟩⟩

endpoint nested_tamper_flip (spend : Borrow NestedSpend) (map : Between 0 15) (entry : Between 0 31)
    (byte : UInt16) (bit : Between 0 7) (in_key : Bool) : Stub (New NestedSpend) := do
  return ⟨⟨← runCM (TestKit.Stitch.tamperFlip spend.val.s map.val.toNat.toUInt32 entry.val.toNat.toUInt32
    byte.toUInt32 bit.val.toNat.toUInt8 in_key)⟩⟩

endpoint nested_tamper_copy (spend : Borrow NestedSpend) (from_map : Between 0 15) (entry : Between 0 31)
    (to_map : Between 0 15) : Stub (New NestedSpend) := do
  return ⟨⟨← runCM (TestKit.Stitch.tamperCopy spend.val.s from_map.val.toNat.toUInt32
    entry.val.toNat.toUInt32 to_map.val.toNat.toUInt32)⟩⟩

endpoint nested_tamper_set (spend : Borrow NestedSpend) (map : Between 0 15) (key : Bytes 64) (value : Bytes 256) :
    Stub (New NestedSpend) := do
  return ⟨⟨← runCM (TestKit.Stitch.tamperSet spend.val.s map.val.toNat.toUInt32 key.val value.val)⟩⟩
