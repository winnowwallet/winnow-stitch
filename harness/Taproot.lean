/-
Taproot multisig accounts, coins, spends, signing, combining, serialization, hostile tampering,
review, and node-level verification (`Lean/TestKit/Stitch.lean`).
-/
import Stitch
import Common
open Stitch WinnowHarness

/-- `tr(NUMS, sortedmulti_a(threshold, count keys))`. -/
endpoint taproot_account (pick : Between 0 3) (count : Between 2 4) : Stub (New TaprootVault) := do
  return ⟨⟨← runCM (TestKit.Stitch.taprootAccount pick.val.toNat.toUInt32 count.val.toNat.toUInt32)⟩⟩

/-- Taproot account with a timelocked recovery leaf of fewer of the same signers. -/
endpoint timelocked_account (pick : Between 0 3) (count : Between 2 4)
    (recovery_pick : Between 0 3) (blocks : Between 1 65535) : Stub (New TaprootVault) := do
  return ⟨⟨← runCM (TestKit.Stitch.timelockedAccount pick.val.toNat.toUInt32 count.val.toNat.toUInt32
    recovery_pick.val.toNat.toUInt32 blocks.val.toNat.toUInt32)⟩⟩

/-- Taproot account with a timelocked recovery leaf of separate keys. -/
endpoint recovery_keys_account (pick : Between 0 3) (count : Between 2 4)
    (recovery_pick : Between 0 2) (recovery_count : Between 1 3) (blocks : Between 1 65535) :
    Stub (New TaprootVault) := do
  return ⟨⟨← runCM (TestKit.Stitch.recoveryKeysAccount pick.val.toNat.toUInt32 count.val.toNat.toUInt32
    recovery_pick.val.toNat.toUInt32 recovery_count.val.toNat.toUInt32 blocks.val.toNat.toUInt32)⟩⟩

/-- Descriptor canonical round-trip and address equality. -/
endpoint reread (account : Borrow TaprootVault) (index : Between 0 9) := do
  runCM (TestKit.Stitch.reread account.val.v index.val.toNat.toUInt32)

/-- First coin paid to the account. -/
endpoint fund (account : Borrow TaprootVault) (mantissa : Between 1 9999) (exponent : Between 3 11)
    (chain : Pick 2) (index : Between 0 9) (height : Between 0 100000) (coinbase : Bool) (salt : UInt8) :
    Stub (New TaprootCoins) := do
  return ⟨⟨← runCM (TestKit.Stitch.fund account.val.v (amountOf mantissa.val exponent.val)
    chain.val.toUInt8 index.val.toNat.toUInt32 height.val.toNat.toUInt32 coinbase salt)⟩⟩

/-- Add one more coin to the account's UTXO set. -/
endpoint fund_more (coins : Borrow TaprootCoins) (mantissa : Between 1 9999) (exponent : Between 3 11)
    (chain : Pick 2) (index : Between 0 9) (height : Between 0 100000) (coinbase : Bool) (salt : UInt8) :
    Stub (New TaprootCoins) := do
  return ⟨⟨← runCM (TestKit.Stitch.fundMore coins.val.c (amountOf mantissa.val exponent.val)
    chain.val.toUInt8 index.val.toNat.toUInt32 height.val.toNat.toUInt32 coinbase salt)⟩⟩

/-- Build a spend PSBT from the account's coins. -/
endpoint create_spend (coins : Borrow TaprootCoins) (percent : Between 1 105) (fee_rate : Between 1 200)
    (ahead : Between 0 70000) (path : Between 0 3) (change_index : Between 0 9) (to_self : Bool) :
    Stub (New TaprootSpend) := do
  return ⟨⟨← runCM (TestKit.Stitch.createSpend coins.val.c percent.val.toNat.toUInt32
    fee_rate.val.toNat.toUInt32 ahead.val.toNat.toUInt32 path.val.toNat.toUInt32
    change_index.val.toNat.toUInt32 to_self)⟩⟩

/-- Members sign, bitmask over the account's masters (plus a stranger bit). -/
endpoint sign (spend : Borrow TaprootSpend) (who : Flags 8) (aux : UInt8) : Stub (New TaprootSpend) := do
  return ⟨⟨← runCM (TestKit.Stitch.sign spend.val.s who.val.toUInt32 aux)⟩⟩

/-- Combine two copies of a spend PSBT. -/
endpoint combine (a : Borrow TaprootSpend) (b : Borrow TaprootSpend) : Stub (New TaprootSpend) := do
  return ⟨⟨← runCM (TestKit.Stitch.combine a.val.s b.val.s)⟩⟩

/-- Serialize and re-parse the PSBT (0: bytes, 1: Base64, 2: PSBTv0 Base64). -/
endpoint travel (spend : Borrow TaprootSpend) (form : Between 0 2) : Stub (New TaprootSpend) := do
  return ⟨⟨← runCM (TestKit.Stitch.travel spend.val.s form.val.toNat.toUInt8)⟩⟩

/-- Hold `reviewSpend` to the underlying transaction. -/
endpoint review (spend : Borrow TaprootSpend) := do
  runCM (TestKit.Stitch.review spend.val.s)

/-- Finalize and verify the extracted transaction as a Bitcoin node would. -/
endpoint finalize (spend : Borrow TaprootSpend) := do
  discard (runCM (TestKit.Stitch.finalize spend.val.s))

/-- Hostile co-signer: remove one key-value pair from a PSBT map. -/
endpoint tamper_drop (spend : Borrow TaprootSpend) (map : Between 0 15) (entry : Between 0 31) :
    Stub (New TaprootSpend) := do
  return ⟨⟨← runCM (TestKit.Stitch.tamperDrop spend.val.s map.val.toNat.toUInt32 entry.val.toNat.toUInt32)⟩⟩

/-- Hostile co-signer: flip one bit of a pair's key or value. -/
endpoint tamper_flip (spend : Borrow TaprootSpend) (map : Between 0 15) (entry : Between 0 31)
    (byte : UInt16) (bit : Between 0 7) (in_key : Bool) : Stub (New TaprootSpend) := do
  return ⟨⟨← runCM (TestKit.Stitch.tamperFlip spend.val.s map.val.toNat.toUInt32 entry.val.toNat.toUInt32
    byte.toUInt32 bit.val.toNat.toUInt8 in_key)⟩⟩

/-- Hostile co-signer: copy one pair into another map. -/
endpoint tamper_copy (spend : Borrow TaprootSpend) (from_map : Between 0 15) (entry : Between 0 31)
    (to_map : Between 0 15) : Stub (New TaprootSpend) := do
  return ⟨⟨← runCM (TestKit.Stitch.tamperCopy spend.val.s from_map.val.toNat.toUInt32
    entry.val.toNat.toUInt32 to_map.val.toNat.toUInt32)⟩⟩

/-- Hostile co-signer: insert an arbitrary key-value pair into a map. -/
endpoint tamper_set (spend : Borrow TaprootSpend) (map : Between 0 15) (key : Bytes 64) (value : Bytes 256) :
    Stub (New TaprootSpend) := do
  return ⟨⟨← runCM (TestKit.Stitch.tamperSet spend.val.s map.val.toNat.toUInt32 key.val value.val)⟩⟩
