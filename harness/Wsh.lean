/-
SegWit v0 multisig accounts, `wsh(sortedmulti(k, KEY, …))` (both fixed-key + extended-key and
pure-extended-key accounts), signing, combining, tampering, review, and node-level verification.
-/
import Stitch
import Common
open Stitch Winnow Winnow.Keys TestKit WinnowHarness

/-- SegWit v0 account with one fixed key and `extended` extended keys. -/
endpoint wsh_account (pick : Between 0 3) (extended : Between 1 3) : Stub (New WshVault) := do
  return ⟨⟨← runCM (TestKit.Stitch.segwitAccount pick.val.toNat.toUInt32 extended.val.toNat.toUInt32)⟩⟩

/-- SegWit v0 account of extended keys alone (`wsh(sortedmulti(k, XPUB, …))`). -/
endpoint wsh_xpub_account (pick : Between 0 3) (count : Between 2 4) : Stub (New WshVault) := do
  let v ← runCM do
    let signers ← TestKit.Stitch.mastersOf (TestKit.Stitch.signerBytes.extract 0 count.val.toNat)
    let expressions ← signers.mapM fun m => TestKit.keyExpression (n := IO) m
    let k := TestKit.Stitch.thresholdOf pick.val.toNat.toUInt32 count.val.toNat.toUInt32
    let text := s!"wsh(sortedmulti({k},{",".intercalate expressions.toList}))"
    let account ← TestKit.Stitch.ask (SegwitMultisigAccount.parse text .regtest)
    return { account := .segwit account,
             masters := signers ++ #[← TestKit.master (n := IO) TestKit.Stitch.strangerByte],
             fixed := none : TestKit.Stitch.Vault }
  return ⟨⟨v⟩⟩

/-- Descriptor canonical round-trip and address equality. -/
endpoint wsh_reread (account : Borrow WshVault) (index : Between 0 9) := do
  runCM (TestKit.Stitch.reread account.val.v index.val.toNat.toUInt32)

/-- First coin paid to the SegWit v0 account. -/
endpoint wsh_fund (account : Borrow WshVault) (mantissa : Between 1 9999) (exponent : Between 3 11)
    (chain : Pick 2) (index : Between 0 9) (height : Between 0 100000) (coinbase : Bool) (salt : UInt8) :
    Stub (New WshCoins) := do
  return ⟨⟨← runCM (TestKit.Stitch.fund account.val.v (amountOf mantissa.val exponent.val)
    chain.val.toUInt8 index.val.toNat.toUInt32 height.val.toNat.toUInt32 coinbase salt)⟩⟩

/-- Add one more coin. -/
endpoint wsh_fund_more (coins : Borrow WshCoins) (mantissa : Between 1 9999) (exponent : Between 3 11)
    (chain : Pick 2) (index : Between 0 9) (height : Between 0 100000) (coinbase : Bool) (salt : UInt8) :
    Stub (New WshCoins) := do
  return ⟨⟨← runCM (TestKit.Stitch.fundMore coins.val.c (amountOf mantissa.val exponent.val)
    chain.val.toUInt8 index.val.toNat.toUInt32 height.val.toNat.toUInt32 coinbase salt)⟩⟩

/-- Build a version 2 PSBT spending every coin of the SegWit v0 account. -/
endpoint wsh_spend (coins : Borrow WshCoins) (percent : Between 1 105) (fee_rate : Between 1 200)
    (ahead : Between 0 70000) (change_index : Between 0 9) (to_self : Bool) : Stub (New WshSpend) := do
  return ⟨⟨← runCM (TestKit.Stitch.createSpend coins.val.c percent.val.toNat.toUInt32
    fee_rate.val.toNat.toUInt32 ahead.val.toNat.toUInt32 0 change_index.val.toNat.toUInt32 to_self)⟩⟩

/-- Extended-key holders sign (bitmask over masters + stranger). -/
endpoint wsh_sign (spend : Borrow WshSpend) (who : Flags 5) (aux : UInt8) : Stub (New WshSpend) := do
  return ⟨⟨← runCM (TestKit.Stitch.sign spend.val.s who.val.toUInt32 aux)⟩⟩

/-- Fixed key signs every input. -/
endpoint wsh_sign_fixed (spend : Borrow WshSpend) : Stub (New WshSpend) := do
  return ⟨⟨← runCM (TestKit.Stitch.signFixed spend.val.s 0 0 true)⟩⟩

/-- Fixed key signs one input only. -/
endpoint wsh_sign_fixed_one (spend : Borrow WshSpend) (input : Between 0 5) : Stub (New WshSpend) := do
  return ⟨⟨← runCM (TestKit.Stitch.signFixed spend.val.s input.val.toNat.toUInt32 0 false)⟩⟩

/-- Fixed key writes an invalid/uncountable signature (high-s, SIGHASH_NONE, missing sighash, wrong key, bit flip). -/
endpoint wsh_sign_fixed_badly (spend : Borrow WshSpend) (input : Between 0 5) (how : Between 1 5) :
    Stub (New WshSpend) := do
  return ⟨⟨← runCM (TestKit.Stitch.signFixed spend.val.s input.val.toNat.toUInt32 how.val.toNat.toUInt8 false)⟩⟩

endpoint wsh_combine (a : Borrow WshSpend) (b : Borrow WshSpend) : Stub (New WshSpend) := do
  return ⟨⟨← runCM (TestKit.Stitch.combine a.val.s b.val.s)⟩⟩

endpoint wsh_travel (spend : Borrow WshSpend) (form : Between 0 2) : Stub (New WshSpend) := do
  return ⟨⟨← runCM (TestKit.Stitch.travel spend.val.s form.val.toNat.toUInt8)⟩⟩

endpoint wsh_review (spend : Borrow WshSpend) := do
  runCM (TestKit.Stitch.review spend.val.s)

endpoint wsh_finalize (spend : Borrow WshSpend) := do
  discard (runCM (TestKit.Stitch.finalize spend.val.s))

endpoint wsh_tamper_drop (spend : Borrow WshSpend) (map : Between 0 15) (entry : Between 0 31) :
    Stub (New WshSpend) := do
  return ⟨⟨← runCM (TestKit.Stitch.tamperDrop spend.val.s map.val.toNat.toUInt32 entry.val.toNat.toUInt32)⟩⟩

endpoint wsh_tamper_flip (spend : Borrow WshSpend) (map : Between 0 15) (entry : Between 0 31)
    (byte : UInt16) (bit : Between 0 7) (in_key : Bool) : Stub (New WshSpend) := do
  return ⟨⟨← runCM (TestKit.Stitch.tamperFlip spend.val.s map.val.toNat.toUInt32 entry.val.toNat.toUInt32
    byte.toUInt32 bit.val.toNat.toUInt8 in_key)⟩⟩

endpoint wsh_tamper_copy (spend : Borrow WshSpend) (from_map : Between 0 15) (entry : Between 0 31)
    (to_map : Between 0 15) : Stub (New WshSpend) := do
  return ⟨⟨← runCM (TestKit.Stitch.tamperCopy spend.val.s from_map.val.toNat.toUInt32
    entry.val.toNat.toUInt32 to_map.val.toNat.toUInt32)⟩⟩

endpoint wsh_tamper_set (spend : Borrow WshSpend) (map : Between 0 15) (key : Bytes 64) (value : Bytes 256) :
    Stub (New WshSpend) := do
  return ⟨⟨← runCM (TestKit.Stitch.tamperSet spend.val.s map.val.toNat.toUInt32 key.val value.val)⟩⟩
