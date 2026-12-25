/-
One wallet beside a chain and a mempool (`Lean/TestKit/StitchWallet.lean`), holding the wallet's
UTXOs, pending sends, history, and persisted `WalletState` to an independent reference model across
receives, sends, fee bumps, confirmations, rival spends, reorganisations, and re-confirmations.
-/
import Stitch
import Common
open Stitch WinnowHarness

endpoint new_wallet : Stub (New TestKit.Stitch.Sim) := do
  return ⟨← runCM TestKit.Stitch.newWallet⟩

endpoint wallet_with_a_send (mantissa : Between 1 9999) (exponent : Between 4 8)
    (percent : Between 1 95) (fee_rate : Between 1 100) (to_self : Bool) :
    Stub (New TestKit.Stitch.Sim) := do
  return ⟨← runCM (TestKit.Stitch.walletWithASend (amountOf mantissa.val exponent.val)
    percent.val.toNat.toUInt32 fee_rate.val.toNat.toUInt32 to_self)⟩

endpoint wallet_receive (wallet : Borrow TestKit.Stitch.Sim) (mantissa : Between 1 9999)
    (exponent : Between 3 8) (chain : Pick 2) (index : Between 0 5) (twice coinbase : Bool) := do
  runCM (TestKit.Stitch.receive wallet.val (amountOf mantissa.val exponent.val)
    chain.val.toUInt8 index.val.toNat.toUInt32 twice coinbase)

endpoint wallet_mine (wallet : Borrow TestKit.Stitch.Sim) (blocks : Between 1 120) := do
  runCM (TestKit.Stitch.mine wallet.val blocks.val.toNat.toUInt32)

endpoint wallet_send (wallet : Borrow TestKit.Stitch.Sim) (percent : Between 1 105)
    (fee_rate : Between 1 100) (to_self : Bool) := do
  runCM (TestKit.Stitch.send wallet.val percent.val.toNat.toUInt32 fee_rate.val.toNat.toUInt32 to_self)

endpoint wallet_confirm (wallet : Borrow TestKit.Stitch.Sim) (pick : Between 0 7) := do
  runCM (TestKit.Stitch.confirm wallet.val pick.val.toNat.toUInt32)

endpoint wallet_bump (wallet : Borrow TestKit.Stitch.Sim) (pick : Between 0 7) (extra : Between 1 50) := do
  runCM (TestKit.Stitch.bump wallet.val pick.val.toNat.toUInt32 extra.val.toNat.toUInt32)

endpoint wallet_conflict (wallet : Borrow TestKit.Stitch.Sim) (pick : Between 0 7) (input : Between 0 7)
    (pays_us overpays : Bool) := do
  runCM (TestKit.Stitch.conflict wallet.val pick.val.toNat.toUInt32 input.val.toNat.toUInt32 pays_us overpays)

endpoint wallet_roll_back (wallet : Borrow TestKit.Stitch.Sim) (depth : Between 0 129) := do
  runCM (TestKit.Stitch.rollBack wallet.val depth.val.toNat.toUInt32)

endpoint wallet_reconfirm (wallet : Borrow TestKit.Stitch.Sim) (pick : Between 0 7) := do
  runCM (TestKit.Stitch.reconfirm wallet.val pick.val.toNat.toUInt32)

/-- Persist the wallet's current state to disk and re-open it via `Wallet.open`: verifies that
every reachable wallet state can be re-opened cleanly with identical state and balance. -/
endpoint wallet_reopen (wallet : Borrow TestKit.Stitch.Sim) := do
  let st ← wallet.val.wallet.state
  let text ← match st.encode with
    | .ok t => pure t
    | .error e => check false s!"wallet state encode failed before reopen: {e}"; bail "unreachable"
  let path : System.FilePath := s!"/tmp/stitch-wallet-{← IO.monoNanosNow}.json"
  IO.FS.writeFile path text
  try
    let ks := Winnow.inMemoryKeyStore (← IO.mkRef {})
    match ← (Winnow.Wallet.«open» path ks TestKit.Stitch.pinned).run with
    | .error e =>
      log s!"feeRates={st.observedFeeRates} utxos={st.allUtxos.size} history={st.history.size}"
      check false s!"Wallet.open refused state written by live wallet: {e.name}"
    | .ok reopened =>
      let st2 ← reopened.state
      check (st2 == st) "Wallet.open loaded a different WalletState than was persisted"
  finally
    try IO.FS.removeFile path catch _ => pure ()
