import Winnow
import TestKit.StitchWallet
open Winnow Winnow.Keys TestKit TestKit.Stitch

/-- A wallet sends to one of its own addresses. What it counts while the send is pending, once a block has it,
and when a reorganisation has put it back in the mempool. -/
def main : IO Unit := do
  let out ← run (do
    let sim ← newWallet
    receive sim 1_000_000 0 0 false false
    let w := sim.wallet
    IO.println s!"paid 1,000,000: balance {← w.balance}"
    let own ← owedW "an address" (w.scriptPubKey .receive 1)
    let prepared ← owedW "a send" (w.buildSend #[{ amount := 400_000, scriptPubKey := own }] 2 101)
    owedW "the send, committed" (w.commit prepared)
    let sent := prepared.built.transaction
    IO.println s!"sends 400,000 to its own address, fee {prepared.built.fee}; pending: balance {← w.balance}"
    discard (owedW "a block" (w.apply (blockOf 102 #[Known.of sent])))
    IO.println s!"a block has the send: balance {← w.balance}"
    owedW "a reorganisation" (w.rollBack 101)
    IO.println s!"a reorganisation takes that block away; pending again: balance {← w.balance}")
  match out with
  | .made _ => IO.println "done"
  | .refused why => IO.println s!"refused: {why}"
  | .broken what => IO.println s!"broken: {what}"
