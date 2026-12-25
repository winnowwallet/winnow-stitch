import Winnow.Ledger
import Winnow.Wallet.SignerRecord
set_option compiler.ownership.check false
open Winnow Winnow.Ledger Winnow.SwiftJSON

private def lv (s : String) : ByteArray :=
  let b := s.toUTF8
  ByteArray.mk #[b.size.toUInt8] ++ b

private def runReplies {α} (p : Ledger.Program α) (replies : Array ByteArray) : Except LedgerError α := Id.run do
  let mut cur := p
  let mut i := 0
  for _ in [0:replies.size + 4] do
    match cur with
    | .done v => return .ok v
    | .fail e => return .error e
    | .exchange _ next =>
      let some r := replies[i]? | return .error (.transport "out of replies")
      i := i + 1
      cur := next r
  return .error (.protocolViolation "exceeded reply bound")

private def showCase (label : String) (osVer : String) (appVer : String) : IO Unit := do
  let ok := ByteArray.mk #[0x90, 0x00]
  let bolosReply := ByteArray.mk #[0x01] ++ lv "BOLOS" ++ lv osVer ++ ok
  let osReply := u32BE 0x3300_0004 ++ lv osVer ++ ok
  let btcReply := ByteArray.mk #[0x01] ++ lv "Bitcoin" ++ lv appVer ++ ok
  let fw ← match runReplies Client.readFirmware #[bolosReply, osReply] with
    | .ok (.home f) => pure f
    | .ok (.inApp ..) => throw (IO.userError "unexpected inApp")
    | .error _ => throw (IO.userError "readFirmware refused")
  let app ← match runReplies Client.readBitcoinApp #[btcReply] with
    | .ok a => pure a
    | .error _ => throw (IO.userError "readBitcoinApp refused")
  let osVerdict := Firmware.verdict fw
  let appVerdict := Firmware.bitcoinAppVerdict app.version
  let rec_ : SignerFirmware :=
    { targetID := fw.targetID, os := fw.os, bitcoinApp := some app.version, checkedAt := 1000.0 }
  let signer : SignerRecord :=
    { id := "signer-1", kind := .ledger, name := "Ledger",
      keys := #["[a1b2c3d4/86'/1'/0']tpub0/<0;1>/*"],
      masterFingerprint := some 0xa1b2c3d4, addedAt := 1000.0, firmware := some rec_ }
  let json := SwiftJSON.write (.arr #[signer.toJV])
  let readBack : Except String (Array SignerRecord) := SwiftJSON.decodeText json (asArray SignerRecord.ofJV)
  IO.println s!"{label}:"
  IO.println s!"  os ({fw.os.length} chars): verdict={repr osVerdict}, allowsPairing={osVerdict.allowsPairing}"
  IO.println s!"  app ({app.version.length} chars): verdict={repr appVerdict}, allowsBitcoinApp={appVerdict.allowsBitcoinApp}"
  IO.println s!"  SignerStore JSON written ({json.utf8ByteSize} bytes), read back: {match readBack with | .ok _ => "ok" | .error e => s!"refused ({e})"}"

/-- A Ledger home screen or Bitcoin app returning a version string longer than 32 ASCII bytes
passes `Client.readFirmware`/`Client.readBitcoinApp` and the pairing gates (`allowsPairing` /
`allowsBitcoinApp`), is serialized by `SignerFirmware.toJV` into the persisted `SignerRecord`
store, and is then refused as `dataCorrupted` by `SignerFirmware.ofJV` on reload or restore. -/
def main : IO Unit := do
  showCase "1. STITCH++ crash input (unreadable 41-char OS)"
    "H3_JCSGZ(Y8h,gD!Bfb<x*RTn&4Q/qiwf|!&xJ_ n" "2.6.0"
  showCase "2. Current semver OS with 33-char pre-release suffix"
    "2.8.3-aaaaaaaaaaaaaaaaaaaaaaaaaaa" "2.6.0"
  showCase "3. Current semver Bitcoin app with 33-char pre-release suffix"
    "2.8.2" "2.6.1-aaaaaaaaaaaaaaaaaaaaaaaaaaa"
