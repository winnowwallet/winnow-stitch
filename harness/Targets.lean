-- Written by gen from Lean/Fuzz.lean's targets. Do not edit: change the targets and run it again.
import Stitch
open Stitch

/-- `checkForeign` exported by `Lean/Fuzz.lean` (linked via `[lean] extra_modules = ["Fuzz"]`). -/
@[extern "winnow_fuzz_check"]
opaque winnowFuzzCheck (name : String) (data : ByteArray) : IO String

private def runTarget (target : String) (data : ByteArray) : Stub Unit := do
  let said ← winnowFuzzCheck target data
  require (!said.isEmpty) "refused"
  if said != "+" then
    check false s!"{target}: {said}"

structure DtAddress
instance : DataType DtAddress := ⟨"Address", none⟩
endpoint address (data : Bytes 16384 DtAddress) := runTarget "address" data.val

structure DtAddressProgram
instance : DataType DtAddressProgram := ⟨"AddressProgram", none⟩
endpoint address_program (data : Bytes 16384 DtAddressProgram) := runTarget "address-program" data.val

structure DtBlock
instance : DataType DtBlock := ⟨"Block", none⟩
endpoint block (data : Bytes 16384 DtBlock) := runTarget "block" data.val

structure DtBroadcastStore
instance : DataType DtBroadcastStore := ⟨"BroadcastStore", none⟩
endpoint broadcast_store (data : Bytes 16384 DtBroadcastStore) := runTarget "broadcast-store" data.val

structure DtCensus
instance : DataType DtCensus := ⟨"Census", none⟩
endpoint census (data : Bytes 16384 DtCensus) := runTarget "census" data.val

structure DtControlBlock
instance : DataType DtControlBlock := ⟨"ControlBlock", none⟩
endpoint control_block (data : Bytes 16384 DtControlBlock) := runTarget "control-block" data.val

structure DtDescriptor
instance : DataType DtDescriptor := ⟨"Descriptor", none⟩
endpoint descriptor (data : Bytes 16384 DtDescriptor) := runTarget "descriptor" data.val

structure DtDeviceSync
instance : DataType DtDeviceSync := ⟨"DeviceSync", none⟩
endpoint device_sync (data : Bytes 16384 DtDeviceSync) := runTarget "device-sync" data.val

structure DtDnsJson
instance : DataType DtDnsJson := ⟨"DnsJson", none⟩
endpoint dns_json (data : Bytes 16384 DtDnsJson) := runTarget "dns-json" data.val

structure DtEcdsaDer
instance : DataType DtEcdsaDer := ⟨"EcdsaDer", none⟩
endpoint ecdsa_der (data : Bytes 16384 DtEcdsaDer) := runTarget "ecdsa-der" data.val

structure DtEcdsaSign
instance : DataType DtEcdsaSign := ⟨"EcdsaSign", none⟩
endpoint ecdsa_sign (data : Bytes 16384 DtEcdsaSign) := runTarget "ecdsa-sign" data.val

structure DtEcdsaVerify
instance : DataType DtEcdsaVerify := ⟨"EcdsaVerify", none⟩
endpoint ecdsa_verify (data : Bytes 16384 DtEcdsaVerify) := runTarget "ecdsa-verify" data.val

structure DtFilter
instance : DataType DtFilter := ⟨"Filter", none⟩
endpoint filter (data : Bytes 16384 DtFilter) := runTarget "filter" data.val

structure DtFraming
instance : DataType DtFraming := ⟨"Framing", none⟩
endpoint framing (data : Bytes 16384 DtFraming) := runTarget "framing" data.val

structure DtFundingSources
instance : DataType DtFundingSources := ⟨"FundingSources", none⟩
endpoint funding_sources (data : Bytes 16384 DtFundingSources) := runTarget "funding-sources" data.val

structure DtImport
instance : DataType DtImport := ⟨"Import", none⟩
endpoint import_bundle (data : Bytes 16384 DtImport) := runTarget "import" data.val

structure DtLedgerCommands
instance : DataType DtLedgerCommands := ⟨"LedgerCommands", none⟩
endpoint ledger_commands (data : Bytes 16384 DtLedgerCommands) := runTarget "ledger-commands" data.val

structure DtLedgerFrames
instance : DataType DtLedgerFrames := ⟨"LedgerFrames", none⟩
endpoint ledger_frames (data : Bytes 16384 DtLedgerFrames) := runTarget "ledger-frames" data.val

structure DtMessages
instance : DataType DtMessages := ⟨"Messages", none⟩
endpoint messages (data : Bytes 16384 DtMessages) := runTarget "messages" data.val

structure DtPersistedPeers
instance : DataType DtPersistedPeers := ⟨"PersistedPeers", none⟩
endpoint persisted_peers (data : Bytes 16384 DtPersistedPeers) := runTarget "persisted-peers" data.val

structure DtPersonPaste
instance : DataType DtPersonPaste := ⟨"PersonPaste", none⟩
endpoint person_paste (data : Bytes 16384 DtPersonPaste) := runTarget "person-paste" data.val

structure DtPsbt
instance : DataType DtPsbt := ⟨"Psbt", none⟩
endpoint psbt (data : Bytes 16384 DtPsbt) := runTarget "psbt" data.val

structure DtRangeScan
instance : DataType DtRangeScan := ⟨"RangeScan", none⟩
endpoint range_scan (data : Bytes 16384 DtRangeScan) := runTarget "range-scan" data.val

structure DtSchnorrSign
instance : DataType DtSchnorrSign := ⟨"SchnorrSign", none⟩
endpoint schnorr_sign (data : Bytes 16384 DtSchnorrSign) := runTarget "schnorr-sign" data.val

structure DtSecpctArithmetic
instance : DataType DtSecpctArithmetic := ⟨"SecpctArithmetic", none⟩
endpoint secpct_arithmetic (data : Bytes 16384 DtSecpctArithmetic) := runTarget "secpct-arithmetic" data.val

structure DtSegwitDescriptor
instance : DataType DtSegwitDescriptor := ⟨"SegwitDescriptor", none⟩
endpoint segwit_descriptor (data : Bytes 16384 DtSegwitDescriptor) := runTarget "segwit-descriptor" data.val

structure DtSegwitSpend
instance : DataType DtSegwitSpend := ⟨"SegwitSpend", none⟩
endpoint segwit_spend (data : Bytes 16384 DtSegwitSpend) := runTarget "segwit-spend" data.val

structure DtSilentPaymentAddress
instance : DataType DtSilentPaymentAddress := ⟨"SilentPaymentAddress", none⟩
endpoint silent_payment_address (data : Bytes 16384 DtSilentPaymentAddress) := runTarget "silent-payment-address" data.val

structure DtSilentPaymentKeys
instance : DataType DtSilentPaymentKeys := ⟨"SilentPaymentKeys", none⟩
endpoint silent_payment_keys (data : Bytes 16384 DtSilentPaymentKeys) := runTarget "silent-payment-keys" data.val

structure DtTransaction
instance : DataType DtTransaction := ⟨"Transaction", none⟩
endpoint transaction (data : Bytes 16384 DtTransaction) := runTarget "transaction" data.val

structure DtWalletState
instance : DataType DtWalletState := ⟨"WalletState", none⟩
endpoint wallet_state (data : Bytes 16384 DtWalletState) := runTarget "wallet-state" data.val
