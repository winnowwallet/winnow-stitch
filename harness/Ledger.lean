/-
Stateful API-chaining harnesses for the entire `Winnow.Ledger` stack (1,724 LOC across 9 modules):

1. BLE GATT framing & `NotificationRouter` (`Framing.lean`, `APDU.lean`):
   - `frames` <-> `Reassembler.receive` round-trip across arbitrary payloads and MTU frame sizes;
   - Stateful hostile frame feeds checking length consistency, sequence monotonicity, reset hygiene,
     and `NotificationRouter.receive` across `Step` transitions.
2. Two-stage Firmware / Bitcoin app version grammar + `SignerFirmware` persistence (`Firmware.lean`,
   `SignerRecord.lean`):
   - `Version.parse?`, `Version.older`, `Version.text`, `verdictOf`, `bitcoinAppVerdict` strict weak
     order, monotonicity, and fail-closed invariants;
   - Hostile APDU replies to `Client.readFirmware` and `Client.readBitcoinApp`, checking writer-vs-reader
     containment into `SignerFirmware.toJV` <-> `SignerFirmware.ofJV`!
3. Pre-committed Merkle callback `Interpreter` jail (`ClientCommands.lean`, `Merkle.lean`):
   - Stateful callback sequences (`yieldCode`, `getPreimage`, `getMerkleLeafProof`,
     `getMerkleLeafIndex`, `getMoreElements`, and raw fuzzed commands) against committed preimages,
     lists, maps, and `WalletPolicy.registerIn`;
   - Jail invariants: every reply fits one 255-byte APDU, uncommitted preimages/roots are ALWAYS
     refused, and drained queues reconstruct exact committed preimages and valid Merkle proofs.
4. BIP 388 `WalletPolicy`, `Ledger.Multisig`, `Ledger.Simulator`, and Hostile Device MITM
   (`WalletPolicy.lean`, `Multisig.lean`, `Client.lean`, `Simulator.lean`):
   - End-to-end registration, `MultisigAccountRecord.checkLedgerRegistration` + JSON round-trip,
     address display agreement, PSBT signing & node-level verification (ordinary, timelocked, nested);
   - Hostile MITM device corrupting replies/yields/callbacks mid-`Program`: must NEVER accept an
     unverified signature, mismatched policy ID, mismatched address, or mutated txid.
-/
import Stitch
import Common
import Winnow.Ledger
import Winnow.Wallet.SignerRecord
open Stitch Winnow Winnow.Ledger Winnow.Keys Winnow.SwiftJSON TestKit TestKit.Stitch WinnowHarness

namespace LedgerHarness

def ledgerErrName : LedgerError → String
  | .transport _ => "transport"
  | .deviceLocked => "deviceLocked"
  | .appNotOpen => "appNotOpen"
  | .rejectedOnDevice => "rejectedOnDevice"
  | .status _ => "status"
  | .protocolViolation _ => "protocolViolation"
  | .mismatch _ => "mismatch"

abbrev SimM := StateT Simulator (Except LedgerError)

def simExchange (apdu : ByteArray) : SimM ByteArray :=
  modifyGet fun s => let (s', reply) := s.exchange apdu; (reply, s')

def runSim {α} (p : Ledger.Program α) (s : Simulator) : Except LedgerError (α × Simulator) :=
  (p.run simExchange).run s

def runReplies {α} (p : Ledger.Program α) (replies : Array ByteArray) : Except LedgerError α := Id.run do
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

/-! ## 1. BLE GATT Framing & NotificationRouter objects -/

structure ReassemblerState where
  r : BluetoothFraming.Reassembler := {}
  promised : Option Nat := none
  framesInMsg : Nat := 0

structure RouterState where
  router : Bluetooth.NotificationRouter := {}
  lastFrameSize : Option Nat := none

instance : Object ReassemblerState := ⟨"LedgerReassembler"⟩
instance : Object RouterState := ⟨"LedgerRouter"⟩

/-! ## 3. Merkle callback Interpreter jail object -/

structure JailState where
  interp : Interpreter := {}
  committedHashes : Array ByteArray := #[]
  committedRoots : Array ByteArray := #[]

instance : Object JailState := ⟨"LedgerJail"⟩

/-! ## 4. Registered Ledger account session object -/

structure LedgerSession where
  account : MultisigAccount
  sim : Simulator
  registration : Ledger.Registration
  phoneMasters : Array HDKey
  ledgerMaster : HDKey
  policyName : String

instance : Object LedgerSession := ⟨"LedgerSession"⟩

def allSteps : Array (Option Bluetooth.Step) :=
  #[none, some .poweredOn, some .connected, some .characteristics, some .notifying,
    some .frameSize, some .written, some .reply]

end LedgerHarness

open LedgerHarness

/-! ### 1. BLE GATT Framing & NotificationRouter endpoints -/

/-- Round-trip `BluetoothFraming.frames` -> `Reassembler.receive` -> `Response.parse` across
arbitrary APDUs and frame sizes, plus BLE helper invariants. -/
endpoint ledger_frame_roundtrip (apdu : Bytes 1024) (frame_size : Between 0 260) (max_write : Between 0 260)
    (svc_idx : Pick 4) := do
  let fs := frame_size.val.toNat
  let mw := max_write.val.toNat
  let wfs := Bluetooth.writeFrameSize fs (if mw == 0 then none else some mw)
  check (wfs ≤ fs) "writeFrameSize exceeded deviceFrameSize"
  if mw > 0 then check (wfs ≤ mw) "writeFrameSize exceeded maximumWriteLength"
  let svc := Bluetooth.serviceIdentifiers[svc_idx.val]!
  let nUuid := Bluetooth.notifyCharacteristic svc
  let wUuid := Bluetooth.writeCharacteristic svc
  check (nUuid.length == svc.length && wUuid.length == svc.length && nUuid != wUuid)
    "BLE characteristic UUID rewrite broke UUID shape"
  match BluetoothFraming.frames apdu.val fs with
  | .error e =>
    if fs > 5 && apdu.val.size ≤ 0xFFFF then
      -- Only sequence overflow (> 65535 frames) may refuse a valid frame_size and APDU size.
      let maxCap := (fs - 5) + 65535 * (fs - 3)
      check (apdu.val.size > maxCap) s!"frames refused valid APDU ({apdu.val.size} bytes, frameSize {fs}): {ledgerErrName e}"
    bail (ledgerErrName e)
  | .ok frames =>
    check (!frames.isEmpty) "frames returned empty array"
    let mut r : BluetoothFraming.Reassembler := {}
    let mut got : Option ByteArray := none
    for h : i in [0:frames.size] do
      let f := frames[i]
      check (f.size ≤ fs && f.size ≥ 3 && f[0]! == BluetoothFraming.tag)
        "framed packet violated size or tag invariant"
      match r.receive f with
      | .error e =>
        check false s!"Reassembler refused frame {i}/{frames.size} from frames(): {ledgerErrName e}"
      | .ok (next, reply) =>
        r := next
        if i + 1 < frames.size then
          check reply.isNone "Reassembler completed before final frame"
        else
          got := reply
    check (got == some apdu.val) "frames -> Reassembler round-trip changed APDU bytes"
    check (r.expected.isNone && r.buffer.isEmpty && r.nextSequence == 0)
      "Reassembler did not reset cleanly after completing reply"
    if apdu.val.size ≥ 2 then
      match Response.parse apdu.val with
      | .error e => check false s!"Response.parse refused >=2-byte reply: {ledgerErrName e}"
      | .ok resp => check (resp.data.size + 2 == apdu.val.size) "Response.parse data length mismatch"

endpoint ledger_reassembler_new : Stub (New ReassemblerState) :=
  return ⟨{}⟩

/-- Feed a hostile/fuzzed BLE notification frame into a live `Reassembler`. -/
endpoint ledger_reassembler_feed (st : Borrow ReassemblerState) (frame : Bytes 260) (guided : Bool) := do
  let cur := st.val
  let f :=
    if guided && frame.val.size ≥ 3 then
      -- Help the fuzzer explore deeper valid sequence numbers as well as arbitrary frames.
      let seq := cur.r.nextSequence
      let f0 := frame.val.set! 0 BluetoothFraming.tag
      let f1 := f0.set! 1 (seq >>> 8).toUInt8
      f1.set! 2 (seq &&& 0xFF).toUInt8
    else frame.val
  match cur.r.receive f with
  | .error e =>
    check e.integrityFault?.isNone "Reassembler transport framing error was misclassified as integrity fault"
    if cur.r.expected.isSome && f.size == 3 && f[0]! == BluetoothFraming.tag then
      check (e matches .transport _) "Empty continuation frame did not fail with .transport"
    bail (ledgerErrName e)
  | .ok (next, reply) =>
    let promised :=
      match cur.promised with
      | some p => some p
      | none => if f.size ≥ 5 then some ((f[3]!.toNat <<< 8) ||| f[4]!.toNat) else none
    match reply with
    | some bytes =>
      if let some p := promised then
        check (bytes.size == p) "Reassembler returned reply whose size differs from first frame's length"
      check (next.expected.isNone && next.buffer.isEmpty && next.nextSequence == 0)
        "Reassembler did not reset after yielding a complete reply"
      if bytes.size ≥ 2 then
        check (Response.parse bytes).isOk "Response.parse failed on >=2-byte reassembled reply"
      st.set {}
    | none =>
      check (cur.r.nextSequence < 0xFFFF) "Reassembler allowed incomplete continuation at seq 0xFFFF (wraparound)"
      check (next.nextSequence.toNat == cur.r.nextSequence.toNat + 1)
        "Reassembler did not advance nextSequence by exactly 1"
      if let some p := promised then
        check (next.expected == some p)
          "Reassembler changed expected length mid-message (sequence wraparound or duplicate seq 0)"
      -- Every incomplete frame MUST strictly advance buffer.size (no zero-payload spinning).
      check (next.buffer.size > cur.r.buffer.size)
        "Reassembler accepted incomplete frame without advancing buffer"
      st.set { r := next, promised, framesInMsg := cur.framesInMsg + 1 }

endpoint ledger_router_new : Stub (New RouterState) :=
  return ⟨{}⟩

endpoint ledger_router_recv (st : Borrow RouterState) (step_idx : Pick 8) (value : Bytes 260) := do
  let step := allSteps[step_idx.val]!
  let (nextRouter, out) := st.val.router.receive value.val step
  match step with
  | some .frameSize =>
    match out with
    | some (.ok v) =>
      check (v == value.val) "NotificationRouter altered MTU reply bytes"
      let some fs := BluetoothFraming.frameSize? v
        | check false "NotificationRouter accepted non-MTU packet during frameSize step"
      check (fs > 5) "frameSize? returned unusable frame size <= 5"
      st.set { router := nextRouter, lastFrameSize := some fs }
    | some (.error _) => check false "NotificationRouter returned error during frameSize step"
    | none =>
      check (BluetoothFraming.frameSize? value.val).isNone
        "NotificationRouter ignored valid MTU reply during frameSize step"
      st.set { st.val with router := nextRouter }
  | some .reply =>
    st.set { st.val with router := nextRouter }
    match out with
    | some (.error e) => bail (ledgerErrName e)
    | _ => pure ()
  | _ =>
    check out.isNone "NotificationRouter produced output during non-listening step"
    st.set { st.val with router := nextRouter }

/-! ### 2. Firmware & Bitcoin App version grammar + SignerFirmware persistence containment -/

/-- Exercise `Firmware.Version` parsing, ordering, `verdictOf`, `bitcoinAppVerdict`, and
`SignerFirmware` JSON persistence. -/
endpoint ledger_version_grammar (s1 : Str 80) (s2 : Str 80) (target_id : UInt32) (known_model : Pick 7) := do
  let tid : UInt32 := match known_model.val with
    | 0 => 0x3110_0004
    | 1 => 0x3300_0004
    | 2 => 0x3310_0004
    | 3 => 0x3320_0004
    | 4 => 0x3330_0004
    | 5 => 0x3340_0004
    | _ => target_id
  let v1 := Firmware.Version.parse? s1.val
  let v2 := Firmware.Version.parse? s2.val
  let osV1 := Firmware.verdictOf tid s1.val
  let appV1 := Firmware.bitcoinAppVerdict s1.val
  match v1 with
  | none =>
    check (osV1 == .unreadable && !osV1.allowsPairing)
      "verdictOf did not fail closed on unparseable OS version"
    check (appV1 == .unreadable && !appV1.allowsBitcoinApp)
      "bitcoinAppVerdict did not fail closed on unparseable version"
  | some a =>
    check (s1.val.length ≤ Firmware.maximumVersionLength)
      "Version.parse? accepted string longer than maximumVersionLength"
    check (!a.older a) "Version.older is not irreflexive"
    -- Canonical `.text` must always parse back cleanly.
    check (Firmware.Version.parse? a.text == some { a with pre := false })
      "Version.text did not round-trip through Version.parse?"
    if let some b := v2 then
      if a.older b then
        check (!b.older a) "Version.older is not asymmetric"
        -- Monotonicity: if older version `a` is current, newer version `b` must also be current.
        if osV1 == .current then
          check (Firmware.verdictOf tid s2.val == .current) "verdictOf is not monotonic with Version.older"
        if appV1 == .current then
          check (Firmware.bitcoinAppVerdict s2.val == .current)
            "bitcoinAppVerdict is not monotonic with Version.older"
    -- Check `SignerFirmware` writer-vs-reader containment whenever the firmware/app gate accepts `s1`
    -- (including `.unlisted` future models as well as `.current`).
    let fw : DeviceFirmware := { targetID := tid, os := s1.val }
    use (osV1.sentence fw)
    use (appV1.bitcoinAppSentence { name := "Bitcoin", version := s1.val })
    if osV1.allowsPairing then
      let rec_ : SignerFirmware := { targetID := tid, os := s1.val, bitcoinApp := none, checkedAt := 1000.0 }
      match SignerFirmware.ofJV rec_.toJV with
      | .error e =>
        log s!"os={repr s1.val} len={s1.val.length} err={e}"
        check false "accepted OS version produces SignerFirmware that SignerFirmware.ofJV refuses"
      | .ok again =>
        check (again == rec_) "SignerFirmware JSON round-trip altered OS record"
    if appV1.allowsBitcoinApp then
      let rec_ : SignerFirmware := { targetID := tid, os := "2.8.2", bitcoinApp := some s1.val, checkedAt := 1000.0 }
      match SignerFirmware.ofJV rec_.toJV with
      | .error e =>
        log s!"bitcoinApp={repr s1.val} len={s1.val.length} err={e}"
        check false "accepted Bitcoin app version produces SignerFirmware that SignerFirmware.ofJV refuses"
      | .ok again =>
        check (again == rec_) "SignerFirmware JSON round-trip altered Bitcoin app record"
  -- Also exercise `SignerRecord.tampered` JSON bounds & kind containment.
  let ledgerRec : SignerRecord :=
    { id := "s-1", kind := .ledger, name := "Nano X", keys := #["k"], masterFingerprint := some 0x11223344,
      addedAt := 1000.0, tampered := if s1.val.isEmpty then none else some s1.val }
  match SignerRecord.ofJV ledgerRec.toJV with
  | .ok again =>
    check (again == ledgerRec) "SignerRecord tampered round-trip altered record"
    check (s1.val.length ≤ SignerRecord.maximumTamperedLength) "SignerRecord.ofJV accepted overlong tampered reason"
  | .error _ =>
    check (s1.val.length > SignerRecord.maximumTamperedLength)
      "SignerRecord.ofJV rejected valid-length tampered reason on Ledger record"
  if !s1.val.isEmpty then
    let keysTampered : SignerRecord :=
      { id := "s-2", kind := .keys, name := "Bob", keys := #["k"], addedAt := 1000.0, tampered := some s1.val }
    check (!(SignerRecord.ofJV keysTampered.toJV).isOk)
      "SignerRecord.ofJV accepted tampered field on non-Ledger .keys record"

/-- Feed hostile/fuzzed APDU responses into the two-stage `Client.readFirmware` and
`Client.readBitcoinApp` handshakes, then verify accepted readings survive `SignerFirmware`
persistence (`SignerFirmware.toJV` -> `SignerFirmware.ofJV`). -/
endpoint ledger_firmware_handshake (app_payload : Bytes 260) (os_payload : Bytes 260)
    (guided_bolos : Bool) (guided_btc : Bool) := do
  let okSw := ByteArray.mk #[0x90, 0x00]
  let mkLenPref (b : ByteArray) : ByteArray :=
    let cut := b.extract 0 (min b.size 255)
    ByteArray.mk #[cut.size.toUInt8] ++ cut
  let appReply :=
    if guided_bolos then
      ByteArray.mk #[0x01] ++ mkLenPref "BOLOS".toUTF8 ++ mkLenPref app_payload.val ++ okSw
    else if guided_btc then
      ByteArray.mk #[0x01] ++ mkLenPref "Bitcoin".toUTF8 ++ mkLenPref app_payload.val ++ okSw
    else app_payload.val ++ okSw
  let osReply :=
    if guided_bolos then
      u32BE 0x3300_0004 ++ mkLenPref app_payload.val ++ okSw
    else os_payload.val ++ okSw
  let mut anyAccepted := false
  -- Stage 1 + 2: `readFirmware` (0xB0 0x01 then 0xE0 0x01 on home screen).
  match runReplies Client.readFirmware #[appReply, osReply] with
  | .error _ => pure ()
  | .ok (.inApp name ver) =>
    anyAccepted := true
    check (name != Client.homeScreenName) "readFirmware returned inApp for BOLOS"
    use ver
  | .ok (.home fw) =>
    anyAccepted := true
    let v := Firmware.verdict fw
    if v.allowsPairing then
      let rec_ : SignerFirmware := { targetID := fw.targetID, os := fw.os, checkedAt := 1000.0 }
      match SignerFirmware.ofJV rec_.toJV with
      | .error e =>
        log s!"targetID={fw.targetID} os={repr fw.os} len={fw.os.length} verdict={repr v} err={e}"
        check false "readFirmware accepted OS version that SignerFirmware.ofJV refuses"
      | .ok again =>
        check (again == rec_) "SignerFirmware round-trip changed firmware reading"
  -- Stage 2: `readBitcoinApp` (0xB0 0x01 inside Bitcoin app).
  match runReplies Client.readBitcoinApp #[appReply] with
  | .error _ => pure ()
  | .ok app =>
    anyAccepted := true
    check (Firmware.isBitcoinAppName app.name) "readBitcoinApp accepted non-Bitcoin app name"
    let v := Firmware.bitcoinAppVerdict app.version
    if v.allowsBitcoinApp then
      let rec_ : SignerFirmware :=
        { targetID := 0x3300_0004, os := "2.8.2", bitcoinApp := some app.version, checkedAt := 1000.0 }
      match SignerFirmware.ofJV rec_.toJV with
      | .error e =>
        log s!"app={app.name} version={repr app.version} len={app.version.length} err={e}"
        check false "readBitcoinApp accepted version that SignerFirmware.ofJV refuses"
      | .ok again =>
        check (again == rec_) "SignerFirmware round-trip changed Bitcoin app reading"
  require anyAccepted "both firmware handshakes refused"

/-! ### 3. Pre-committed Merkle callback Interpreter jail endpoints -/

/-- Build an `Interpreter` pre-committed to fuzzed preimages (including >255-byte preimages that
trigger `getMoreElements` chunking), committed lists, and committed PSBT maps. -/
endpoint ledger_jail_new (spec : Choices 512) : Stub (New JailState) := do
  let s := spec.source
  let mut interp : Interpreter := {}
  let mut hashes : Array ByteArray := #[]
  let mut roots : Array ByteArray := #[]
  let nPre ← s.range 1 4
  for _ in [0:nPre.toNat] do
    let big ← s.coin 0.4
    let data ← if big then do
        let part ← s.bytes 120
        pure (part ++ part ++ part) -- > 255 bytes to force multi-APDU `getMoreElements` streaming
      else s.bytes 64
    interp := interp.addKnownPreimage data
    hashes := hashes.push (sha256 data)
  let nLists ← s.range 1 2
  for _ in [0:nLists.toNat] do
    let nElems ← s.range 0 12
    let mut elems : Array ByteArray := #[]
    for _ in [0:nElems.toNat] do
      elems := elems.push (← s.bytes 40)
    interp := interp.addKnownList elems
    let leaves := elems.map Merkle.elementHash
    roots := roots.push (Merkle.root leaves)
    for l in leaves do hashes := hashes.push l
  -- Also commit a small key-value mapping.
  let nPairs ← s.range 0 4
  let mut kvs : Array PSBT.KeyValue := #[]
  for _ in [0:nPairs.toNat] do
    let k ← s.bytes 16
    let v ← s.bytes 32
    if !k.isEmpty then kvs := kvs.push { key := k, value := v }
  if !kvs.isEmpty then
    interp := interp.addKnownMapping kvs
    let sorted := Merkle.sortedPairs kvs
    roots := roots.push (Merkle.root (sorted.map (Merkle.elementHash ·.key)))
    roots := roots.push (Merkle.root (sorted.map (Merkle.elementHash ·.value)))
  return ⟨{ interp, committedHashes := hashes, committedRoots := roots }⟩

/-- Issue one client-command callback to the `Interpreter` jail (either structured or raw fuzzed
bytes) and verify all jail + streaming-reconstruction invariants. -/
endpoint ledger_jail_cmd (st : Borrow JailState) (mode : Pick 7) (idx : Between 0 15)
    (leaf_idx : Between 0 20) (bad_size : Between 0 20) (raw : Bytes 128) := do
  let cur := st.val
  let req : ByteArray := match mode.val with
    | 0 => -- GET_PREIMAGE for a committed hash
      let h := cur.committedHashes[idx.val.toNat % max cur.committedHashes.size 1]?.getD (ByteArray.mk (Array.replicate 32 0xAA))
      ByteArray.mk #[Interpreter.getPreimage, 0x00] ++ h
    | 1 => -- GET_PREIMAGE for an UNCOMMITTED hash (must fail!)
      let h := sha256 (ByteArray.mk #[0xDE, 0xAD, idx.val.toNat.toUInt8] ++ raw.val)
      ByteArray.mk #[Interpreter.getPreimage, 0x00] ++ h
    | 2 => -- GET_MERKLE_LEAF_PROOF for a committed root
      let r := cur.committedRoots[idx.val.toNat % max cur.committedRoots.size 1]?.getD Merkle.emptyRoot
      let treeSize := match Interpreter.lookup? cur.interp.trees r with | some ls => ls.size | none => bad_size.val.toNat
      let sz := if bad_size.val == 0 then treeSize else bad_size.val.toNat
      ByteArray.mk #[Interpreter.getMerkleLeafProof] ++ r ++ compactSize sz.toUInt64 ++ compactSize leaf_idx.val.toNat.toUInt64
    | 3 => -- GET_MERKLE_LEAF_PROOF for an UNCOMMITTED root (must fail!)
      let r := sha256 (ByteArray.mk #[0xBE, 0xEF, idx.val.toNat.toUInt8] ++ raw.val)
      ByteArray.mk #[Interpreter.getMerkleLeafProof] ++ r ++ compactSize 2 ++ compactSize 0
    | 4 => -- GET_MERKLE_LEAF_INDEX for a committed or uncommitted root
      let r := cur.committedRoots[idx.val.toNat % max cur.committedRoots.size 1]?.getD Merkle.emptyRoot
      let leaf := cur.committedHashes[leaf_idx.val.toNat % max cur.committedHashes.size 1]?.getD (ByteArray.mk (Array.replicate 32 0))
      ByteArray.mk #[Interpreter.getMerkleLeafIndex] ++ r ++ leaf
    | 5 => -- GET_MORE_ELEMENTS
      ByteArray.mk #[Interpreter.getMoreElements]
    | _ => -- Raw fuzzed command (including YIELD, malformed lengths, trailing bytes, unknown opcodes)
      raw.val
  let code := req[0]?.getD 0
  match cur.interp.execute req with
  | .error e =>
    -- Committed preimage with empty queue MUST succeed.
    if mode.val == 0 && cur.interp.queue.isEmpty && !cur.committedHashes.isEmpty then
      check false s!"Interpreter refused committed preimage with empty queue: {ledgerErrName e}"
    bail (ledgerErrName e)
  | .ok (next, reply) =>
    -- Every callback reply MUST fit one 255-byte APDU and serialize cleanly.
    check (reply.size ≤ Interpreter.maximumResponse)
      s!"Interpreter reply ({reply.size} bytes) exceeded 255-byte APDU limit"
    check (APDU.continueInterrupted reply).serialized.isOk
      "APDU.continueInterrupted refused Interpreter's own reply"
    -- Uncommitted hash / root MUST NEVER be served!
    if mode.val == 1 then
      let h := req.extract 2 34
      check (cur.committedHashes.contains h)
        "Interpreter served a preimage that was NEVER committed"
    if mode.val == 3 then
      let r := req.extract 1 33
      check (cur.committedRoots.contains r)
        "Interpreter served a Merkle proof for a tree that was NEVER committed"
    -- Verify GET_PREIMAGE response header + full queue drain matches exact committed SHA-256!
    if code == Interpreter.getPreimage && req.size == 34 then
      let wantHash := req.extract 2 34
      let mut drained := next
      match (do let total ← Reader.compact; let n ← Reader.u8; return (total, ← Reader.bytes n.toNat)).run reply with
      | .error _ => check false "GET_PREIMAGE response did not parse"
      | .ok ((total, first), _) =>
        let mut buf := first
        for _ in [0:100] do
          if drained.queue.isEmpty then break
          match drained.execute (ByteArray.mk #[Interpreter.getMoreElements]) with
          | .error e => check false s!"GET_MORE_ELEMENTS failed while draining preimage: {ledgerErrName e}"
          | .ok (d', chunkReply) =>
            check (chunkReply.size ≤ Interpreter.maximumResponse && chunkReply.size ≥ 2)
              "GET_MORE_ELEMENTS chunk reply malformed"
            let cnt := chunkReply[0]!.toNat
            let elemLen := chunkReply[1]!.toNat
            check (cnt > 0 && elemLen == 1 && chunkReply.size == 2 + cnt)
              "GET_MORE_ELEMENTS preimage chunk length mismatch"
            buf := buf ++ chunkReply.extract 2 chunkReply.size
            drained := d'
        check (buf.size == total.toNat && sha256 buf == wantHash)
          "drained GET_PREIMAGE bytes did not hash to requested commitment"
    -- Verify GET_MERKLE_LEAF_PROOF response + queue drain recomputes the committed root!
    if code == Interpreter.getMerkleLeafProof && req.size ≥ 35 then
      let wantRoot := req.extract 1 33
      match (do let sz ← Reader.compact; let ix ← Reader.compact; return (sz, ix)).run (req.extract 33 req.size) with
      | .ok ((sz, ix), _) =>
        let mut drained := next
        match (do
          let leaf ← Reader.bytes 32
          let plen ← Reader.u8
          let sent ← Reader.u8
          let mut pf := #[]
          for _ in [0:sent.toNat] do pf := pf.push (← Reader.bytes 32)
          return (leaf, plen.toNat, pf)).run reply with
        | .error _ => check false "GET_MERKLE_LEAF_PROOF response did not parse"
        | .ok ((leaf, plen, firstPf), _) =>
          let mut pf := firstPf
          for _ in [0:20] do
            if drained.queue.isEmpty then break
            match drained.execute (ByteArray.mk #[Interpreter.getMoreElements]) with
            | .error e => check false s!"GET_MORE_ELEMENTS failed while draining proof: {ledgerErrName e}"
            | .ok (d', chunkReply) =>
              check (chunkReply.size ≤ Interpreter.maximumResponse && chunkReply.size ≥ 2)
                "GET_MORE_ELEMENTS proof chunk malformed"
              let cnt := chunkReply[0]!.toNat
              let elemLen := chunkReply[1]!.toNat
              check (cnt > 0 && elemLen == 32 && chunkReply.size == 2 + cnt * 32)
                "GET_MORE_ELEMENTS proof chunk length mismatch"
              for j in [0:cnt] do pf := pf.push (chunkReply.extract (2 + 32 * j) (2 + 32 * (j + 1)))
              drained := d'
          check (pf.size == plen && Simulator.rootOf leaf ix.toNat sz.toNat pf.toList.reverse == some wantRoot)
            "drained Merkle leaf proof did not recompute committed root"
      | .error _ => pure ()
    -- Verify GET_MERKLE_LEAF_INDEX consistency.
    if code == Interpreter.getMerkleLeafIndex && req.size == 65 then
      let wantRoot := req.extract 1 33
      let wantLeaf := req.extract 33 65
      check (cur.committedRoots.contains wantRoot) "leafIndex succeeded for uncommitted root"
      if reply[0]? == some 1 then
        match Reader.compact.run (reply.extract 1 reply.size) with
        | .ok (foundIdx, _) =>
          let some leaves := Interpreter.lookup? cur.interp.trees wantRoot
            | check false "leafIndex succeeded without tree"
          check (leaves[foundIdx.toNat]? == some wantLeaf)
            "GET_MERKLE_LEAF_INDEX returned wrong index for leaf"
        | .error _ => check false "GET_MERKLE_LEAF_INDEX response did not parse"
    -- Advance jail state (so multi-step interactions like getPreimage -> getMoreElements -> getPreimage are explored).
    st.set { cur with interp := next }

/-! ### 4. BIP 388 WalletPolicy + Ledger.Multisig + Simulator + Hostile Device endpoints -/

/-- Exercise `WalletPolicy.ofAccount` on any Taproot account with a fuzzed policy name, checking
policy bounds, serialization, and Simulator descriptor-expansion address agreement. -/
endpoint ledger_policy_check (account : Borrow TaprootVault) (name : Str 80) := do
  let .taproot a := account.val.v.account | bail "not taproot"
  match WalletPolicy.ofAccount name.val a with
  | .error e => bail (ledgerErrName e)
  | .ok p =>
    check (WalletPolicy.isValidName p.name) "WalletPolicy accepted invalid name"
    check (p.template.utf8ByteSize ≤ WalletPolicy.maximumTemplateLength)
      "WalletPolicy template exceeded 512-byte Ledger limit"
    check (!p.keys.isEmpty && p.keys.size ≤ WalletPolicy.maximumKeys)
      "WalletPolicy key count outside [1, 15]"
    check (p.id == sha256 p.serialized) "WalletPolicy.id != sha256 serialized"
    -- Simulator's template expansion MUST parse and derive the exact same addresses as MultisigAccount!
    let simPol : Simulator.Policy := { name := p.name, template := p.template, keys := p.keys }
    match Descriptor.parse simPol.descriptorText with
    | .error e =>
      log s!"template={p.template}\nexpanded={simPol.descriptorText}"
      check false s!"WalletPolicy expanded descriptor does not parse: {e.name}"
    | .ok d =>
      for choice in [0, 1] do
        let expected := (a.address 0 choice).toOption
        let got := (d.derived 0 a.network).toOption.bind (·[choice]?) |>.map (·.address)
        check (expected == got && expected.isSome)
          "WalletPolicy expanded descriptor derives a different address than MultisigAccount"

/-- Create a Taproot (ordinary, timelocked, or nested) account with a Ledger signer, register it
on `Simulator`, and check `MultisigAccountRecord.checkLedgerRegistration` + JSON round-trip. -/
endpoint ledger_session_new (kind : Pick 4) (threshold_pick : Between 0 2) (blocks : Between 1 65535)
    (policy_name : Str 68) : Stub (New LedgerSession) := do
  let pname := if WalletPolicy.isValidName policy_name.val then policy_name.val else "Winnow Ledger"
  let ledgerMaster ← TestKit.master (n := IO) 0xB2
  let phone0 ← TestKit.master (n := IO) 0xA1
  let phone1 ← TestKit.master (n := IO) 0xC3
  let phone2 ← TestKit.master (n := IO) 0xD4
  let sim0 := Simulator.new ledgerMaster .signet
  let ((ledgerKey, fp), sim1) ← match runSim (Multisig.signerExpression .signet) sim0 with
    | .ok r => pure r
    | .error e => check false s!"Simulator signerExpression failed: {ledgerErrName e}"; bail "unreachable"
  let phone3 ← TestKit.master (n := IO) 0xD5
  let k0 ← cachedKeyExpression 0xA1
  let k1 ← cachedKeyExpression 0xC3
  let k2 ← cachedKeyExpression 0xD4
  let k3 ← cachedKeyExpression 0xD5
  let descRes : MAM Descriptor := match kind.val with
    | 0 => MultisigAccount.makeDescriptor 2 #[k0, ledgerKey] none .signet
    | 1 =>
      let t : Int := 1 + (threshold_pick.val.toNat % 3)
      let rt : Int := 1 + (threshold_pick.val.toNat % 2)
      MultisigAccount.makeDescriptor t #[k0, ledgerKey, k1] (some (.fewerSigners rt blocks.val.toNat.toUInt32)) .signet
    | 2 => -- Nested Member.all: (phone0 + Ledger), phone1, phone2
      let members := #[#[k0, ledgerKey], #[k1], #[k2]].map MultisigAccount.Member.all
      MultisigAccount.makeNestedDescriptor members 2 none .signet
    | _ => -- Nested threshold member: (2-of-3 with Ledger), phone1, phone2
      let members : Array MultisigAccount.Member :=
        #[{ keys := #[k0, ledgerKey, k1], threshold := 2 }, .all #[k2], .all #[k3]]
      MultisigAccount.makeNestedDescriptor members 2 none .signet
  let desc ← match descRes with
    | .ok d => pure d
    | .error e => bail e.name
  let account ← match MultisigAccount.make desc .signet with
    | .ok a => pure a
    | .error e => check false s!"Ledger account descriptor refused by MultisigAccount.make: {e.name}"; bail "unreachable"
  check (Multisig.hasLedgerSigner account fp && Multisig.namesALedgerKey account)
    "Ledger account missing expected Ledger signer detection"
  let (reg, sim2) ← match runSim (Multisig.register account pname fp) sim1 with
    | .ok r => pure r
    | .error e => bail (ledgerErrName e)
  -- Stored MultisigAccountRecord registration validation + JSON round-trip.
  let record : MultisigAccountRecord :=
    { id := account.id, name := pname, descriptor := account.descriptor.serialized,
      createdAtHeight := 100, ledger := some reg }
  match record.checkLedgerRegistration account with
  | .error e => check false s!"checkLedgerRegistration rejected freshly registered policy: {e.name}"
  | .ok () => pure ()
  match MultisigAccountRecord.ofJV record.toJV with
  | .error e => check false s!"MultisigAccountRecord with Ledger registration failed JSON round-trip: {e}"
  | .ok again => check (again == record) "MultisigAccountRecord JSON round-trip altered Ledger registration"
  let pMasters := if kind.val == 3 then #[phone0, phone1, phone2, phone3] else #[phone0, phone1, phone2]
  return ⟨{ account, sim := sim2, registration := reg, phoneMasters := pMasters, ledgerMaster, policyName := pname }⟩

/-- Ask the registered Ledger to display an address at `(choice, index)` and verify agreement with
the phone's own derivation. -/
endpoint ledger_display_address (sess : Borrow LedgerSession) (choice : Pick 2) (index : Between 0 25) := do
  let s := sess.val
  let expected ← match s.account.address index.val.toNat.toUInt32 choice.val with
    | .ok addr => pure addr
    | .error e => check false s!"account.address failed: {e.name}"; bail "unreachable"
  match runSim (Multisig.displayAddress s.account s.registration choice.val index.val.toNat.toUInt32) s.sim with
  | .error e => check false s!"Simulator displayAddress failed on registered account: {ledgerErrName e}"
  | .ok (shown, sim') =>
    check (shown == expected) "Ledger displayAddress disagreed with account.address"
    sess.set { s with sim := sim' }

/-- Fund a Ledger account, create a spend PSBT, have the Ledger sign via `Multisig.sign` over
`Simulator`, optionally combine with phone co-signers, and verify finalized transactions against
independent BIP341/342 consensus rules. -/
endpoint ledger_sign_and_finalize (sess : Borrow LedgerSession) (percent : Between 1 95)
    (fee_rate : Between 1 100) (ahead : Between 0 70000) (use_recovery : Bool) (co_signers : Flags 4) := do
  let s := sess.val
  let script ← match s.account.scriptPubKey 0 0 with
    | .ok sc => pure sc
    | .error e => bail e.name
  let coin : WalletUTXO :=
    { txid := ByteArray.mk (Array.replicate 32 0x61), vout := 0, amount := 200_000,
      scriptPubKey := script, chain := .receive, index := 0, height := 100 }
  let tip : UInt32 := 100 + ahead.val.toNat.toUInt32
  let amt : Int64 := (200_000 * percent.val.toNat / 100).toInt64
  let path : MultisigAccount.SpendPath :=
    if use_recovery && !s.account.recoveryPaths.isEmpty then .recovery 0 else .signers 0
  let psbt ← match s.account.createSpend #[coin] #[{ amount := amt, scriptPubKey := TestKit.destination }] 0 fee_rate.val.toNat.toFloat tip path with
    | .ok p => pure p
    | .error e => bail e.name
  let owned : Array MultisigAccount.OutputCoordinate := #[{ choice := 1, index := 0 }]
  let (signedRes, sim') ← match runSim (Multisig.sign psbt s.account s.registration) s.sim with
    | .ok r => pure r
    | .error e => check false s!"Ledger Simulator sign failed on valid PSBT: {ledgerErrName e}"; bail "unreachable"
  sess.set { s with sim := sim' }
  let (signedPsbt, added) ← match signedRes with
    | .ok r => pure r
    | .error (.ledger e) => check false s!"Ledger applySignatures failed: {ledgerErrName e}"; bail "unreachable"
    | .error (.psbt e) => check false s!"Ledger sign PSBT error: {e.name}"; bail "unreachable"
    | .error (.signing e) => check false s!"Ledger sign role error: {e.name}"; bail "unreachable"
  check (added > 0) "Ledger sign succeeded with added == 0"
  let origTx ← match psbt.unsignedTransaction with | .ok t => pure t | .error e => bail e.name
  let afterTx ← match signedPsbt.unsignedTransaction with
    | .ok t => pure t
    | .error e => check false s!"Ledger signed PSBT lost unsignedTransaction: {e.name}"; bail "unreachable"
  check (origTx.txid == afterTx.txid) "Ledger signing altered unsigned transaction txid"
  -- Optionally add phone co-signers and finalize.
  let mut curPsbt := signedPsbt
  for h : i in [0:s.phoneMasters.size] do
    if (co_signers.val &&& ((1 : UInt64) <<< i.toUInt64)) != 0 then
      if let .ok next := s.account.sign curPsbt s.phoneMasters[i] #[coin] owned tip TestKit.aux0 then
        curPsbt := next
  let vault : TestKit.Stitch.Vault :=
    { account := .taproot s.account, masters := s.phoneMasters ++ #[s.ledgerMaster] }
  let spend : TestKit.Stitch.Spend :=
    { vault, coins := #[coin], fundings := #[], psbt := curPsbt, tip, owned, tampered := false }
  -- Run review + finalize through `TestKit.Stitch` (checks BIP341/342 + 1-bit flip negative check!).
  runCM (TestKit.Stitch.review spend)
  match s.account.finalizeSpend curPsbt #[coin] owned tip with
  | .error _ => pure ()
  | .ok (_, tx) =>
    runCM do
      TestKit.Stitch.verified spend tx
      if let .ok _ ← liftM (m := IO) (ExceptT.run (TestKit.Stitch.verified spend (TestKit.Stitch.withAChangedSignature tx))) then
        TestKit.Stitch.broken "Ledger finalized transaction verified with a flipped signature bit"

/-- Hostile MITM Ledger device: intercepts `Simulator` exchanges during `register`, `displayAddress`,
`sign`, `signerExpression` (including leaked `xprv` vs wrong-network `xpub`), or `readFirmware`
(including conflicting `BOLOS` vs `osVersion` strings), and verifies both fail-closed security
invariants and `LedgerError.integrityFault?` classification soundness. -/
endpoint ledger_hostile_device (sess : Borrow LedgerSession) (op : Pick 5) (attack : Pick 7)
    (target_round : Between 0 40) (byte_idx : Between 0 255) (bit : Between 0 7) (inject : Bytes 128) := do
  let s := sess.val
  let targetR := target_round.val.toNat
  let bIdx := byte_idx.val.toNat
  let bMask : UInt8 := (1 : UInt8) <<< bit.val.toNat.toUInt8
  let checkFaultClassifier (e : LedgerError) : Stub Unit := do
    match e with
    | .transport _ | .deviceLocked | .appNotOpen | .rejectedOnDevice | .status _ =>
      check e.integrityFault?.isNone "operational/transport LedgerError misclassified as integrity fault"
    | .protocolViolation reason =>
      if reason != "a command longer than one APDU" then
        check e.integrityFault?.isSome "device protocolViolation was not classified as integrity fault"
    | .mismatch reason =>
      let isActive :=
        reason == "the Ledger gave two different firmware versions"
        || reason == "the registered policy is not the one this phone sent"
        || reason == "the Ledger derives a different first address"
        || reason == "the Ledger shows a different address"
        || reason == "a Ledger signature does not verify"
      check (e.integrityFault?.isSome == isActive)
        s!"mismatch integrityFault? classification disagreed for: {reason}"
  let hostileExchange : ByteArray → StateT (Simulator × Nat) (Except LedgerError) ByteArray := fun apdu => do
    let (sim, round) ← get
    let (sim', reply) := sim.exchange apdu
    set (sim', round + 1)
    if round != targetR then return reply
    match attack.val with
    | 0 => -- Flip one bit in reply payload (or signature)
      if reply.isEmpty then return reply
      let at_ := bIdx % reply.size
      return reply.set! at_ (reply[at_]! ^^^ bMask)
    | 1 => -- Truncate reply
      return reply.extract 0 (bIdx % max reply.size 1)
    | 2 => -- Append arbitrary bytes before status word
      if reply.size < 2 then return inject.val
      return reply.extract 0 (reply.size - 2) ++ inject.val ++ reply.extract (reply.size - 2) reply.size
    | 3 => -- Inject arbitrary 0xE000 client callback command
      return inject.val ++ ByteArray.mk #[0xE0, 0x00]
    | 4 => -- Inject arbitrary 0x10 yield command with fuzzed signature payload
      return ByteArray.mk #[0x10] ++ inject.val ++ ByteArray.mk #[0xE0, 0x00]
    | 5 => -- Return arbitrary status word (including 0x6985 / 0x5515 / 0x6E00)
      let sw0 := inject.val[0]?.getD 0x69
      let sw1 := inject.val[1]?.getD 0x85
      return ByteArray.mk #[sw0, sw1]
    | _ => -- Replace entire reply with raw fuzzed bytes
      return inject.val
  let runHostile {α} (p : Ledger.Program α) (sim0 : Simulator := s.sim) : Except LedgerError α :=
    ((p.run hostileExchange).run (sim0, 0)).map (·.1)
  match op.val with
  | 0 => -- Hostile `register`
    let pol ← match WalletPolicy.ofAccount s.policyName s.account with | .ok p => pure p | .error e => bail (ledgerErrName e)
    let expectedAddr ← match s.account.address 0 0 with | .ok a => pure a | .error e => bail e.name
    match runHostile (Multisig.register s.account s.policyName s.registration.masterFingerprint) with
    | .error e =>
      checkFaultClassifier e
      bail (ledgerErrName e)
    | .ok reg =>
      check (reg.policyID == pol.id) "hostile register accepted mismatched policyID"
      check (reg.hmac.size == 32) "hostile register accepted non-32-byte HMAC"
      use expectedAddr
  | 1 => -- Hostile `displayAddress`
    let expectedAddr ← match s.account.address 0 0 with | .ok a => pure a | .error e => bail e.name
    match runHostile (Multisig.displayAddress s.account s.registration 0 0) with
    | .error e =>
      checkFaultClassifier e
      bail (ledgerErrName e)
    | .ok shown =>
      check (shown == expectedAddr) "hostile displayAddress accepted wrong address"
  | 2 => -- Hostile `sign`
    let script ← match s.account.scriptPubKey 0 0 with | .ok sc => pure sc | .error e => bail e.name
    let coin : WalletUTXO :=
      { txid := ByteArray.mk (Array.replicate 32 0x72), vout := 0, amount := 150_000,
        scriptPubKey := script, chain := .receive, index := 0, height := 100 }
    let psbt ← match s.account.createSpend #[coin] #[{ amount := 80_000, scriptPubKey := TestKit.destination }] 0 2.0 101 .signers with
      | .ok p => pure p
      | .error e => bail e.name
    let origTx ← match psbt.unsignedTransaction with | .ok t => pure t | .error e => bail e.name
    match runHostile (Multisig.sign psbt s.account s.registration) with
    | .error e =>
      checkFaultClassifier e
      bail (ledgerErrName e)
    | .ok (.error (.ledger e)) =>
      checkFaultClassifier e
      bail (ledgerErrName e)
    | .ok (.error (.psbt e)) => bail e.name
    | .ok (.error (.signing e)) => bail e.name
    | .ok (.ok (signed, added)) =>
      check (added > 0) "hostile sign succeeded with added == 0"
      let afterTx ← match signed.unsignedTransaction with
        | .ok t => pure t
        | .error e => check false s!"hostile sign corrupted unsignedTransaction: {e.name}"; bail "unreachable"
      check (afterTx.txid == origTx.txid) "hostile sign altered transaction txid"
      let spent ← match signed.spentOutputs with
        | .ok sp => pure sp
        | .error e => check false s!"hostile sign broke spentOutputs: {e.name}"; bail "unreachable"
      -- Every tapScriptSignature on the signed PSBT MUST cryptographically verify!
      for h : k in [0:signed.inputs.size] do
        for (sigId, _) in signed.inputs[k].tapScriptSignatures do
          match signed.verifiedScriptPathSigners k sigId.leafHash afterTx spent with
          | .error e => check false s!"hostile sign left unverifiable leaf: {e.name}"
          | .ok verifiedKeys =>
            check (verifiedKeys.contains sigId.publicKey)
              "hostile sign accepted an unverified Taproot script-path signature"
  | 3 => -- Hostile `signerExpression`: leaked xprv MUST be integrityFault, wrong-network xpub MUST NOT
    let okSw := ByteArray.mk #[0x90, 0x00]
    let fpReply := u32BE s.ledgerMaster.fingerprint ++ okSw
    let path := Multisig.keyPath .signet
    let derived := path.foldl (fun k step => (k.child step).toOption.getD k) s.ledgerMaster
    if attack.val == 0 then
      -- Inject serialized extended private key (`tprv...`): must trigger protocolViolation + integrityFault
      let tprvReply := (derived.serialized .testnet).toUTF8 ++ okSw
      match runReplies (Multisig.signerExpression .signet) #[fpReply, tprvReply] with
      | .ok _ => check false "signerExpression accepted a private key (tprv)"
      | .error e =>
        checkFaultClassifier e
        check e.integrityFault?.isSome "leaked private key (tprv) was not flagged as an integrity fault"
    else if attack.val == 1 then
      -- Inject wrong-network `xpub...` on signet: must be operational mismatch, NOT integrityFault
      let xpubReply := (derived.neutered.serialized .mainnet).toUTF8 ++ okSw
      match runReplies (Multisig.signerExpression .signet) #[fpReply, xpubReply] with
      | .ok _ => check false "signerExpression accepted mainnet xpub on signet"
      | .error e =>
        checkFaultClassifier e
        check e.integrityFault?.isNone "wrong-network xpub was falsely flagged as an integrity fault"
    else
      match runHostile (Multisig.signerExpression .signet) with
      | .error e =>
        checkFaultClassifier e
        bail (ledgerErrName e)
      | .ok (expr, fp) =>
        check (!expr.isEmpty && fp == s.ledgerMaster.fingerprint)
          "hostile signerExpression returned unexpected fingerprint"
  | _ => -- Hostile `readFirmware` on home screen (including conflicting BOLOS vs osVersion strings)
    let homeSim := s.sim.atHome (opens := false)
    match runHostile Client.readFirmware homeSim with
    | .error e =>
      checkFaultClassifier e
      bail (ledgerErrName e)
    | .ok (.home fw) =>
      if (Firmware.verdict fw).allowsPairing then
        let rec_ : SignerFirmware := { targetID := fw.targetID, os := fw.os, checkedAt := 1000.0 }
        check (SignerFirmware.ofJV rec_.toJV).isOk
          "hostile readFirmware passed allowsPairing with unpersistable SignerFirmware"
    | .ok (.inApp _ _) => pure ()

/-- Verify `Multisig.singleDeviceSpend?` is sound and complete across flat, timelocked recovery,
and nested Taproot `MultisigAccount` topologies against actual Taproot leaf thresholds & signing. -/
endpoint ledger_single_device_spend (topology : Pick 6) (threshold_pick : Between 1 3)
    (rec_mode : Pick 3) (rec_thresh : Between 1 2) (rec_blocks : Between 1 65535) := do
  let ledgerMaster ← TestKit.master (n := IO) 0xB2
  let fp := ledgerMaster.fingerprint
  let sim0 := Simulator.new ledgerMaster .signet
  let ((ledgerKey, _), _) ← match runSim (Multisig.signerExpression .signet) sim0 with
    | .ok r => pure r
    | .error e => check false s!"Simulator signerExpression failed: {ledgerErrName e}"; bail "unreachable"
  let k0 ← cachedKeyExpression 0xA1
  let k1 ← cachedKeyExpression 0xC3
  let k2 ← cachedKeyExpression 0xD4
  let k3 ← cachedKeyExpression 0xD5
  let blocks := rec_blocks.val.toNat.toUInt32
  let t : Int := threshold_pick.val.toNat
  let rt : Int := rec_thresh.val.toNat
  let recPlan : Option MultisigAccount.RecoveryPlan := match rec_mode.val with
    | 0 => none
    | 1 => some (.fewerSigners rt blocks)
    | _ => some (.separateKeys 1 #[k3] blocks)
  let descRes : MAM Descriptor := match topology.val with
    | 0 => MultisigAccount.makeDescriptor (min t 2) #[k0, ledgerKey] recPlan .signet
    | 1 => MultisigAccount.makeDescriptor t #[k0, ledgerKey, k1] recPlan .signet
    | 2 => MultisigAccount.makeNestedDescriptor
        #[.all #[k0, ledgerKey], .all #[k1], .all #[k2]] (min t 3) recPlan .signet
    | 3 => MultisigAccount.makeNestedDescriptor
        #[.all #[k0, k1], .all #[ledgerKey], .all #[k2]] (min t 3) recPlan .signet
    | 4 => MultisigAccount.makeNestedDescriptor
        #[{ keys := #[k0, ledgerKey, k1], threshold := 2 }, .all #[k2]] (min t 2) recPlan .signet
    | _ => MultisigAccount.makeNestedDescriptor
        #[.all #[k0, ledgerKey], .all #[k1, k2]] (min t 2) recPlan .signet
  let desc ← match descRes with
    | .ok d => pure d
    | .error e => bail e.name
  let account ← match MultisigAccount.make desc .signet with
    | .ok a => pure a
    | .error e => check false s!"makeDescriptor accepted descriptor refused by make: {e.name}"; bail "unreachable"
  let alone := Multisig.singleDeviceSpend? account fp
  -- Independent ground-truth oracle over every leaf script in the Taproot tree.
  let leafAlone (keys : Array Descriptor.SingleKey) (thresh : Int) : Bool :=
    let count : Int := Int.ofNat (keys.foldl (fun n k => if k.origin.any (·.fingerprint == fp) then n + 1 else n) 0)
    thresh ≤ count
  let expectedImmediate := account.signersLeaves.any (fun l => leafAlone l.keys l.threshold)
  let expectedRec := (account.recoveryLeaves.find? (fun r => leafAlone r.keys r.threshold)).map (·.blocks)
  let expected : Option (Option UInt32) :=
    if expectedImmediate then some none else expectedRec.map some
  check (alone == expected)
    s!"singleDeviceSpend? disagreed with Taproot leaf oracle: got {repr alone}, expected {repr expected}"
  -- Semantic signing oracle: when `alone == none`, signing solely with `ledgerMaster` MUST NEVER finalize!
  if alone.isNone then
    let script ← match account.scriptPubKey 0 0 with | .ok sc => pure sc | .error e => bail e.name
    let coin : WalletUTXO :=
      { txid := ByteArray.mk (Array.replicate 32 0x73), vout := 0, amount := 120_000,
        scriptPubKey := script, chain := .receive, index := 0, height := 100 }
    let tip : UInt32 := 100 + blocks + 1
    let owned : Array MultisigAccount.OutputCoordinate := #[{ choice := 1, index := 0 }]
    for path in account.signersPaths ++ account.recoveryPaths do
      if let .ok psbt := account.createSpend #[coin] #[{ amount := 60_000, scriptPubKey := TestKit.destination }] 0 2.0 tip path then
        if let .ok signed := account.sign psbt ledgerMaster #[coin] owned tip TestKit.aux0 then
          check (!(account.finalizeSpend signed #[coin] owned tip).isOk)
            "Ledger alone finalized a spend on an account where singleDeviceSpend? returned none"
