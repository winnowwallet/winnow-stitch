# What the fuzzer found

Three rounds are recorded here (plus the 2026-12-26/27 stock-Lean `v4.35.0` native `arm64` reruns below):

- **2026-12-26 (post-fix verification):** `winnow-lean` branch `ledger-integrity-hardening` (`61073d1`, fixing Findings #7 and #8 plus adding `LedgerError.integrityFault?`, persistent `SignerRecord.tampered` quarantine, and `Multisig.singleDeviceSpend?`), verified across 14 of the 105 native `--lang lean` endpoints (9 protocol + 5 signing/MITM stubs; `0` crashes across 77,236 programs / 592,420 calls).
- **2026-12-25 (`v0.9.46` discovery round):** native `STITCH++ --lang lean` (104 endpoints, 14 object types, 31 datatypes) on `winnow-lean v0.9.46` (`b1e42535decd`, toolchain `leanplusplus/lean4:v4.38.0-lnpp.3`), adding full stateful harnesses for `Winnow.Ledger` (9 modules, 1,724 LOC), static nested quorums (`Members` / `makeNestedDescriptor` / `members` / `recoveryMemberCount` / `policySummary`), pure-xpub SegWit v0 accounts (`wsh_xpub_account`), and `Wallet.open` (`wallet_reopen`).
- **2026-11-27 (historical):** legacy `stitch-fuzz==0.2.0` C++ bridge on `winnow-lean` commits `8218927` / `15725bb`.

Every finding was re-run outside the fuzzer against `winnow-lean`'s own code.

| # | Finding | Surface | Status (`v0.9.46` → `61073d1`) |
|---|---|---|---|
| 1 | After a block with an overpaying spend of its coins, the wallet cannot open the state it wrote | `Wallet.recordConfirmedHistory` / `WalletState.ofJV` | fixed (`anOverpayingSpendLeavesAReadableState`) |
| 2 | A pending send whose coin a reorganisation took away still counts its change | `Wallet.rewindCoins` / `Wallet.rollBack` | fixed (`aPendingSendOfAFallenCoin`) |
| 3 | A spend that a reorganisation put back in the mempool and another spend then beat is still counted | `Wallet.reconcilePendingConflicts` | fixed in `8218927` (`aReorgedSendThatLoses`) |
| 4 | A Taproot account without a recovery leaf reviews a PSBT that has no transaction | `MultisigAccount.spendPath` / `reviewSpend` | fixed (`reviewRefusals`) |
| 5 | A payment to the wallet's own address is counted one way before its first block and another after a reorganisation | `Wallet.commit` vs. `Wallet.rewindCoins` | **open** (re-verified on `v0.9.46`) |
| 6 | A `version` message whose user agent is not UTF-8 expands past the 256-byte cap via `U+FFFD` replacement | `VersionMessage.decode` / `serialized` | **open** (re-verified on `v0.9.46`; `IO/Census.lean:128` trace resolved) |
| 7 | Ledger firmware / Bitcoin app version strings > 32 ASCII bytes pass pairing checks and `SignerFirmware.toJV` but fail `SignerFirmware.ofJV` on reload | `Client.readFirmware` / `readBitcoinApp` / `Firmware` vs. `SignerFirmware.ofJV` | **fixed in `61073d1`** (found on `v0.9.46`) |
| 8 | Ledger BLE `Reassembler.receive` accepts 3-byte zero-payload continuation frames, enabling `UInt16` sequence wraparound that overwrites `expected` while keeping stale `buffer` bytes | `BluetoothFraming.Reassembler.receive` | **fixed in `61073d1`** (found on `v0.9.46`) |

---

## Findings 1–4 (2026-11-27, fixed in `winnow-lean`)

Historical line numbers refer to `8218927`:

1. **The wallet cannot open the state it wrote** (`Wallet.recordConfirmedHistory`, `Wallet.lean:634`, vs. `WalletState.ofJV`, `Types.lean:640`): a transaction whose inputs are all the wallet's and whose fee rate exceeds 10,000 sat/vB left a state file `Wallet.open` rejected as `dataCorrupted`. Fixed so rates the stored state refuses are not recorded.
2. **A pending send whose coin a reorganisation took away still counts its change** (`Wallet.rewindCoins`, `Wallet.lean:1263`): a coin at height 0 was kept even after its parent fell out in a reorg, reporting 599,692 sats instead of 0. Fixed in `Wallet.rollBack`.
3. **A spend that a reorganisation put back and another spend then beat is still counted** (`Wallet.reconcilePendingConflicts`, `Wallet.lean:520`): fixed in `8218927`.
4. **A Taproot account without a recovery leaf reviews a PSBT that has no transaction** (`MultisigAccount.spendPath`, `SpendReview.lean:930`, `reviewSpend`, `:1030`): PSBTs carrying BIP370 required locktime (`0x11`, `0x12`) were accepted by Taproot review without a recovery leaf, though signing refused. Fixed to require `PSBT.unsignedTransaction` outright.

---

## 5. A payment to the wallet's own address is counted two ways while pending (open)

- **Where:** `Wallet.commit` (`Lean/Winnow/Wallet/Wallet.lean:1058` on `v0.9.46`; `:1053` on `8218927`) records only `prepared.change`; `Wallet.rewindCoins` (`:1268` on `v0.9.46`; `:1263` on `8218927`) keeps every output of a `standing` transaction at height 0.
- **Found by:** `wallet_send` (before the model adopted `commit`'s rule).
- **Run it:** from `winnow-lean/Lean/`, `lake env lean --run <this repository>/findings/send-to-self-while-pending.lean`.
- **Verified on `v0.9.46` (`b1e4253`):**

```
paid 1,000,000: balance 1000000
sends 400,000 to its own address, fee 308; pending: balance 599692
a block has the send: balance 999692
a reorganisation takes that block away; pending again: balance 999692
```

The same pending transaction is counted as `599,692` before confirmation and `999,692` after a reorg takes its block away.

---

## 6. A `version` message's user agent expands past its 256-byte cap (open)

- **Where:** `VersionMessage.decode` (`Lean/Winnow/Net/Messages.lean:39`) reads at most 256 bytes via `ByteReader.readVarString`, which replaces each invalid UTF-8 byte with 3-byte `U+FFFD`; `VersionMessage.serialized` (`Messages.lean:28`) writes the expanded text back.
- **Found by:** `messages` target (`probe:c1`, `main:c1` on `8218927`: 8 occurrences).
- **Run it:** copy `findings/messages-version-user-agent.bin` (172 bytes) into `Lean/Vectors/fuzz/messages/` and run `.lake/build/bin/fuzz --target messages --iterations 1` from `Lean/`.
- **Verified on `v0.9.46` (`b1e4253`):** 86 non-UTF-8 bytes decode into 86 characters / **258 UTF-8 bytes** (`U+FFFD` × 86); re-serializing produces 346 bytes, and re-decoding fails with `WireError.malformed "var data length 258 exceeds 256"`.
- **End-to-end taint trace (`IO/Census.lean:128` question resolved):**
  - `Winnow/Net/Messages.lean:39` → `Winnow/IO/Transport.lean:466` (`st.peerUserAgent := v.userAgent`).
  - `peerUserAgent` flows only to:
    1. `LeanApp/WinnowApp/Real/Peers.lean:89` (`connectedPeers`), rendered in `Settings.lean:193` and `Home.lean:344`.
    2. `LeanApp/WinnowApp/Real/Stack.lean:313` (`journalPeerStatusIfChanged`), appended to the comma-delimited `peers.status` diagnostic journal without sanitizing commas, control characters, or length.
  - **Does not reach `Winnow/IO/Census.lean:128`:** `CensusCatalog` is strictly read-only, loaded from the build-time bundled `peers.json` (`CensusCatalog.bundled`, checked at build time by `census-check`). Live peer handshakes never write to `CensusCatalog` or `PersistedPeers`.

---

## 7. Accepted Ledger firmware / Bitcoin app version strings fail `SignerFirmware.ofJV` (found on `v0.9.46`, fixed in `61073d1`)

- **Where:** `Client.lengthPrefixedText` (`Lean/Winnow/Ledger/Firmware.lean:211-216`) accepts up to 255 ASCII bytes; `Firmware.Version.parse?` (`Firmware.lean:50-58`) splits on `"-"` and ignores arbitrary-length suffixes; `Verdict.allowsPairing` (`Firmware.lean:156`) returns `true` for `.current`, `.unlisted`, and `.unreadable`; `Verdict.allowsBitcoinApp` (`Firmware.lean:162`) returns `true` for `.current` (including suffixes like `"2.6.1-..."`). `pairLedger` (`LeanApp/WinnowApp/Real/Multisig.lean:797`) persists both strings through `SignerFirmware.toJV`, but `SignerFirmware.ofJV` (`Lean/Winnow/Wallet/SignerRecord.lean:48`) rejects `os.length > 32` or `bitcoinApp.length > 32` as `dataCorrupted`.
- **Found by:** `ledger_firmware_handshake` (`ledger-proto:c2`, 20 saved crashes, 1,211 crashing execs in 120s).
- **Example crash trace (`ledger-proto:c2`):**

```
[stitch] #0 ledger_firmware_handshake(..., guided_bolos=true, guided_btc=false)
[stitch]     log: targetID=855638020 os=".Qepv\\?<@p2s7n..." len=255 verdict=Winnow.Ledger.Firmware.Verdict.unreadable err=dataCorrupted
[stitch] CHECK FAILED: readFirmware accepted OS version that SignerFirmware.ofJV refuses (node 0)
```

- **Impact:** One paired device response with an OS or Bitcoin app version > 32 ASCII bytes (even a `.current` semver with a 27+ char pre-release suffix) passes pairing, writes a `SignerStore` JSON file that `SignerStore.decode` (`SignerRecord.ofJV`) refuses to reload (`dataCorrupted`), and is dropped as `lostSigners` on `CloudWalletBackup` restore (`CloudWalletBackup.lean:230`).
- **Run it:** from `winnow-lean/Lean/`, `lake env lean --run <this repository>/findings/ledger-firmware-version-over-32.lean`.
- **Verified output on `v0.9.46` (`b1e4253`):**

```
1. STITCH++ crash input (unreadable 41-char OS):
  os (41 chars): verdict=Winnow.Ledger.Firmware.Verdict.unreadable, allowsPairing=true
  app (5 chars): verdict=Winnow.Ledger.Firmware.Verdict.current, allowsBitcoinApp=true
  SignerStore JSON written (269 bytes), read back: refused (dataCorrupted)
2. Current semver OS, 33 chars total (27-char pre-release suffix):
  os (33 chars): verdict=Winnow.Ledger.Firmware.Verdict.current, allowsPairing=true
  app (5 chars): verdict=Winnow.Ledger.Firmware.Verdict.current, allowsBitcoinApp=true
  SignerStore JSON written (260 bytes), read back: refused (dataCorrupted)
3. Current semver Bitcoin app, 33 chars total (27-char pre-release suffix):
  os (5 chars): verdict=Winnow.Ledger.Firmware.Verdict.current, allowsPairing=true
  app (33 chars): verdict=Winnow.Ledger.Firmware.Verdict.current, allowsBitcoinApp=true
  SignerStore JSON written (260 bytes), read back: refused (dataCorrupted)
```

- **Fix (`61073d1` on `ledger-integrity-hardening`):** Added `Firmware.maximumVersionLength := 32`, bounded printable-ASCII length checking at the top of `Firmware.Version.parse?`, and changed `Verdict.allowsPairing .unreadable` to `false` (while keeping `.unlisted` valid-semver models pairable). Re-running `findings/ledger-firmware-version-over-32.lean` now rejects all three cases (`allowsPairing=false` on cases 1 & 2, `allowsBitcoinApp=false` on case 3).

---

## 8. BLE `Reassembler.receive` accepts zero-payload continuation frames and wraps `UInt16` sequence numbers (found on `v0.9.46`, fixed in `61073d1`)

- **Where:** `BluetoothFraming.Reassembler.receive` (`Lean/Winnow/Ledger/Framing.lean:59-73`). It checks `frame.size ≥ 3` and `sequence == r.nextSequence` (`nextSequence : UInt16`), but never requires a continuation frame (`sequence != 0`) to carry at least 1 payload byte (nor guards `nextSequence` against wraparound from `0xFFFF` to `0`).
- **Found by:** `ledger_reassembler_feed` (`ledger-proto:c1`, 20 saved crashes, 31 crashing execs in 120s).
- **Example crash trace (`ledger-proto:c1`):**

```
[stitch] #0 ledger_reassembler_new() -> ok produced o0.0
[stitch] #1 ledger_reassembler_feed(st=o0.0, frame=Bytes[28]"m^J7_NrHo8%F@pD3/r/nY5-J(!Hq", guided=true) -> ok
[stitch] #2 ledger_router_new() -> ok produced o2.0
[stitch] #3 ledger_reassembler_feed(st=o0.0, frame=Bytes[3]"pk(", guided=true)
[stitch]     log: seq=1, frame_size=3, expected=(some 14175), buf=23
[stitch] CHECK FAILED: Reassembler accepted zero-payload continuation frame without advancing buffer (node 3)
```

- **Impact:** After a first frame announces an incomplete APDU, an unlimited stream of 3-byte empty continuation frames (`[0x05, hi, lo]`) makes zero progress until `nextSequence` wraps `0xFFFF → 0x0000`. A subsequent `seq = 0` frame then overwrites `expected` while keeping the stale `buffer` bytes from the first message, emitting a concatenated reply that neither frame promised.
- **Run it:** from `winnow-lean/Lean/`, `lake env lean --run <this repository>/findings/ledger-ble-zero-payload-wraparound.lean`.
- **Verified output on `v0.9.46` (`b1e4253`):**

```
after f0 (promises 10 bytes, sends 4): expected=(some 10), buf.size=4, nextSeq=1, reply=false
after empty continuation seq=1 (3 bytes): expected=(some 10), buf.size=4, nextSeq=2, reply=false
after 65,535 empty continuations: expected=(some 10), buf.size=4, nextSeq=0
after wrapped seq=0 (promises 6 bytes, sends 'EF'): expected=none, reply=(some [65, 66, 67, 68, 69, 70])
```

(`#[65, 66, 67, 68, 69, 70]` is `"ABCDEF"`.)

- **Fix (`61073d1` on `ledger-integrity-hardening`):** `BluetoothFraming.Reassembler.receive` now rejects empty continuation frames (`sequence != 0` with empty payload), empty first frames promising `want > 0`, and incomplete frames at `sequence == 0xFFFF` before incrementing `nextSequence`. Re-running `findings/ledger-ble-zero-payload-wraparound.lean` now fails closed immediately at `seq=1` (`LedgerError.transport "an empty continuation frame"`).

---

## 2026-12-26 post-fix verification campaigns (`61073d1`, 105 endpoints)

After fixing Findings #7 and #8 and adding hardware-integrity fault classification (`LedgerError.integrityFault?`), persistent `SignerRecord.tampered` quarantine, and generalized single-device spendability (`Multisig.singleDeviceSpend?`), we expanded `harness/Ledger.lean` to 105 total endpoints (adding `ledger_single_device_spend` and extending `ledger_reassembler_feed`, `ledger_version_grammar`, and `ledger_hostile_device` across `register`, `displayAddress`, `sign`, `signerExpression` `xprv`/wrong-network `xpub`, and `readFirmware`) and ran fresh verification campaigns against `61073d1`:

| Campaign | Target slice | Elapsed | Workers | Programs | Calls | Exec/s | Edges | Corpus | Saved crashes |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `ledger-proto-fixed` | 9 BLE/APDU/firmware/Merkle-jail endpoints | 120.8s | 4 | 76,915 | 590,789 | 638.0 | 3,267 | 1,684 | **0** (was 40) |
| `ledger-signing-fixed` | `session_new`, `display_address`, `sign_and_finalize`, `hostile_device`, `single_device_spend` | 459.8s | 2 | 321 | 1,631 | 1.0 | 11,634 | 139 | **0** |

Per-endpoint highlights (`0` crashes, `0` timeouts across every endpoint):
- `ledger-proto-fixed`: `ledger_reassembler_feed` 56,957 calls (22,346 ok, 34,611 transport bail), `ledger_version_grammar` 35,574 calls (all ok, incl. `SignerRecord.tampered` JSON bounds/kind checks), `ledger_firmware_handshake` 41,667 calls (15,201 ok), `ledger_jail_cmd` 131,023 calls (47,442 ok).
- `ledger-signing-fixed`: `ledger_session_new` 518 calls (all ok), `ledger_display_address` 365 calls (all ok), `ledger_sign_and_finalize` 291 calls (147 ok), `ledger_hostile_device` 265 calls (200 ok, 65 bail — checking `integrityFault?` soundness across all 5 operations), `ledger_single_device_spend` 192 calls (173 ok, 19 bail — checking `singleDeviceSpend?` against Taproot leaf scripts and `finalizeSpend`).

---

## 2026-12-25 campaigns (`winnow-lean v0.9.46`, native `--lang lean`)

All runs executed on Apple Silicon inside Docker `linux/amd64` under `qemu-x86_64` binfmt (`[docker] platform = "linux/amd64"`, `sanitizers = []`, `341,739` instrumented edges after the `StubFn.run` fix below). Absolute exec/s reflects QEMU emulation overhead; native Linux x86_64 runs are substantially faster, while coverage and relative ablation ratios are directly comparable.

| Campaign | Target slice | Elapsed | Workers | Programs | Calls | Exec/s | Edges | Corpus | Saved crashes (unique) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `ledger-proto` | 11 BLE/APDU/firmware/Merkle-jail/target endpoints | 120.4s | 4 | 81,751 | 527,960 | 681.0 | 3,376 | 2,003 | 40 (2: #7, #8) |
| `ledger-signing` | `ledger_policy_check`, `session_new`, `display_address`, `sign_and_finalize`, `hostile_device` | 212.1s | 2 | 176 | 844 | 1.0 | 10,895 | 96 | 0 |
| `nested` | 14 `nested_*` static nested-quorum & PSBT endpoints | 213.8s | 2 | 189 | 1,227 | 2.0 | 9,782 | 117 | 0 |
| `wallet` | `new_wallet`, 10 `wallet_*` (incl. `wallet_reopen`) | 278.4s | 4 | 1,311 | 6,890 | 7.0 | 9,691 | 388 | 0 |
| `targets` | all 31 `Fuzz.lean` targets | 249.4s | 4 | 2,961 | 10,894 | 15.0 | 16,208 | 988 | 0 |
| `multisig` | Taproot + SegWit v0 (incl. `wsh_xpub_account`) | 245.9s | 2 | 300 | 3,164 | 1.0 | 17,781 | 157 | 0 |
| **Total** | **104 endpoints** | — | — | **86,688** | **550,979** | — | — | **2,142 unique** | **40 (2 new)** |

Notes:
- `ledger-signing` ran 107 `ledger_sign_and_finalize` calls (93 OK) and 107 `ledger_hostile_device` calls (33 OK) with zero accepted bad signatures, mismatched policy IDs, mismatched addresses, or mutated txids.
- `wallet` ran 440 `wallet_reopen` calls (all OK), 512 `wallet_send`, 700 `wallet_conflict`, 506 `wallet_roll_back`, 438 `wallet_bump`, and 537 `wallet_reconfirm` with 0 crashes (confirming Findings #1–#3 remain fixed).
- `multisig` ran 56 `wsh_xpub_account` calls (all OK), 19 `ledger_sign_and_finalize` (16 OK), and 5 `finalize` (1 OK) with 0 crashes.
- `targets` gave `messages` 210 calls (insufficient to hit the 86+ non-UTF-8 byte Finding #6 trigger randomly in 249s; Finding #6 was re-verified directly via `findings/messages-version-user-agent.bin`).
- Separating fast protocol/parser endpoints (`ledger-proto`: 681 exec/s) from heavy `SecpCt`-signing endpoints (`ledger-signing`: 1 exec/s) prevented 600× starvation under QEMU.

### Earlier 2026-11-27 campaigns (`8218927` / `15725bb`, native C++ bridge)

- Wallet beside its chain (`8218927`): 43,698 programs, 374,307 calls, 7 min × 4 workers; with Findings #1, #2, #4 fixed: 48,290 programs, 10 min × 4 workers, 26,244 reorgs, 0 crashes.
- Multisig + 31 targets (`15725bb`): 341,345 programs, 2.9M calls, 40 min × 4 workers; 7,372 finalized spends (3,238 Taproot, 4,134 SegWit v0), 0 panics/stack overflows/timeouts.

---

## Harness & STITCH++ `--lang lean` engineering metrics

### `StubFn.run` `2^k → O(k)` Lean LCNF specialization fix (`languages/lean/runtime/Stitch/Basic.lean`)

Before the fix, `StubFn (α → φ)` branched on `if (Arg.spec α).isObject` and inlined `Arg.make` (`Between`, `Pick`, `Flags`, `Bool`) recursively into every endpoint registration lambda, duplicating continuations exponentially (`2^k`).

| Build snapshot | 5 harness `.c` files | Worst `Taproot.c` fn | `worker` binary | Reported map slots (`edges_total`) |
|---|---:|---:|---:|---:|
| Original (`if isObject` + inlined `Arg.make`) | 29.7 MB (`Taproot.c` 8.5M, `Nested.c` 8.1M, `Wsh.c` 7.3M, `Ledger.c` 3.5M, `WalletStubs.c` 2.3M) | 87,660 lines | 130 MB | 808,484 |
| Intermediate (`let isObj := ...`, no `@[noinline]`) | 19.5 MB (`Taproot.c` 5.4M, `Nested.c` 5.2M, `Wsh.c` 4.7M, `Ledger.c` 2.7M, `WalletStubs.c` 1.5M) | 53,399 lines | 105 MB | 577,674 |
| Fixed (`@[noinline]` `stepArgIdx`, `readBool`, `readBetween`, `readPick`, `readFlags`) | **3.69 MB** (`Taproot.c` 668K, `Nested.c` 738K, `Wsh.c` 702K, `Ledger.c` 1.2M, `WalletStubs.c` 381K) | **888 lines** | **80 MB** | **341,850 (-57.7%)** |

### Selective C-IR instrumentation (`[lean] no_instrument`) ablation

Controlled 60s, 2-worker runs on `--only 'schnorr_sign,ecdsa_sign,ecdsa_verify,secpct_arithmetic'` under identical QEMU conditions (excluding the 12 curve-arithmetic and hash module prefixes whose execution paths do not vary with input):

| Configuration | Elapsed | Execs | Exec/s | Calls | Calls/s | Edges covered / total | `worker` size |
|---|---:|---:|---:|---:|---:|---:|---:|
| Selective (`no_instrument` = 12 prefixes) | 67.6s | 1,002 | **16.0** | 3,182 | **47.1** | 880 / 341,739 | 80 MB (`-O3` plain) |
| All-instrumented (`no_instrument = []`) | 69.6s | 685 | 10.0 | 2,662 | 38.2 | 1,922 / 353,258 | 78 MB (`-O2` instr.) |
| **Ratio (selective / all)** | — | **1.46×** | **1.60×** | **1.20×** | **1.23×** | **−11,519 edges** | — |

### Mistakes of the harness, found and fixed

- **2026-12-25:**
  - Startup PBKDF2 cost: `TestKit.Stitch.everyMaster` ran 13 × 2,048 PBKDF2-HMAC-SHA512 rounds at every worker/triage startup (~41s under QEMU). `Common.lean` now pre-populates `TestKit.masterCache` from exact verified 64-byte seeds via `HDKey.ofSeed`, and caches derived `keyExpression`s (`m/86'/1'/0'`), dropping crash replay from 47.4s to 1.3s while keeping `Multisig.signerExpression` live on `Simulator`.
  - QEMU core dumps during crash triage: `abort()` under `qemu-x86_64` wrote multi-GB `qemu_worker_*.core` files over virtiofs, hitting triage timeouts and misclassifying `ledger_firmware_handshake` check failures as `timeout`. Added `--ulimit core=0` to `stitchplusplus/cli/stitch_fuzz/docker.py`.
  - `leanplusplus/lean4` package options: added `[lean.options] compiler.ownership.check = false` support and `[lean] extra_modules = ["Fuzz"]` in `stitch-build` so `Fuzz.lean` initializes without colliding with `StitchMain`'s `main`, and sorted Lean's numbered shared libraries (`libleanshared_N`) in descending numeric order (`stitch-build:248`) so higher-numbered shared objects precede lower ones on the link line.
- **2026-11-27:**
  - Lean's unwinder was linked ahead of `libgcc_s`, aborting every bail (fixed via `-Wl,--push-state,--no-as-needed,-lgcc_s,--pop-state`, now built into `stitch-build`).
  - Image `$CC` picked up Lean's bundled clang first (fixed via `PATH` ordering).
  - Wallet model rival spends initially overpaid (Finding #1), counted pending self-payments (Finding #5), and reorged past `Wallet.spentCoinHorizon` (100 blocks); all adjusted to match the wallet's stated rules.

---

## Coverage (`stitch cov` over generated C IR)

Measured with `stitch cov --no-html --jobs 4 --timeout 30` across the 2,142 deduplicated corpus programs (2,125 ok, 14 crashed, 3 timed out). Both the **excl. `no_instrument`** total (apples-to-apples with the 2026-11-27 report's 575,391-line denominator) and the **all modules** total (`620,132` lines) are shown.

| Lines of C reached | Legacy `8218927` `main` | Legacy `8218927` `wallet` | `v0.9.46` `main` (`targets`+`multisig`) | `v0.9.46` `wallet` | `v0.9.46` `ledger` | `v0.9.46` `nested` | `v0.9.46` **`all`** |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Library (excl. `no_instrument`)** | 26% | 17% | 27.3% | 17.0% | 18.0% | 15.6% | **32.9%** (190,560 / 579,374; 39.6% fns) |
| **Library (all linked C)** | — | — | 29.1% | 19.1% | 20.1% | 17.8% | **34.3%** (212,755 / 620,132; 39.9% fns) |
| `Winnow/Tx/` | 51% | 29% | 50.3% | 29.8% | 36.1% | 39.3% | **50.9%** (17,615 / 34,620) |
| `Winnow/Wallet/` | 31% | 25% | 30.9% | 25.6% | 21.8% | 22.5% | **39.7%** (88,217 / 222,022) |
| — `Wallet.c` | 1% | 23% | 0.8% | 23.6% | 0.6% | 0.7% | **23.7%** (13,267 / 56,029) |
| — `SpendReview.c` | 29% | 7% | 52.1% | 6.7% | 35.0% | **50.3%** | **52.6%** (12,246 / 23,289) |
| — `HistoryLedger.c` | — | — | — | — | — | — | **71.4%** (714 / 1,000) |
| `Winnow/Keys/` | 26% | 17% | 23.3% | 16.7% | 16.4% | 16.2% | **25.6%** (5,717 / 22,359) |
| `Winnow/Net/` | 22% | 6% | 20.0% | 4.9% | 4.5% | 4.5% | **20.3%** (11,568 / 56,861) |
| `Winnow/Ledger/` | 11% | 3% | 39.4% | 3.6% | **49.7%** | 3.5% | **49.7%** (18,386 / 36,969) |
| `Winnow/IO/` | 7% | 1% | 5.5% | 1.0% | 1.0% | 1.1% | **5.5%** (6,711 / 122,777) |

Per-module `Winnow/Ledger/` coverage in `all` (`b1e42535decd`):

| Module | Lines | Functions |
|---|---:|---:|
| `Ledger/Merkle.c` | **75.3%** (396 / 526) | 64.5% (20 / 31) |
| `Ledger/ClientCommands.c` | **70.1%** (3,001 / 4,283) | 63.0% (46 / 73) |
| `Ledger/WalletPolicy.c` | **53.9%** (1,174 / 2,179) | 52.5% (21 / 40) |
| `Ledger/Multisig.c` | **53.3%** (1,798 / 3,373) | 55.6% (65 / 117) |
| `Ledger/Framing.c` | **48.5%** (1,305 / 2,692) | 30.5% (25 / 82) |
| `Ledger/Simulator.c` | **48.0%** (6,478 / 13,489) | 43.0% (104 / 242) |
| `Ledger/Client.c` | **45.6%** (1,968 / 4,319) | 43.8% (64 / 146) |
| `Ledger/Firmware.c` | **43.7%** (1,877 / 4,297) | 33.3% (53 / 159) |
| `Ledger/APDU.c` | **21.5%** (389 / 1,811) | 25.3% (22 / 87) |

## Still not covered, largest first

- `Winnow/IO/` (5.5%, 122,777 lines): peers, pool, filters over the network, broadcast (requires a `TestKit.FakeNode` peer harness).
- Rest of `Wallet.lean` (23.7%): cards, silent payments, backup/restore beyond `wallet_reopen`.
- `HeaderChain.c` (2.5%, 12,011 lines) and `FilterSync.c` (5.1%, 12,416 lines): pure state machines not yet given stateful STITCH++ harnesses.


---

## 2026-12-26 native `linux/arm64` stock-Lean `v4.35.0` reruns & controls (`v0.9.45` `6d469cf`)

To isolate the native `--lang lean` results from both QEMU `x86_64` emulation and the `leanplusplus/lean4` compiler fork, we ran like-for-like campaigns natively on `linux/arm64` using stock `leanprover/lean4:v4.35.0` against `winnow-lean v0.9.45` (`6d469cf`), whose `Winnow/Ledger/`, `SignerRecord.lean`, `SwiftJSON.lean`, `Net/Messages.lean`, `TestKit/`, and `Fuzz.lean` are byte-identical to `v0.9.46`, using the exact same `4c52a02` discovery harness before and after cherry-picking the `61073d1` Ledger fix (`results/ledger_proto_v0945_status.json`, `results/ledger_proto_v0945_patched_status.json`, `results/messages_v0945_status.json`).

| Campaign (stock `v4.35.0`, native `linux/arm64`, 4 wkrs) | Elapsed | Programs | Agg. Exec/s | Calls | Agg. Calls/s | Edges (max wkr / tot) | Corpus | Call Bail | Crashes |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `ledger-proto-v0945` (buggy `6d469cf`) | 60.1 s | 859,574 | 14,302 | 6,023,328 | 100,222 | 3,317 / 338,199 | 2,634 | 33.7% | 40 saved (`33,882` execs; 2 unique: #7, #8) |
| `ledger-proto-v0945-patched` (`6d469cf` + `61073d1` fix) | 60.0 s | 921,585 | 15,360 | 6,514,190 | 108,570 | 3,300 / 338,869 | 2,702 | 33.9% | **0** (`c1`/`c2` replay cleanly) |
| `messages-v0945` (positive control, Finding #6) | 30.0 s | 419,746 | 13,992 | 2,204,294 | 73,476 | 1,837 / 338,199 | 1,974 | 37.9% | 20 saved (`19,306` execs; 1 unique: #6) |

Minimized discovery traces (native `arm64`, stock `v4.35.0`):
- **Finding #8 (`c1`, 5 → 3 calls, 62 ms):** `ledger_reassembler_new()` → `ledger_reassembler_feed(frame=Bytes[5]"32222", guided=true)` (`expected=some 12850, buf=0`) → `ledger_reassembler_feed(frame=Bytes[3]"me9", guided=true)` (`seq=1, buf=0`, fails progress check). Replaying on the patched worker bails cleanly with `"transport"` in 54 ms.
- **Finding #7 (`c2`, 1 call, 95 ms):** `ledger_firmware_handshake(app_payload=Bytes[33]"owA<4bDd?>&>IO0K; ;|b*2 Lb.$S~Jxm", os_payload=Bytes[0]"", guided_bolos=true, guided_btc=true)` (`len=33, verdict=.unreadable, err=dataCorrupted`). Replaying on the patched worker returns `ok` (pairing refused before persistence) in 55 ms.
- **1-line byte-target baseline (`Fuzz.lean` `ledger-frames`, `scripts/run_ledger_frames_baseline.py`):** Adding a continuation-only progress check (`reply.isNone && cur.expected.isSome && next.buffer.size == cur.buffer.size`) catches Finding #8 on 4/5 seeds within 10,000 blind iterations (1-based iterations 6,972, 1,708, miss, 384, 43; 299/300 seeds across 1..300, median of hitting trials 1,340).
- **Synthetic `StubFn` arity curve (`scripts/bench_stubfn_arity.py`, `results/stubfn_arity_stock.json`):** On stock `leanprover/lean4:v4.35.0` and `v4.37.0`, generated C lines for mixed-type stubs ($k = 1, 2, 4, 6, 8, 10$ cycling `Between`, `Bool`, `Pick`, `Flags`, `UInt32`) grow to `236,831` (`v4.35.0`) / `222,892` (`v4.37.0`) for `original_inline_readers`, `261,715` / `241,606` for `two_calls_noinline`, and `162,276` / `148,222` for `one_call_multitest` (a single recursive `StubFn.run` call that re-tests `isObject` across `← Arg.make`). Consolidating cursor selection into a single pre-bind test drops $k=10$ to `1,639` (`one_call_tuple`), `1,291` (`noinline_helpers`), or `906` (`inline_isobject`) on both toolchains.

---

## 2026-12-27 corrected 11-stub stock-Lean `v4.35.0` reruns & artifact archive (`v0.9.45` `6d469cf`)

The 2026-12-26 filter misspelled `ledger_router_recv` as `ledger_router_feed`, exercising 10 stubs instead of 11. Rerunning with all 11 stubs (`stitch-stock-v0945.toml`, `results/v0945_ledger_fix.patch`, `results/ledger_proto_v0945_11_status.json`, `results/ledger_proto_v0945_patched_11_status.json`):

| Campaign (stock `v4.35.0`, native `linux/arm64`, 11 stubs, 4 wkrs) | Elapsed | Programs | Agg. Exec/s | Calls (incl. crashing) | Agg. Calls/s | Edges (max wkr / tot) | Corpus | Call Bail | Crashes |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `ledger-proto-v0945-11` (buggy `6d469cf`) | 60.0 s | 948,712 | 15,812 | 6,642,924 | 110,715 | 3,464 / 338,199 | 2,781 | 31.2% | 40 saved (`32,047` execs; 2 unique: #7, #8) |
| `ledger-proto-v0945-patched-11` (`6d469cf` + `results/v0945_ledger_fix.patch`) | 60.0 s | 1,017,579 | 16,960 | 6,987,350 | 116,456 | 3,453 / 338,869 | 2,899 | 31.7% | **0** |

- `ledger_router_recv` executed `486,221` calls (`445,974` ok, `40,247` bail, `8.3%`) unpatched and `561,779` calls (`457,640` ok, `104,139` bail, `18.5%`) patched.
- **Non-empty first-frame replay (`results/crashes/finding8_nonempty_f0.stp`):** Call #1 sends a 6-byte first frame delivering 1 payload byte (`buf=1`, `expected=some 38192`), which returns `ok` on both builds; call #2 sends a 3-byte empty continuation (`seq=1`), failing the progress check on unpatched `v0.9.45` and bailing cleanly (`"transport"`) on patched `v0.9.45`.
- **`ledger-frames` byte-target baseline (`scripts/run_ledger_frames_baseline.py`, `results/ledger_frames_baseline.json`):** With the hand-written 2-frame seed (`0500000003aabb050001cc`), the continuation check hits on `123/300` seeds at 1,000 iterations and `299/300` seeds at 10,000 iterations (median of hitting trials `1,340`; seeds 1–5 hit at `6972, 1708, miss, 384, 43`). Without the hand-written 2-frame seed (retaining empty + 1-frame seeds), it hits on `0/100` seeds at both 1,000 and 10,000 iterations; adding 3-byte header stamping restores hits to `100/100` seeds within 1,000 iterations (conventional sample median `27.5`, max `270`).
- **Stock `v4.35.0` proof log (`results/stock_v435_proof_build.log`):** `Winnow.Proofs.LedgerSeamProofs` (including `asDouble_ofDouble_zero` and `frames_receive_roundtrip`) builds with zero module-local warnings on stock `leanprover/lean4:v4.35.0` (standard axioms `[propext, Classical.choice, Quot.sound]` only; overlaid from `1ab1386`; see log for exact timing, overlay commit, overlaid file SHA-256 digests, and verbatim axiom-check script).

---

## 2026-12-28 pinned stock-Lean `v4.35.0` multi-run reproduction (A1) & compiler/runtime probes (A3)

### Multi-run pinned stock-Lean `v4.35.0` campaigns (`results/stock_a1/`)

Built directly from the pinned `stitch-stock-v0945.toml` (`ident = "6d469cff12a9"`) and discovery harness `4c52a02` on native `linux/arm64` (`Darwin 27.3.0 arm64` host, STITCH++ `3dc2f77`, 4 workers, 60 s per run, 11-stub Ledger slice), plus a 3-run patched control using the exact 4-file overlay from `1ab1386` (`Firmware.lean`, `Framing.lean`, `SignerRecord.lean`, `LedgerSeamProofs.lean`, matching `results/stock_v435_proof_build.log`):

| Run (`stock v4.35.0`, `linux/arm64`, 11 stubs) | `ident` | Programs | Agg. Exec/s | Calls (incl. fails) | Agg. Calls/s | Edges (max / slots) | Call Bail | Saved Fails (ep. fails) |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `buggy_v0945_r1` (`6d469cff`) | `6d469cff12a9` | 924,715 | 15,411.9 | 7,202,572 | 120,042.9 | 3,464 / 338,199 | 29.0% | 40 (26,022; #7 & #8) |
| `buggy_v0945_r2` (`6d469cff`) | `6d469cff12a9` | 838,611 | 13,976.9 | 5,965,274 | 99,421.2 | 3,471 / 338,199 | 27.6% | 40 (27,977; #7 & #8) |
| `buggy_v0945_r3` (`6d469cff`) | `6d469cff12a9` | 845,281 | 14,088.0 | 6,201,808 | 103,363.5 | 3,469 / 338,199 | 31.1% | 40 (48,207; #7 & #8) |
| `patched_overlay_r1` (4-file `1ab1386`) | `local` | 932,400 | 15,540.0 | 6,578,664 | 109,644.4 | 3,451 / 338,549 | 29.6% | **0** (0) |
| `patched_overlay_r2` (4-file `1ab1386`) | `local` | 906,332 | 15,105.5 | 6,854,688 | 114,244.8 | 3,436 / 338,549 | 32.9% | **0** (0) |
| `patched_overlay_r3` (4-file `1ab1386`) | `local` | 816,301 | 13,605.0 | 5,847,693 | 97,461.6 | 3,437 / 338,549 | 31.9% | **0** (0) |

Totals: `2,608,607` programs (`19,369,654` calls) across 3 buggy runs (3/3 caught both `#7` and `#8`), and `2,655,033` programs (`19,281,045` calls) across 3 patched 4-file overlay runs with **0 failures** (`results/stock_a1/summary.json`).

### Expanded `StubFn` lowering & `ByteArray.get!` probes (`results/stubfn_arity_stock.json`, `results/bytearray_get_probe.json`)

- **Compiled call-site mechanism (`scripts/bench_stubfn_arity.py`, 13 variants on stock `v4.35.0` and `v4.37.0`):**
  - Variants whose compiled `StubFn.run` instance retains **two recursive call sites** grow exponentially (`k=10` mixed-scalar lines: `original_inline_readers` `236,831` / `222,892`, timeout at `k=11` on `v4.35.0` and `k=12` on `v4.37.0`; `two_calls_noinline` `261,715` / `241,606`, compiles `k=12` at `1,072,596` / `945,359`; `one_call_multitest` `162,276` / `148,222`, timeout at `k=11` / `k=12`; `one_call_let_after_bound_fx` identical `162,276` / `148,222`).
  - Variants leaving **one recursive call site** grow linearly (`one_call_let_after` `1,997`, `one_call_three_tests_before` `1,881` / `1,749`, `one_call_pair_after` `1,943`, `one_call_tuple` `1,639`, `noinline_helpers` `1,291`, `inline_isobject` `906`), and compile `k=24` in `0.20–0.26 s` (`2,643–5,449` lines). Setting `compiler.small 0` on `one_call_multitest` (`one_call_multitest_small0`) drops `k=10` to `2,009` on both toolchains, isolating Lean's simplifier continuation-copying threshold (`default 1`).
  - Applying `@[inline]` to `ArgSpec.isObject` alone on the two-call instance (`two_calls_inline_isobject_only`) emits small C (`1,105` at `k=10`, `1,401` at `k=13`), but still performs exponential compile-time work and hits Lean's default `200,000`-heartbeat timeout at `k=14` on both toolchains.
  - `attribute [inline] Arg.spec` is a complete no-op (`24/24` byte-identical outputs across `inline_isobject` vs `inline_isobject_no_argspec`).
- **`ByteArray` out-of-bounds abort probe (`scripts/probe_bytearray_get.py`, `LEAN_ABORT_ON_PANIC=1`):**
  - On stock `v4.35.0` and `v4.37.0`, `ByteArray.empty.get! 0` returns `0` (`rc=0`) and `ByteArray.empty.set! 0 42` is a no-op (`rc=0`), whereas bracket indexing `ByteArray.empty[0]!` aborts (`rc=-6`, `PANIC at outOfBounds Init.GetElem:18:2: index out of bounds`) and `(#[] : Array UInt8)[0]!` aborts (`rc=-6`, `Error: index out of bounds`). On `v4.38.0-lnpp.3`, all four abort (`rc=-6`).
