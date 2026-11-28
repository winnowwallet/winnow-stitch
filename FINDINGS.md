# What the fuzzer found, 2026-11-27

STITCH++ 0.2.0 on winnow-lean at `8218927`; the first campaign ran at `15725bb`. Line numbers are `8218927`'s.
Every finding was run again outside the fuzzer, with the wallet's own code. Four are fixed, each held by a test
in winnow-lean's `Lean/MultisigTest.lean` that fails without its fix; two are left as they are, for a decision.

| | Finding | Now |
|---|---|---|
| 1 | After a block with an overpaying spend of its coins, the wallet cannot open the state it wrote | fixed here: `anOverpayingSpendLeavesAReadableState` |
| 2 | A pending send whose coin a reorganisation took away still counts its change | fixed here: `aPendingSendOfAFallenCoin`, both ways |
| 3 | A spend that a reorganisation put back in the mempool and another spend then beat is still counted | fixed in `8218927`: `aReorgedSendThatLoses` |
| 4 | A Taproot account without a recovery leaf reviews a PSBT that has no transaction | fixed here: `reviewRefusals` |
| 5 | A payment to the wallet's own address is counted one way before its first block and another after a reorganisation | open |
| 6 | A `version` message whose user agent is not UTF-8 is read into text its own writer cannot write back | open |

## 1. The wallet cannot open the state it wrote

- **Where:** `Wallet.recordConfirmedHistory`, `Lean/Winnow/Wallet/Wallet.lean:634`, against `WalletState.ofJV`,
  `Lean/Winnow/Wallet/Types.lean:640`, and `Wallet.open`, `Wallet.lean:276`.
- **Found by:** `wallet_conflict`, a failed check: "the wallet does not read the state it wrote".
- **Fixed:** a rate the stored state would refuse is not recorded.

When a block has a transaction all of whose inputs are the wallet's, the wallet records its fee rate, whatever
it is. When it reads its state it refuses a recorded rate above 10,000 sat/vB as `dataCorrupted`. So one such
transaction in a block leaves a state file that `Wallet.open` will not open.

```
1000 sats to the miner: fee rates the wallet has seen #[10.638298]; the state it wrote, read back: ok
5600000000 sats to the miner: fee rates the wallet has seen #[59574468.085106]; the state it wrote, read back: dataCorrupted
0 sats to the miner: fee rates the wallet has seen #[]; the state it wrote, read back: ok
```

The transaction has to be signed with the wallet's keys, so it comes from the same phrase on another device or
in other software, not from a stranger. Winnow's own sends ask coin selection for at most 10,000 sat/vB
(`CoinSelection.lean:95`); whether a send at that limit can come out a fraction above it was not tried.

## 2. A pending send whose coin a reorganisation took away still counts its change

- **Where:** `Wallet.rewindCoins`, `Wallet.lean:1263`: a coin at height 0 is kept whatever made it.
- **Found by:** `wallet_roll_back`, a failed check: "the wallet counts a coin neither the chain nor the mempool has".
- **Fixed:** `Wallet.rollBack` asks of every pending spend whether it still stands, not only of the ones the
  fork in hand put back.

```
a block at 101 pays the wallet 1,000,000: balance 1000000
it sends 400,000 outside, fee 308; pending: balance 599692
a reorganisation takes block 101 away, and the payment with it: balance 599692
    counts output 1 of the pending send, whose coin no longer exists: 599692 sats at height 0
```

`8218927` settles the same case for a send a block had already taken (`standingRepended`, and multisig-test's
`aReorgedSendOfAFallenCoin`, which wants a balance of 0). That rule looks only at what the reorganisation in
hand takes out of a block. A transaction that was already pending when its coin fell, whether no block has had
it yet or an earlier reorganisation put it back, was not reached by it: both ended at 599,692. All 18
programs the wallet campaign at `8218927` saved were this.

## 3. A spend that a reorganisation put back and another spend then beat is still counted

- **Where:** `Wallet.reconcilePendingConflicts`, `Wallet.lean:520`. Fixed in `8218927`.
- **Found by:** `wallet_conflict`, a failed check: "the wallet counts a coin neither the chain nor the mempool has".

On `main` a 1,310,000-sat coin, spent twice over by the same keys elsewhere, leaves a balance of 1,308,000: the
654,000 the first spend paid back at height 0 and the 654,000 the second paid back in its block. On `8218927`
the balance is 654,000 and the first spend is listed as replaced.

## 4. A Taproot account without a recovery leaf reviews a PSBT that has no transaction

- **Where:** `MultisigAccount.spendPath`, `Lean/Winnow/Wallet/SpendReview.lean:930`, as `reviewSpend` (`:1030`)
  uses it. The SegWit v0 review asks for the transaction outright (`SegwitSpendReview.lean:288`).
- **Found by:** `review`, a failed check: "a reviewed spend's transaction: malformed" (campaign `main`, `c2`).
- **Fixed:** the Taproot review asks for the transaction outright, as the SegWit v0 review does.

`PSBT.unsignedTransaction` refuses a PSBT whose input carries BIP370's required locktime (types 0x11, 0x12),
because it reads the fallback locktime alone (`PSBT.lean:536`). The Taproot review only builds the transaction
to choose between the signers' leaf and a recovery leaf, so an account with no recovery leaf never asks for it.

```
a Taproot account, 1 of 4:
    the review: accepted, fee 4920
    its transaction: refused (malformed)
    signing: refused (malformed)
the same with a recovery leaf:
    the review: refused (malformed)
a SegWit v0 account, 1 of 3:
    the review: refused (malformed)
```

Nothing is signed: signing refuses. What is wrong is that a member is shown a spend to approve that the wallet
then cannot sign.

## 5. A payment to the wallet's own address is counted two ways while pending

- **Where:** `Wallet.commit`, `Wallet.lean:1053`, records the change and no other output; `Wallet.rewindCoins`,
  `:1263`, keeps every output of a spend that is back in the mempool.
- **Found by:** `wallet_send`, a failed check, before the model was taught the first rule.
- **Run it:** from winnow-lean's `Lean/`, `lake env lean --run <this repository>/findings/send-to-self-while-pending.lean`.

```
paid 1,000,000: balance 1000000
sends 400,000 to its own address, fee 308; pending: balance 599692
a block has the send: balance 999692
a reorganisation takes that block away; pending again: balance 999692
```

`commit`'s own comment says change is what it records, so the first number is as written. The same pending
transaction counted as 599,692 and as 999,692 is the finding.

## 6. A `version` message's user agent

- **Where:** `VersionMessage.decode`, `Lean/Winnow/Net/Messages.lean:39`, reads at most 256 bytes and
  `ByteReader.readVarString`, `Lean/Winnow/Tx/Wire.lean:101`, turns them into text, U+FFFD for whatever is not
  UTF-8; `VersionMessage.serialized`, `Messages.lean:28`, writes the text.
- **Found by:** the `messages` target's own check, "version's canonical form does not parse" (`probe:c1`,
  `main:c1`), in a two-minute probe and eight more times in the campaign.
- **Run it:** copy `findings/messages-version-user-agent.bin` (172 bytes) to
  `Lean/Vectors/fuzz/messages/` and run `.lake/build/bin/fuzz --target messages --iterations 1` from `Lean/`.

86 bytes that are not UTF-8 become 86 replacement characters, 258 bytes of text, which the reader's own limit
of 256 refuses. No place was found where winnow writes a peer's `version` again, so what this breaks is the
target's invariant and the bound on `peerUserAgent`, which can hold three times what the limit says. Whether that text reaches a
census entry, whose own check is 256 bytes (`IO/Census.lean:128`), was not traced.

## What held

With the fixes of findings 1, 2 and 4 in: 48,290 wallet programs, 10 minutes on 4 workers, 26,244
reorganisations among them and rivals that overpay, and nothing found.

Before them:

The wallet beside its chain, at `8218927`: 43,698 programs, 374,307 calls, 7 minutes on 4 workers, with
reorganisations held to the 100 blocks the wallet remembers spent coins for. Finding 2 aside:

* after every receive, send, fee bump, confirmation, rival spend, reorganisation and re-confirmation, the coins
  the wallet counted were the model's, each at its block's height;
* every coin held back was held for a transaction the mempool had, every pending send listed was in the
  mempool, and every transaction in a block was listed at that block's height;
* the state written was read back the same, with rivals that pay a fee a wallet would (finding 1 is the rest).

The multisig spend and the 31 targets, at `15725bb`: 341,345 programs, 2.9 million calls, 40 minutes on 4 workers.

* 7,372 spends were finalized (3,238 Taproot, 4,134 SegWit v0). Every transaction that came out, whatever had
  been done to its PSBT on the way, was judged as a node would judge it, against the coins themselves, and
  passed; the same transaction with one signature bit changed failed, every time.
* Signing (44,478 calls that signed) never lost a signature and always counted the member who signed.
  Combining (27,792) gave the signatures of both, either way round. A PSBT written and read back (71,407) was
  the same PSBT with the same signers. Of 19,888 signatures written that the account must not count, none
  was counted where the PSBT was otherwise untouched.
* No panic, no stack overflow, no timeout, in these calls or in the 31 targets of `Fuzz.lean`.

## Mistakes of the harness, found on the way and fixed

* Lean's shared library exports the unwinder it was built with, and it was linked ahead of the system's: every
  refused input aborted. 150 false crashes in the first probe (`stitch.toml`, `ldflags`).
* The image's `$CC` found Lean's bundled clang first (`Dockerfile`, `PATH`).
* The wallet model's rival transaction left half the coin to the miner, which is finding 1 and ended every
  program that reached it; it pays 1,000 sats unless a call asks it to overpay.
* The wallet model first counted a pending payment to the wallet's own address (finding 5) and a re-pended
  spend whose coin had come back; it now follows the wallet's rule in both, and says so where it does.
* The wallet model reorganised 126 blocks deep, where the wallet forgets a spent coin 100 blocks after the
  block that spent it (`Wallet.spentCoinHorizon`). A beaten send's change was then still counted, which is
  that depth and not a finding; reorganisations are now held to the horizon.

## What the corpus reaches

`stitch cov`, of the C that Lean wrote for everything the fuzz executable links (575,391 lines; the curve
arithmetic and the hashes are compiled plain and are not counted):

| | lines | functions |
|---|---|---|
| campaign `main` (multisig spends, the 31 targets) | 26% | 35% |
| campaign `wallet` (one wallet beside its chain) | 17% | 29% |

| Lines of C reached | `main` | `wallet` | of |
|---|---|---|---|
| `Winnow/Tx` | 51% | 29% | 35,750 |
| `Winnow/Wallet` | 31% | 25% | 222,046 |
| in it: `Wallet.c` | 1% | 23% | 53,299 |
| in it: `SpendReview.c` | 29% | 7% | 24,038 |
| `Winnow/Keys` | 26% | 17% | 22,815 |
| `Winnow/Net` | 22% | 6% | 58,191 |
| in it: `HeaderChain.c`, `FilterSync.c` | 2%, 4% | 5%, 4% | 24,795 |
| `Winnow/Ledger` | 11% | 3% | 31,943 |
| `Winnow/IO` | 7% | 1% | 124,110 |

## Not covered, largest first

* `Winnow/IO`: peers, the pool, filters over the network, broadcast. It needs a peer to talk to
  (`TestKit.FakeNode` is one); nothing here gives it one.
* The rest of `Wallet.lean`: cards and silent payments, backup and restore, opening a stored wallet.
* The header chain and filter sync, which are pure and would take calls of their own (a header that extends
  the chain, one that forks it, a filter header that disagrees).
* A Ledger as a signer; nested multisig accounts; SegWit v0 accounts of extended keys alone.
