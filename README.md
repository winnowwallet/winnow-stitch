# Winnow under a coverage-guided fuzzer that chains calls

[STITCH++](https://stitch.c.mov) fuzzes a library through its API. A stub makes one call; the fuzzer chains stubs
into programs, hands what one call made to the next, picks the numbers, and keeps the programs that reach new
code. Everything builds and runs in Docker.

This repository is the harness: the build, the stubs, the seeds, and what was found. The wallet is
[winnowwallet/winnow-lean](https://github.com/winnowwallet/winnow-lean), fetched at the revision `stitch.toml`
names; the calls themselves are Lean and live there (`Lean/TestKit/Stitch.lean`, `Lean/TestKit/StitchWallet.lean`),
because they call the wallet's own functions.

Three kinds of stub are here. `FINDINGS.md` has what they have found.

**A multisig spend, call by call** (`harness/taproot/`, `harness/wsh/`): a multisig account, coins paid to it,
a spend of those coins, that spend signed by one member and then another, combined, written and read back,
changed by a hostile co-signer, and finalized. The calls and what must hold after each are Lean:
`Lean/TestKit/Stitch.lean`.

| Object | Made by | Used by |
|---|---|---|
| `Account`, `WshAccount` | `taproot_account`, `timelocked_account`, `recovery_keys_account`; `wsh_account` | `fund`, `reread` |
| `Coins`, `WshCoins` | `fund`, `fund_more` | `create_spend`, `wsh_spend` |
| `Spend`, `WshSpend` | `create_spend`, `wsh_spend`, and every call below | `sign`, `wsh_sign_fixed`…, `combine`, `travel`, `tamper_*`, `review`, `finalize` |
| `Wallet` | `new_wallet`, `wallet_with_a_send` | `wallet_receive`, `wallet_mine`, `wallet_send`, `wallet_confirm`, `wallet_bump`, `wallet_conflict`, `wallet_roll_back`, `wallet_reconfirm` |

What must hold, and is a finding when it does not:

* a transaction `finalizeSpend` returns is one a node would take: every input spends a coin of the account under
  a script that coin commits to, with exactly the signatures the script asks for, each verifying against a
  digest computed from the coins themselves. This is checked whatever was done to the PSBT on the way, and the
  check is itself checked: the same transaction with one signature bit changed must fail it;
* a spend only the account's own functions have touched finalizes once enough members have signed;
* signing never loses a signature and counts the member who signed; combining gives the signatures of both,
  either way round; a PSBT written and read back is the same PSBT with the same signers; a review's outputs,
  totals and fee are the transaction's.

**One wallet beside a chain and a mempool** (`harness/wallet/`, `Lean/TestKit/StitchWallet.lean`): a block
that pays the wallet, a send, a fee bump, a block that takes a pending send, a block that takes another spend
of the same coin, a reorganisation, a block that brings back what one took away. Each call changes the wallet
and a model of the chain and the mempool together, and the wallet is then held to the model: the coins it
counts are the outputs to its scripts among the transactions in the chain and those in the mempool that could
be in the next block, less what any of them spends; a coin it holds back is held for a transaction the mempool
has; a transaction in a block is listed at that block's height; its state written and read back is the same
state. Where the wallet has a rule of its own for what counts while pending, the model follows it and says so.

**The targets of `Lean/Fuzz.lean`** (`harness/targets/`): each parser's bytes, under its own check, with its own
seeds and tokens. Lean's harness mutates those seeds blind; here the inputs that reach new code are kept and
mutated again.

## How the Lean code gets there

STITCH++ fuzzes C and C++ libraries, and Lean compiles to C.

1. `Dockerfile` installs the Lean release `Lean/lean-toolchain` names and runs `lake build fuzz`.
2. `instrument` compiles the C that Lean wrote (`.lake/build/ir`) a second time, with the fuzzer's `$CC`, into
   `/opt/winnow/libwinnow.a`. The curve arithmetic and the hashes are compiled plain: they run the same steps
   whatever their input, and are most of the run time. Lean's runtime is linked as shipped.
3. `harness/winnow.cpp` starts the Lean runtime once. A stub calls a function Lean exports
   (`winnow_stitch_…`, `winnow_fuzz_check`) and reads its `Outcome`: refused, broken, or made.
4. `gen` writes `harness/targets/targets.cpp`, `harness/datatypes.hpp` and `harness/data/` from the targets
   themselves (`fuzz --dump`).

## Running it

Docker with buildx, and Python 3.9 or newer.

```sh
pip install stitch-fuzz==0.2.0      # the release stitch.toml pins
stitch setup --lang cpp
stitch build                        # the image, then the harness
stitch probe --secs 120             # a short run, and a report on each stub
stitch fuzz --secs 3600             # the campaign `main`; it resumes its corpus the next time
stitch fuzz --name wallet --only 'new_wallet,wallet_*' --secs 900   # one group of stubs by itself
stitch status
stitch crashes                      # then: stitch exec c1 --trace
stitch cov                          # which of the compiled Lean the corpus reaches
```

`.github/workflows/fuzz.yml` does this on a Linux runner each week, by hand, and on every change here: build, check, ten minutes of fuzzing on a fresh corpus, and a failed run if anything is found.

After a change to `Fuzz.lean`'s targets, their seeds or their tokens: `stitch build --image-only && stitch shell
python3 gen`, and commit what it wrote.

## What it reports

| What happened | How it shows |
|---|---|
| Something that must hold did not (`broken` in `Stitch.lean`; `Fuzz.require` in a target) | `check failed: <what>` |
| A `panic!`, or an `Array` index out of bounds | a crash, exit 134, Lean's message and backtrace in the trace |
| The stack ran out | a crash |
| One program ran longer than `timeout_ms` | a timeout |

The wallet refusing is a bail, by the refusal's name, and not a finding. `stitch probe` counts them for each stub.

A `ByteArray` index out of bounds reads 0 and carries on, here as in Lean's own harness: only a check catches one.

There is no AddressSanitizer. Lean checks every index and counts every reference, and none of this code is
native, so it would cost speed and report nothing.

## A finding

`stitch exec c1 --trace` prints the calls, and after the last one which coin or which field (the second line
of a `brokenWith`). A finding is then run outside the fuzzer: a script of a dozen lines over the same Lean
calls, run from winnow-lean's `Lean/` as `lake env lean --run <this repository>/findings/<name>.lean`, which needs
neither Docker nor STITCH++. Once it is fixed the script becomes a test in winnow-lean (`Lean/MultisigTest.lean`
has four that began here) and is deleted.

For a target, `stitch exec c1 --args` prints the bytes. Save them as `Lean/Vectors/fuzz/<target>/<name>.bin`
once the parser is fixed: Lean's harness replays that folder first on every run, in CI, and `gen` makes it a
seed here. Before the fix it fails CI's fuzz step, which is the point of it; `findings/` holds what is waiting.
