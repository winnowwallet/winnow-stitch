// What every stub file shares: the objects one call hands the next, the data types (one per fuzz target), and
// the way into the Lean code.
#pragma once
#include <stitch.h>

#include <lean/lean.h>

#include <cstddef>
#include <cstdint>

#include "datatypes.hpp"

// Every object is a Lean value (Lean/TestKit/Stitch.lean), held by one reference. Lean values do not change:
// a call that "changes" a spend makes a new one, and the old one is still there for another call to use.
//
// A Taproot account (tr(NUMS, sortedmulti_a(…)), with or without a recovery leaf) and a SegWit v0 account
// (wsh(sortedmulti(k, KEY, …))) are the same types in Lean and different ones here: a spend of one never
// combines with a spend of the other, and only the second has a key that signs from elsewhere.
STITCH_OBJECT(Account, lean_object*);         // Vault: a Taproot multisig account and its test keys
STITCH_OBJECT(Coins, lean_object*);           // coins of one account
STITCH_OBJECT(Spend, lean_object*);           // a PSBT spending them, on its way to a transaction
STITCH_OBJECT(WshAccount, lean_object*);
STITCH_OBJECT(WshCoins, lean_object*);
STITCH_OBJECT(WshSpend, lean_object*);
// A wallet beside a model of the chain and the mempool (Lean/TestKit/StitchWallet.lean). Unlike the others it
// changes: the wallet keeps its state behind a reference, as the app's does, and every call moves it on.
STITCH_OBJECT(Wallet, lean_object*);
STITCH_DROP(Wallet, [](lean_object* o) { lean_dec(o); });
STITCH_DROP(Account, [](lean_object* o) { lean_dec(o); });
STITCH_DROP(Coins, [](lean_object* o) { lean_dec(o); });
STITCH_DROP(Spend, [](lean_object* o) { lean_dec(o); });
STITCH_DROP(WshAccount, [](lean_object* o) { lean_dec(o); });
STITCH_DROP(WshCoins, [](lean_object* o) { lean_dec(o); });
STITCH_DROP(WshSpend, [](lean_object* o) { lean_dec(o); });

// Runs the target called `target` (Lean/Fuzz.lean) on these bytes. Bails when the parser refused the input, which
// is not a finding; reports the invariant as a failed check when the parser took the input and broke it.
void winnow_check(const char* target, const uint8_t* data, size_t size);

// What a call of Lean/TestKit/Stitch.lean made, from the `IO (Outcome α)` it returned. Bails when the wallet
// refused (by the refusal's name); reports a failed check when something that must hold did not.
lean_object* winnow_made(lean_object* result);

// An object handed to Lean, which takes a reference of its own: the pool keeps its.
inline lean_object* winnow_lend(lean_object* object) {
    lean_inc(object);
    return object;
}

// Bytes as a Lean ByteArray.
lean_object* winnow_bytes(const uint8_t* data, size_t size);

// mantissa × 10^exponent: amounts spread over every size, from a thousand sats to most of the coins there are.
inline uint64_t winnow_amount(uint64_t mantissa, unsigned exponent) {
    uint64_t amount = mantissa;
    for (unsigned i = 0; i < exponent; i++) amount *= 10;
    return amount;
}
