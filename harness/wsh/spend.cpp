// A SegWit v0 account's spend. The PSBT is someone else's: the wallet reviews it, signs it and finalizes it.
#include "../calls.hpp"

// A version 2 PSBT spending every coin: `percent` hundredths of what they hold outside the account (or to its
// own receive address when `to_self`), the rest less the fee to its change address.
New<WshSpend> wsh_spend(Borrow<WshCoins> coins, Range<1, 105> percent, Range<1, 200> fee_rate,
                              Range<0, 70000> ahead, Range<0, 9> change_index, Bool to_self) {
    return winnow_made(
        winnow_stitch_create_spend(winnow_lend(coins), percent, fee_rate, ahead, 0, change_index, to_self));
}
STITCH_ENDPOINT(wsh_spend);

// Members sign with their extended keys, one after another: each flag is one holder, and after them one who
// holds none of the account's keys.
New<WshSpend> wsh_sign(Borrow<WshSpend> spend, Flags<1, 2, 4, 8, 16> who, U8 aux) {
    return winnow_made(winnow_stitch_sign(winnow_lend(spend), who, aux));
}
STITCH_ENDPOINT(wsh_sign);

// The key the account names by itself signs every input, as a key service would: signatures made elsewhere and
// written into the PSBT.
New<WshSpend> wsh_sign_fixed(Borrow<WshSpend> spend) {
    return winnow_made(winnow_stitch_sign_fixed(winnow_lend(spend), 0, 0, true));
}
STITCH_ENDPOINT(wsh_sign_fixed);

// That key signs one input and no other: it has not signed the spend until it has signed them all.
New<WshSpend> wsh_sign_fixed_one(Borrow<WshSpend> spend, Range<0, 5> input) {
    return winnow_made(winnow_stitch_sign_fixed(winnow_lend(spend), input, 0, false));
}
STITCH_ENDPOINT(wsh_sign_fixed_one);

// A signature under that key that must not be counted, on one input: high s (1), SIGHASH_NONE (2), no hash
// type (3), another key's (4), a changed byte (5).
New<WshSpend> wsh_sign_fixed_badly(Borrow<WshSpend> spend, Range<0, 5> input, Range<1, 5> how) {
    return winnow_made(winnow_stitch_sign_fixed(winnow_lend(spend), input, how, false));
}
STITCH_ENDPOINT(wsh_sign_fixed_badly);

// The signatures of two copies of a spend in one.
New<WshSpend> wsh_combine(Borrow<WshSpend> a, Borrow<WshSpend> b) {
    return winnow_made(winnow_stitch_combine(winnow_lend(a), winnow_lend(b)));
}
STITCH_ENDPOINT(wsh_combine);

// Written and read back: as bytes (0), as Base64 (1), as a version 0 PSBT in Base64 (2).
New<WshSpend> wsh_travel(Borrow<WshSpend> spend, Range<0, 2> form) {
    return winnow_made(winnow_stitch_travel(winnow_lend(spend), form));
}
STITCH_ENDPOINT(wsh_travel);

// The review, held to the transaction it is a review of.
void wsh_review(Borrow<WshSpend> spend) {
    lean_dec(winnow_made(winnow_stitch_review(winnow_lend(spend))));
}
STITCH_ENDPOINT(wsh_review);

// Finalized and extracted. A transaction that comes out is judged as a node would judge it.
void wsh_finalize(Borrow<WshSpend> spend) {
    lean_dec(winnow_made(winnow_stitch_finalize(winnow_lend(spend))));
}
STITCH_ENDPOINT(wsh_finalize);
