// A Taproot account's spend, from the PSBT nobody has signed to the transaction.
#include "../calls.hpp"

// A spend of `percent` hundredths of what the coins hold, `ahead` blocks after the newest of them: outside the
// account, or to its own receive address when `to_self`. `path` picks among the account's ways to spend (its
// signers' leaf, then its recovery leaf if it has one). The wallet selects the coins and builds the PSBT.
New<Spend> create_spend(Borrow<Coins> coins, Range<1, 105> percent, Range<1, 200> fee_rate, Range<0, 70000> ahead,
                        Range<0, 3> path, Range<0, 9> change_index, Bool to_self) {
    return winnow_made(
        winnow_stitch_create_spend(winnow_lend(coins), percent, fee_rate, ahead, path, change_index, to_self));
}
STITCH_ENDPOINT(create_spend);

// Members sign, one after another: each flag is one holder of the account's keys, in the order the account was
// made with (signers, then any recovery keys), and after them one who holds none.
New<Spend> sign(Borrow<Spend> spend, Flags<1, 2, 4, 8, 16, 32, 64, 128> who, U8 aux) {
    return winnow_made(winnow_stitch_sign(winnow_lend(spend), who, aux));
}
STITCH_ENDPOINT(sign);

// The signatures of two copies of a spend in one.
New<Spend> combine(Borrow<Spend> a, Borrow<Spend> b) {
    return winnow_made(winnow_stitch_combine(winnow_lend(a), winnow_lend(b)));
}
STITCH_ENDPOINT(combine);

// Written and read back: as bytes (0), as Base64 (1), as a version 0 PSBT in Base64 (2).
New<Spend> travel(Borrow<Spend> spend, Range<0, 2> form) {
    return winnow_made(winnow_stitch_travel(winnow_lend(spend), form));
}
STITCH_ENDPOINT(travel);

// The review, held to the transaction it is a review of.
void review(Borrow<Spend> spend) {
    lean_dec(winnow_made(winnow_stitch_review(winnow_lend(spend))));
}
STITCH_ENDPOINT(review);

// Finalized and extracted. A transaction that comes out is judged as a node would judge it.
void finalize(Borrow<Spend> spend) {
    lean_dec(winnow_made(winnow_stitch_finalize(winnow_lend(spend))));
}
STITCH_ENDPOINT(finalize);
