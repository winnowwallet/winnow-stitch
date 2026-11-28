// One wallet, and the chain and mempool it lives beside. Every call changes the wallet and a model of the
// chain and the mempool together, and then holds the wallet to the model: the coins it counts are the ones the
// transactions in the chain and the mempool give it, no more and no fewer (Lean/TestKit/StitchWallet.lean).
#include "../calls.hpp"

// A wallet nothing has paid, at a chain 100 blocks long.
New<Wallet> new_wallet() {
    return winnow_made(winnow_stitch_new_wallet());
}
STITCH_ENDPOINT(new_wallet);

// A wallet that a block has paid mantissa × 10^exponent sats and that has sent `percent` hundredths of it on:
// a send in the mempool, for a block to take, a fee bump to replace or a rival to beat.
New<Wallet> wallet_with_a_send(Range<1, 9999> mantissa, Range<4, 8> exponent, Range<1, 95> percent,
                               Range<1, 100> fee_rate, Bool to_self) {
    return winnow_made(
        winnow_stitch_wallet_with_a_send(winnow_amount(mantissa, exponent), percent, fee_rate, to_self));
}
STITCH_ENDPOINT(wallet_with_a_send);

// A block with a transaction from outside paying the wallet mantissa × 10^exponent sats at (chain, index), and
// half as much again at the next index when `twice`.
void wallet_receive(Borrow<Wallet> wallet, Range<1, 9999> mantissa, Range<3, 8> exponent, OneOf<0, 1> chain,
                    Range<0, 5> index, Bool twice, Bool coinbase) {
    lean_dec(winnow_made(winnow_stitch_wallet_receive(winnow_lend(wallet), winnow_amount(mantissa, exponent), chain,
                                                      index, twice, coinbase)));
}
STITCH_ENDPOINT(wallet_receive);

// Blocks with nothing of the wallet's in them: a coinbase payment needs a hundred.
void wallet_mine(Borrow<Wallet> wallet, Range<1, 120> blocks) {
    lean_dec(winnow_made(winnow_stitch_wallet_mine(winnow_lend(wallet), blocks)));
}
STITCH_ENDPOINT(wallet_mine);

// The wallet sends `percent` hundredths of what it can spend: outside, or to its own address when `to_self`.
void wallet_send(Borrow<Wallet> wallet, Range<1, 105> percent, Range<1, 100> fee_rate, Bool to_self) {
    lean_dec(winnow_made(winnow_stitch_wallet_send(winnow_lend(wallet), percent, fee_rate, to_self)));
}
STITCH_ENDPOINT(wallet_send);

// A block takes one of the mempool's transactions (`pick`), with the ones it spends from.
void wallet_confirm(Borrow<Wallet> wallet, Range<0, 7> pick) {
    lean_dec(winnow_made(winnow_stitch_wallet_confirm(winnow_lend(wallet), pick)));
}
STITCH_ENDPOINT(wallet_confirm);

// The wallet replaces one of its pending sends with one paying `extra` sat/vB more.
void wallet_bump(Borrow<Wallet> wallet, Range<0, 7> pick, Range<1, 50> extra) {
    lean_dec(winnow_made(winnow_stitch_wallet_bump(winnow_lend(wallet), pick, extra)));
}
STITCH_ENDPOINT(wallet_bump);

// A block takes another spend of a coin that one of the mempool's transactions spends: one made outside the
// wallet, which pays the wallet a part back when `pays_us`, as a second device with the same keys would, and
// leaves the miner half the coin when `overpays`.
void wallet_conflict(Borrow<Wallet> wallet, Range<0, 7> pick, Range<0, 7> input, Bool pays_us, Bool overpays) {
    lean_dec(winnow_made(winnow_stitch_wallet_conflict(winnow_lend(wallet), pick, input, pays_us, overpays)));
}
STITCH_ENDPOINT(wallet_conflict);

// The chain loses its last blocks to a longer one with none of their transactions in it. `depth` picks among
// the depths there are: down to the wallet's first block, and no deeper than the wallet remembers spent coins.
void wallet_roll_back(Borrow<Wallet> wallet, Range<0, 129> depth) {
    lean_dec(winnow_made(winnow_stitch_wallet_roll_back(winnow_lend(wallet), depth)));
}
STITCH_ENDPOINT(wallet_roll_back);

// A block has again a payment that a reorganisation took away.
void wallet_reconfirm(Borrow<Wallet> wallet, Range<0, 7> pick) {
    lean_dec(winnow_made(winnow_stitch_wallet_reconfirm(winnow_lend(wallet), pick)));
}
STITCH_ENDPOINT(wallet_reconfirm);
