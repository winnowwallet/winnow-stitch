// Taproot accounts: one producer for each kind the wallet makes. The keys are the tests' own. `pick` chooses the
// threshold among the keys there are, so every account asked for is one the wallet can make.
#include "../calls.hpp"

// tr(NUMS, sortedmulti_a(threshold, count keys)).
New<Account> taproot_account(Range<0, 3> pick, Range<2, 4> count) {
    return winnow_made(winnow_stitch_taproot_account(pick, count));
}
STITCH_ENDPOINT(taproot_account);

// The same, with a leaf some of the same signers can spend on once a coin is `blocks` old.
New<Account> timelocked_account(Range<0, 3> pick, Range<2, 4> count, Range<0, 3> recovery_pick,
                                Range<1, 65535> blocks) {
    return winnow_made(winnow_stitch_timelocked_account(pick, count, recovery_pick, blocks));
}
STITCH_ENDPOINT(timelocked_account);

// The same, with a leaf some of `recovery_count` other keys can spend on after `blocks`.
New<Account> recovery_keys_account(Range<0, 3> pick, Range<2, 4> count, Range<0, 2> recovery_pick,
                                   Range<1, 3> recovery_count, Range<1, 65535> blocks) {
    return winnow_made(winnow_stitch_recovery_keys_account(pick, count, recovery_pick, recovery_count, blocks));
}
STITCH_ENDPOINT(recovery_keys_account);

// The account read back from the descriptor it is written as: the same descriptor, the same addresses.
void reread(Borrow<Account> account, Range<0, 9> index) {
    lean_dec(winnow_made(winnow_stitch_reread(winnow_lend(account), index)));
}
STITCH_ENDPOINT(reread);

// A first coin: mantissa × 10^exponent sats to the account's address at (chain, index), in a block at `height`
// (0: not in one yet), by a transaction `salt` tells from the others.
New<Coins> fund(Borrow<Account> account, Range<1, 9999> mantissa, Range<3, 11> exponent, OneOf<0, 1> chain,
                Range<0, 9> index, Range<0, 100000> height, Bool coinbase, U8 salt) {
    return winnow_made(winnow_stitch_fund(winnow_lend(account), winnow_amount(mantissa, exponent), chain, index,
                                          height, coinbase, salt));
}
STITCH_ENDPOINT(fund);

// The same coins and one more.
New<Coins> fund_more(Borrow<Coins> coins, Range<1, 9999> mantissa, Range<3, 11> exponent, OneOf<0, 1> chain,
                     Range<0, 9> index, Range<0, 100000> height, Bool coinbase, U8 salt) {
    return winnow_made(winnow_stitch_fund_more(winnow_lend(coins), winnow_amount(mantissa, exponent), chain, index,
                                               height, coinbase, salt));
}
STITCH_ENDPOINT(fund_more);
