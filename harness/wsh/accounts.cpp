// SegWit v0 accounts, wsh(sortedmulti(k, KEY, …)): a key given by itself, whose private half a key service
// holds, and extended keys this wallet and other members hold. The keys are the tests' own.
#include "../calls.hpp"

// `pick` chooses the threshold among the 1 + `extended` keys.
New<WshAccount> wsh_account(Range<0, 3> pick, Range<1, 3> extended) {
    return winnow_made(winnow_stitch_segwit_account(pick, extended));
}
STITCH_ENDPOINT(wsh_account);

// The account read back from the descriptor it is written as: the same descriptor, the same addresses.
void wsh_reread(Borrow<WshAccount> account, Range<0, 9> index) {
    lean_dec(winnow_made(winnow_stitch_reread(winnow_lend(account), index)));
}
STITCH_ENDPOINT(wsh_reread);

// A first coin: mantissa × 10^exponent sats to the account's address at (chain, index), in a block at `height`
// (0: not in one yet), by a transaction `salt` tells from the others.
New<WshCoins> wsh_fund(Borrow<WshAccount> account, Range<1, 9999> mantissa, Range<3, 11> exponent,
                             OneOf<0, 1> chain, Range<0, 9> index, Range<0, 100000> height, Bool coinbase, U8 salt) {
    return winnow_made(winnow_stitch_fund(winnow_lend(account), winnow_amount(mantissa, exponent), chain, index,
                                          height, coinbase, salt));
}
STITCH_ENDPOINT(wsh_fund);

// The same coins and one more.
New<WshCoins> wsh_fund_more(Borrow<WshCoins> coins, Range<1, 9999> mantissa, Range<3, 11> exponent,
                                  OneOf<0, 1> chain, Range<0, 9> index, Range<0, 100000> height, Bool coinbase,
                                  U8 salt) {
    return winnow_made(winnow_stitch_fund_more(winnow_lend(coins), winnow_amount(mantissa, exponent), chain, index,
                                               height, coinbase, salt));
}
STITCH_ENDPOINT(wsh_fund_more);
