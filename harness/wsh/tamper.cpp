// What a hostile co-signer, or whoever made the PSBT, can do to it. `map` picks among the PSBT's maps (the
// globals, each input, each output) and `entry` among that map's pairs. A result the wallet does not read
// back from bytes is no spend, and the call bails.
#include "../calls.hpp"

// One pair taken out.
New<WshSpend> wsh_tamper_drop(Borrow<WshSpend> spend, Range<0, 15> map, Range<0, 31> entry) {
    return winnow_made(winnow_stitch_tamper_drop(winnow_lend(spend), map, entry));
}
STITCH_ENDPOINT(wsh_tamper_drop);

// One bit of one pair's value changed, or of its key.
New<WshSpend> wsh_tamper_flip(Borrow<WshSpend> spend, Range<0, 15> map, Range<0, 31> entry, U16 byte,
                                    Range<0, 7> bit, Bool in_key) {
    return winnow_made(winnow_stitch_tamper_flip(winnow_lend(spend), map, entry, byte, bit, in_key));
}
STITCH_ENDPOINT(wsh_tamper_flip);

// One pair written into another map as well.
New<WshSpend> wsh_tamper_copy(Borrow<WshSpend> spend, Range<0, 15> from_map, Range<0, 31> entry,
                                    Range<0, 15> to_map) {
    return winnow_made(winnow_stitch_tamper_copy(winnow_lend(spend), from_map, entry, to_map));
}
STITCH_ENDPOINT(wsh_tamper_copy);

// A pair of the maker's own.
New<WshSpend> wsh_tamper_set(Borrow<WshSpend> spend, Range<0, 15> map, Bytes<64> key, Bytes<256> value) {
    return winnow_made(winnow_stitch_tamper_set(winnow_lend(spend), map, winnow_bytes(key.data(), key.size()),
                                                winnow_bytes(value.data(), value.size())));
}
STITCH_ENDPOINT(wsh_tamper_set);
