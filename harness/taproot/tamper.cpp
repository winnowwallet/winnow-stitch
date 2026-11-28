// What a hostile co-signer can do to a PSBT before handing it back. `map` picks among the PSBT's maps (the
// globals, each input, each output) and `entry` among that map's pairs. A result the wallet does not read
// back from bytes is no spend, and the call bails.
#include "../calls.hpp"

// One pair taken out.
New<Spend> tamper_drop(Borrow<Spend> spend, Range<0, 15> map, Range<0, 31> entry) {
    return winnow_made(winnow_stitch_tamper_drop(winnow_lend(spend), map, entry));
}
STITCH_ENDPOINT(tamper_drop);

// One bit of one pair's value changed, or of its key.
New<Spend> tamper_flip(Borrow<Spend> spend, Range<0, 15> map, Range<0, 31> entry, U16 byte, Range<0, 7> bit,
                       Bool in_key) {
    return winnow_made(winnow_stitch_tamper_flip(winnow_lend(spend), map, entry, byte, bit, in_key));
}
STITCH_ENDPOINT(tamper_flip);

// One pair written into another map as well.
New<Spend> tamper_copy(Borrow<Spend> spend, Range<0, 15> from_map, Range<0, 31> entry, Range<0, 15> to_map) {
    return winnow_made(winnow_stitch_tamper_copy(winnow_lend(spend), from_map, entry, to_map));
}
STITCH_ENDPOINT(tamper_copy);

// A pair of the co-signer's own making.
New<Spend> tamper_set(Borrow<Spend> spend, Range<0, 15> map, Bytes<64> key, Bytes<256> value) {
    return winnow_made(winnow_stitch_tamper_set(winnow_lend(spend), map, winnow_bytes(key.data(), key.size()),
                                                winnow_bytes(value.data(), value.size())));
}
STITCH_ENDPOINT(tamper_set);
