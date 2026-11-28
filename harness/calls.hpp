// The calls of Lean/TestKit/Stitch.lean, as Lean exports them. Each returns an `IO (Outcome α)` for winnow_made,
// and takes its objects owned (winnow_lend).
#pragma once
#include "objects.hpp"

extern "C" {
lean_object* winnow_stitch_taproot_account(uint32_t pick, uint32_t count);
lean_object* winnow_stitch_timelocked_account(uint32_t pick, uint32_t count, uint32_t recovery_pick, uint32_t blocks);
lean_object* winnow_stitch_recovery_keys_account(uint32_t pick, uint32_t count, uint32_t recovery_pick,
                                                 uint32_t recovery_count, uint32_t blocks);
lean_object* winnow_stitch_segwit_account(uint32_t pick, uint32_t extended);
lean_object* winnow_stitch_reread(lean_object* account, uint32_t index);
lean_object* winnow_stitch_fund(lean_object* account, uint64_t amount, uint8_t chain, uint32_t index, uint32_t height,
                                uint8_t coinbase, uint8_t salt);
lean_object* winnow_stitch_fund_more(lean_object* coins, uint64_t amount, uint8_t chain, uint32_t index, uint32_t height,
                                     uint8_t coinbase, uint8_t salt);
lean_object* winnow_stitch_create_spend(lean_object* coins, uint32_t percent, uint32_t fee_rate, uint32_t ahead,
                                        uint32_t path, uint32_t change_index, uint8_t to_self);
lean_object* winnow_stitch_sign(lean_object* spend, uint32_t who, uint8_t aux);
lean_object* winnow_stitch_sign_fixed(lean_object* spend, uint32_t input, uint8_t alter, uint8_t every);
lean_object* winnow_stitch_combine(lean_object* a, lean_object* b);
lean_object* winnow_stitch_travel(lean_object* spend, uint8_t form);
lean_object* winnow_stitch_tamper_drop(lean_object* spend, uint32_t map, uint32_t entry);
lean_object* winnow_stitch_tamper_flip(lean_object* spend, uint32_t map, uint32_t entry, uint32_t byte, uint8_t bit,
                                       uint8_t in_key);
lean_object* winnow_stitch_tamper_copy(lean_object* spend, uint32_t from_map, uint32_t entry, uint32_t to_map);
lean_object* winnow_stitch_tamper_set(lean_object* spend, uint32_t map, lean_object* key, lean_object* value);
lean_object* winnow_stitch_finalize(lean_object* spend);
lean_object* winnow_stitch_review(lean_object* spend);

// Lean/TestKit/StitchWallet.lean
lean_object* winnow_stitch_new_wallet();
lean_object* winnow_stitch_wallet_with_a_send(uint64_t amount, uint32_t percent, uint32_t fee_rate, uint8_t to_self);
lean_object* winnow_stitch_wallet_receive(lean_object* wallet, uint64_t amount, uint8_t chain, uint32_t index,
                                          uint8_t twice, uint8_t coinbase);
lean_object* winnow_stitch_wallet_mine(lean_object* wallet, uint32_t count);
lean_object* winnow_stitch_wallet_send(lean_object* wallet, uint32_t percent, uint32_t fee_rate, uint8_t to_self);
lean_object* winnow_stitch_wallet_confirm(lean_object* wallet, uint32_t pick);
lean_object* winnow_stitch_wallet_bump(lean_object* wallet, uint32_t pick, uint32_t extra);
lean_object* winnow_stitch_wallet_conflict(lean_object* wallet, uint32_t pick, uint32_t input, uint8_t pays_us,
                                           uint8_t overpays);
lean_object* winnow_stitch_wallet_roll_back(lean_object* wallet, uint32_t pick);
lean_object* winnow_stitch_wallet_reconfirm(lean_object* wallet, uint32_t pick);
}
