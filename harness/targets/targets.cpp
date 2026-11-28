// Written by ../../gen from Lean/Fuzz.lean's targets. Do not edit: change the targets and run it again.
#include "../objects.hpp"

void address(Bytes<16384, Address> data) {
    winnow_check("address", data.data(), data.size());
}
STITCH_ENDPOINT(address);

void address_program(Bytes<16384, AddressProgram> data) {
    winnow_check("address-program", data.data(), data.size());
}
STITCH_ENDPOINT(address_program);

void block(Bytes<16384, Block> data) {
    winnow_check("block", data.data(), data.size());
}
STITCH_ENDPOINT(block);

void broadcast_store(Bytes<16384, BroadcastStore> data) {
    winnow_check("broadcast-store", data.data(), data.size());
}
STITCH_ENDPOINT(broadcast_store);

void census(Bytes<16384, Census> data) {
    winnow_check("census", data.data(), data.size());
}
STITCH_ENDPOINT(census);

void control_block(Bytes<16384, ControlBlock> data) {
    winnow_check("control-block", data.data(), data.size());
}
STITCH_ENDPOINT(control_block);

void descriptor(Bytes<16384, Descriptor> data) {
    winnow_check("descriptor", data.data(), data.size());
}
STITCH_ENDPOINT(descriptor);

void device_sync(Bytes<16384, DeviceSync> data) {
    winnow_check("device-sync", data.data(), data.size());
}
STITCH_ENDPOINT(device_sync);

void dns_json(Bytes<16384, DnsJson> data) {
    winnow_check("dns-json", data.data(), data.size());
}
STITCH_ENDPOINT(dns_json);

void ecdsa_der(Bytes<16384, EcdsaDer> data) {
    winnow_check("ecdsa-der", data.data(), data.size());
}
STITCH_ENDPOINT(ecdsa_der);

void ecdsa_sign(Bytes<16384, EcdsaSign> data) {
    winnow_check("ecdsa-sign", data.data(), data.size());
}
STITCH_ENDPOINT(ecdsa_sign);

void ecdsa_verify(Bytes<16384, EcdsaVerify> data) {
    winnow_check("ecdsa-verify", data.data(), data.size());
}
STITCH_ENDPOINT(ecdsa_verify);

void filter(Bytes<16384, Filter> data) {
    winnow_check("filter", data.data(), data.size());
}
STITCH_ENDPOINT(filter);

void framing(Bytes<16384, Framing> data) {
    winnow_check("framing", data.data(), data.size());
}
STITCH_ENDPOINT(framing);

void funding_sources(Bytes<16384, FundingSources> data) {
    winnow_check("funding-sources", data.data(), data.size());
}
STITCH_ENDPOINT(funding_sources);

void import_bundle(Bytes<16384, Import> data) {
    winnow_check("import", data.data(), data.size());
}
STITCH_ENDPOINT(import_bundle);

void ledger_commands(Bytes<16384, LedgerCommands> data) {
    winnow_check("ledger-commands", data.data(), data.size());
}
STITCH_ENDPOINT(ledger_commands);

void ledger_frames(Bytes<16384, LedgerFrames> data) {
    winnow_check("ledger-frames", data.data(), data.size());
}
STITCH_ENDPOINT(ledger_frames);

void messages(Bytes<16384, Messages> data) {
    winnow_check("messages", data.data(), data.size());
}
STITCH_ENDPOINT(messages);

void persisted_peers(Bytes<16384, PersistedPeers> data) {
    winnow_check("persisted-peers", data.data(), data.size());
}
STITCH_ENDPOINT(persisted_peers);

void person_paste(Bytes<16384, PersonPaste> data) {
    winnow_check("person-paste", data.data(), data.size());
}
STITCH_ENDPOINT(person_paste);

void psbt(Bytes<16384, Psbt> data) {
    winnow_check("psbt", data.data(), data.size());
}
STITCH_ENDPOINT(psbt);

void range_scan(Bytes<16384, RangeScan> data) {
    winnow_check("range-scan", data.data(), data.size());
}
STITCH_ENDPOINT(range_scan);

void schnorr_sign(Bytes<16384, SchnorrSign> data) {
    winnow_check("schnorr-sign", data.data(), data.size());
}
STITCH_ENDPOINT(schnorr_sign);

void secpct_arithmetic(Bytes<16384, SecpctArithmetic> data) {
    winnow_check("secpct-arithmetic", data.data(), data.size());
}
STITCH_ENDPOINT(secpct_arithmetic);

void segwit_descriptor(Bytes<16384, SegwitDescriptor> data) {
    winnow_check("segwit-descriptor", data.data(), data.size());
}
STITCH_ENDPOINT(segwit_descriptor);

void segwit_spend(Bytes<16384, SegwitSpend> data) {
    winnow_check("segwit-spend", data.data(), data.size());
}
STITCH_ENDPOINT(segwit_spend);

void silent_payment_address(Bytes<16384, SilentPaymentAddress> data) {
    winnow_check("silent-payment-address", data.data(), data.size());
}
STITCH_ENDPOINT(silent_payment_address);

void silent_payment_keys(Bytes<16384, SilentPaymentKeys> data) {
    winnow_check("silent-payment-keys", data.data(), data.size());
}
STITCH_ENDPOINT(silent_payment_keys);

void transaction(Bytes<16384, Transaction> data) {
    winnow_check("transaction", data.data(), data.size());
}
STITCH_ENDPOINT(transaction);

void wallet_state(Bytes<16384, WalletState> data) {
    winnow_check("wallet-state", data.data(), data.size());
}
STITCH_ENDPOINT(wallet_state);
