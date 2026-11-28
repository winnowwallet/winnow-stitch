// The Lean runtime, started once, and the one call every target goes through.
#include "objects.hpp"

#include <lean/lean.h>

#include <cstdlib>
#include <cstring>
#include <set>
#include <string>

extern "C" {
// What the `main` Lean writes for an executable calls before anything else (Lean/.lake/build/ir/Fuzz.c).
char** lean_setup_args(int argc, char** argv);
lean_object* initialize_winnow_Fuzz(uint8_t builtin);
// `checkForeign` in Lean/Fuzz.lean: an `IO String`, both arguments owned.
lean_object* winnow_fuzz_check(lean_object* name, lean_object* data);
// `warmCall` in Lean/TestKit/Stitch.lean, `warmWalletCall` in Lean/TestKit/StitchWallet.lean.
lean_object* winnow_stitch_warm();
lean_object* winnow_stitch_warm_wallet();
}

STITCH_INIT {
    // The image sets this too; a run outside it must not lose every panic.
    setenv("LEAN_ABORT_ON_PANIC", "1", 1);
    static char name[] = "winnow-fuzz";
    static char* arguments[] = {name, nullptr};
    lean_setup_args(1, arguments);
    lean_object* started = initialize_winnow_Fuzz(1);
    lean_io_mark_end_initialization();
    if (!lean_io_result_is_ok(started)) {
        lean_io_result_show_error(started);
        abort();
    }
    lean_dec_ref(started);
    // The test masters, each 2048 rounds of PBKDF2: made here once, so that no program pays for one.
    lean_dec(winnow_made(winnow_stitch_warm()));
    lean_dec(winnow_made(winnow_stitch_warm_wallet()));
}

lean_object* winnow_bytes(const uint8_t* data, size_t size) {
    lean_object* bytes = lean_alloc_sarray(1, size, size);
    if (size != 0) memcpy(lean_sarray_cptr(bytes), data, size);
    return bytes;
}

lean_object* winnow_made(lean_object* result) {
    if (!lean_io_result_is_ok(result)) {
        // `run` catches what a call throws, so this is the harness itself failing.
        lean_io_result_show_error(result);
        abort();
    }
    // Outcome: refused (0), broken (1), made (2), one field each.
    lean_object* outcome = lean_io_result_take_value(result);
    unsigned kind = lean_obj_tag(outcome);
    lean_object* field = lean_ctor_get(outcome, 0);
    lean_inc(field);
    lean_dec(outcome);
    if (kind == 2) return field;
    std::string said = lean_string_cstr(field);
    lean_dec(field);
    if (kind == 0) {
        // A bail's reason keys the probe's statistics: one string per refusal, kept for good.
        static std::set<std::string> reasons;
        stitch::bail(reasons.insert(said).first->c_str());
    }
    // The first line names the finding, and is what findings are grouped by; what follows it says which
    // coin or which field, for a trace.
    size_t line = said.find('\n');
    if (line != std::string::npos) stitch::log("%s", said.c_str() + line + 1);
    stitch::check(false, said.substr(0, line).c_str());
    abort();
}

void winnow_check(const char* target, const uint8_t* data, size_t size) {
    lean_object* result = winnow_fuzz_check(lean_mk_string(target), winnow_bytes(data, size));
    if (!lean_io_result_is_ok(result)) {
        // `foreign` catches what a check throws, so this is the harness itself failing.
        lean_io_result_show_error(result);
        abort();
    }
    std::string said = lean_string_cstr(lean_io_result_get_value(result));
    lean_dec_ref(result);
    stitch::require(!said.empty(), "refused");
    if (said != "+") {
        std::string what = std::string(target) + ": " + said;
        stitch::check(false, what.c_str());
    }
}
