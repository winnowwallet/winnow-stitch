#!/usr/bin/env python3
"""Probes out-of-bounds ByteArray.get!, ByteArray.set!, and bracket indexing b[i]!
under LEAN_ABORT_ON_PANIC=1 across installed Lean toolchains.

Documents upstream leanprover/lean4#16535 / PR #16545: prior to v4.38.0-rc1, the function forms
ByteArray.get! (returns 0) and ByteArray.set! (no-op) do not abort out of range, whereas bracket
indexing b[i]! aborts on every tested toolchain.
"""
import json, os, platform, subprocess, tempfile

ELAN_HOME = os.environ.get("ELAN_HOME", os.path.expanduser("~/.elan"))
CANDIDATES = [
    ("leanprover/lean4:v4.35.0", "leanprover--lean4---v4.35.0"),
    ("leanprover/lean4:v4.37.0", "leanprover--lean4---v4.37.0"),
    ("leanplusplus/lean4:v4.38.0-lnpp.3", "leanplusplus--lean4---v4.38.0-lnpp.3"),
]
OUT_JSON = os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(__file__))), "results", "bytearray_get_probe.json")

PROBES = {
    "bytearray_get_bang": 'def main : IO Unit := IO.println s!"val={ByteArray.empty.get! 0}"\n',
    "bytearray_bracket_bang": 'def main : IO Unit := IO.println s!"val={ByteArray.empty[0]!}"\n',
    "bytearray_set_bang": 'def main : IO Unit := IO.println s!"sz={(ByteArray.empty.set! 0 42).size}"\n',
    "array_bracket_bang": 'def main : IO Unit := IO.println s!"val={(#[] : Array UInt8)[0]!}"\n',
}

results = []
with tempfile.TemporaryDirectory() as tmp:
    for tc_name, tc_dir in CANDIDATES:
        bin_dir = os.path.join(ELAN_HOME, "toolchains", tc_dir, "bin")
        lean_bin = os.path.join(bin_dir, "lean")
        leanc_bin = os.path.join(bin_dir, "leanc")
        if not os.path.exists(lean_bin):
            continue
        ver = subprocess.run([lean_bin, "--version"], capture_output=True, text=True, check=True).stdout.strip()
        for pname, src in PROBES.items():
            pdir = os.path.join(tmp, tc_dir, pname)
            os.makedirs(pdir, exist_ok=True)
            lean_file = os.path.join(pdir, "Main.lean")
            c_file = os.path.join(pdir, "Main.c")
            exe_file = os.path.join(pdir, "main")
            with open(lean_file, "w") as f:
                f.write(src)
            subprocess.run([lean_bin, "-R", pdir, lean_file, "-c", c_file], check=True, cwd=pdir)
            subprocess.run([leanc_bin, c_file, "-o", exe_file], check=True, cwd=pdir)
            env = os.environ.copy()
            env["LEAN_ABORT_ON_PANIC"] = "1"
            r = subprocess.run([exe_file], env=env, capture_output=True, text=True)
            aborted = r.returncode < 0 or r.returncode == 134
            rec = {
                "toolchain": tc_name,
                "version_banner": ver,
                "probe": pname,
                "returncode": r.returncode,
                "aborted": aborted,
                "stdout": r.stdout.strip(),
                "stderr": r.stderr.strip(),
            }
            results.append(rec)
            print(f"{tc_name:34s} {pname:24s} rc={r.returncode:4d} aborted={str(aborted):5s} out={rec['stdout']!r} err={rec['stderr'][:60]!r}")

payload = {
    "meta": {
        "platform": platform.platform(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "env": {"LEAN_ABORT_ON_PANIC": "1"},
    },
    "results": results,
}
with open(OUT_JSON, "w") as f:
    json.dump(payload, f, indent=2)
print("Saved:", OUT_JSON)
