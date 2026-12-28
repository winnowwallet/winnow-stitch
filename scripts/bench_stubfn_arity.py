#!/usr/bin/env python3
"""Synthetic StubFn arity benchmark on stock leanprover/lean4:v4.35.0 and v4.37.0.

Measures mixed-scalar stubs (cycling Between, Bool, Pick, Flags, UInt32 — matching real harness
endpoints) and homogeneous Between stubs across k in [1, 2, 4, 6, 8, 10] for 12 variants that
isolate the exact compiled call-site cause of Lean's exponential-like generated-C blowup, plus
high-arity heartbeat-limit checks (k=11..14, k=24) and an `attribute [inline] Arg.spec` no-op check.
"""
import hashlib, json, os, platform, subprocess, tempfile, time

ELAN_HOME = os.environ.get("ELAN_HOME", os.path.expanduser("~/.elan"))
TOOLCHAINS = [
    ("leanprover/lean4:v4.35.0", os.path.join(ELAN_HOME, "toolchains", "leanprover--lean4---v4.35.0", "bin", "lean")),
    ("leanprover/lean4:v4.37.0", os.path.join(ELAN_HOME, "toolchains", "leanprover--lean4---v4.37.0", "bin", "lean")),
]
OUT_JSON = os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(__file__))), "results", "stubfn_arity_stock.json")

INLINE_READER_VARIANTS = {
    "original_inline_readers",
    "one_call_multitest",
    "one_call_let_after_bound_fx",
    "one_call_let_after",
    "one_call_three_tests_before",
    "one_call_pair_after",
    "one_call_tuple",
    "one_call_multitest_small0",
    "two_calls_inline_isobject_only",
}

def make_lib(variant: str) -> str:
    isobj_attr = "@[inline] " if variant in ("inline_isobject", "inline_isobject_no_argspec", "two_calls_inline_isobject_only") else ""
    spec_attr = "attribute [inline] Arg.spec\n" if variant == "inline_isobject" else ""
    inline_readers = variant in INLINE_READER_VARIANTS

    base = f"""
inductive Stop where
  | bail (why : String)
  | check (why : String)

structure Call where
  ctx : UInt64

inductive ArgSpec where
  | object (name : String) (take : Bool)
  | param (kind : UInt8) (max : UInt32) (signed : Bool) (lo hi : Int64)

{isobj_attr}def ArgSpec.isObject : ArgSpec → Bool
  | .object _ _ => true
  | .param .. => false

class Arg (a : Type) where
  spec : ArgSpec
  make : Call → UInt32 → IO a

class StubFn (phi : Type) where
  specs : Array ArgSpec
  run : phi → Call → UInt32 → UInt32 → IO (Except Stop Unit)

instance : StubFn (EIO Stop Unit) where
  specs := #[]
  run f _ _ _ := f.toBaseIO

structure Between (lo hi : Int) where
  val : Int

structure Pick (n : Nat) where
  val : Nat

structure Flags (n : Nat) where
  val : UInt64

@[extern "c_read_int"]
opaque cReadInt (ctx : UInt64) (idx : UInt32) (lo hi : Int64) : IO Int64

@[extern "c_read_u64"]
opaque cReadU64 (ctx : UInt64) (idx : UInt32) : IO UInt64
"""
    if inline_readers:
        readers = """
instance {lo hi : Int} : Arg (Between lo hi) where
  spec := .param 2 0 true (Int64.ofInt lo) (Int64.ofInt hi)
  make c idx := do
    let raw ← cReadInt c.ctx idx (Int64.ofInt lo) (Int64.ofInt hi)
    if hi <= lo then return ⟨lo⟩
    else
      let span : Nat := (hi - lo).toNat + 1
      return ⟨lo + Int.ofNat (raw.toInt.natAbs % span)⟩

instance : Arg Bool where
  spec := .param 1 0 false 0 1
  make c idx := do
    let raw ← cReadU64 c.ctx idx
    return (raw &&& 1) != 0

instance {n : Nat} : Arg (Pick n) where
  spec := .param 3 n.toUInt32 false 0 (Int64.ofNat n)
  make c idx := do
    let raw ← cReadU64 c.ctx idx
    if n == 0 then return ⟨0⟩
    else return ⟨raw.toNat % n⟩

instance {n : Nat} : Arg (Flags n) where
  spec := .param 4 n.toUInt32 false 0 0
  make c idx := do
    let raw ← cReadU64 c.ctx idx
    let mask : UInt64 := if n >= 64 then UInt64.ofNat 0xFFFFFFFFFFFFFFFF else (1 <<< n.toUInt64) - 1
    return ⟨raw &&& mask⟩

instance : Arg UInt32 where
  spec := .param 5 0 false 0 0
  make c idx := do
    let raw ← cReadU64 c.ctx idx
    return raw.toUInt32
"""
    else:
        readers = f"""
@[noinline] def readBetween (lo hi : Int) (c : Call) (idx : UInt32) : IO (Between lo hi) := do
  let raw ← cReadInt c.ctx idx (Int64.ofInt lo) (Int64.ofInt hi)
  if hi <= lo then return ⟨lo⟩
  else
    let span : Nat := (hi - lo).toNat + 1
    return ⟨lo + Int.ofNat (raw.toInt.natAbs % span)⟩

@[noinline] def readBool (c : Call) (idx : UInt32) : IO Bool := do
  let raw ← cReadU64 c.ctx idx
  return (raw &&& 1) != 0

@[noinline] def readPick (n : Nat) (c : Call) (idx : UInt32) : IO (Pick n) := do
  let raw ← cReadU64 c.ctx idx
  if n == 0 then return ⟨0⟩
  else return ⟨raw.toNat % n⟩

@[noinline] def readFlags (n : Nat) (c : Call) (idx : UInt32) : IO (Flags n) := do
  let raw ← cReadU64 c.ctx idx
  let mask : UInt64 := if n >= 64 then UInt64.ofNat 0xFFFFFFFFFFFFFFFF else (1 <<< n.toUInt64) - 1
  return ⟨raw &&& mask⟩

@[noinline] def readU32 (c : Call) (idx : UInt32) : IO UInt32 := do
  let raw ← cReadU64 c.ctx idx
  return raw.toUInt32

{spec_attr}instance {{lo hi : Int}} : Arg (Between lo hi) where
  spec := .param 2 0 true (Int64.ofInt lo) (Int64.ofInt hi)
  make c idx := readBetween lo hi c idx

instance : Arg Bool where
  spec := .param 1 0 false 0 1
  make c idx := readBool c idx

instance {{n : Nat}} : Arg (Pick n) where
  spec := .param 3 n.toUInt32 false 0 (Int64.ofNat n)
  make c idx := readPick n c idx

instance {{n : Nat}} : Arg (Flags n) where
  spec := .param 4 n.toUInt32 false 0 0
  make c idx := readFlags n c idx

instance : Arg UInt32 where
  spec := .param 5 0 false 0 0
  make c idx := readU32 c idx
"""

    if variant in ("original_inline_readers", "two_calls_noinline", "two_calls_inline_isobject_only"):
        step = """
instance [Arg a] [StubFn phi] : StubFn (a → phi) where
  specs := #[Arg.spec (a := a)] ++ StubFn.specs (phi := phi)
  run f c o p := do
    if (Arg.spec (a := a)).isObject then
      let x ← Arg.make (a := a) c o
      StubFn.run (f x) c (o + 1) p
    else
      let x ← Arg.make (a := a) c p
      StubFn.run (f x) c o (p + 1)
"""
    elif variant == "one_call_multitest":
        step = """
instance [Arg a] [StubFn phi] : StubFn (a → phi) where
  specs := #[Arg.spec (a := a)] ++ StubFn.specs (phi := phi)
  run f c o p := do
    let isObj := (Arg.spec (a := a)).isObject
    let x ← Arg.make (a := a) c (if isObj then o else p)
    StubFn.run (f x) c (if isObj then o + 1 else o) (if isObj then p else p + 1)
"""
    elif variant == "one_call_multitest_small0":
        step = """
set_option compiler.small 0 in
instance [Arg a] [StubFn phi] : StubFn (a → phi) where
  specs := #[Arg.spec (a := a)] ++ StubFn.specs (phi := phi)
  run f c o p := do
    let isObj := (Arg.spec (a := a)).isObject
    let x ← Arg.make (a := a) c (if isObj then o else p)
    StubFn.run (f x) c (if isObj then o + 1 else o) (if isObj then p else p + 1)
"""
    elif variant == "one_call_let_after_bound_fx":
        step = """
instance [Arg a] [StubFn phi] : StubFn (a → phi) where
  specs := #[Arg.spec (a := a)] ++ StubFn.specs (phi := phi)
  run f c o p := do
    let isObj := (Arg.spec (a := a)).isObject
    let x ← Arg.make (a := a) c (if isObj then o else p)
    let k := StubFn.run (f x)
    let o' := if isObj then o + 1 else o
    let p' := if isObj then p else p + 1
    k c o' p'
"""
    elif variant == "one_call_let_after":
        step = """
instance [Arg a] [StubFn phi] : StubFn (a → phi) where
  specs := #[Arg.spec (a := a)] ++ StubFn.specs (phi := phi)
  run f c o p := do
    let isObj := (Arg.spec (a := a)).isObject
    let x ← Arg.make (a := a) c (if isObj then o else p)
    let o' := if isObj then o + 1 else o
    let p' := if isObj then p else p + 1
    StubFn.run (f x) c o' p'
"""
    elif variant == "one_call_three_tests_before":
        step = """
instance [Arg a] [StubFn phi] : StubFn (a → phi) where
  specs := #[Arg.spec (a := a)] ++ StubFn.specs (phi := phi)
  run f c o p := do
    let isObj := (Arg.spec (a := a)).isObject
    let idx := if isObj then o else p
    let o' := if isObj then o + 1 else o
    let p' := if isObj then p else p + 1
    let x ← Arg.make (a := a) c idx
    StubFn.run (f x) c o' p'
"""
    elif variant == "one_call_pair_after":
        step = """
instance [Arg a] [StubFn phi] : StubFn (a → phi) where
  specs := #[Arg.spec (a := a)] ++ StubFn.specs (phi := phi)
  run f c o p := do
    let isObj := (Arg.spec (a := a)).isObject
    let x ← Arg.make (a := a) c (if isObj then o else p)
    let (o', p') := if isObj then (o + 1, p) else (o, p + 1)
    StubFn.run (f x) c o' p'
"""
    elif variant == "one_call_tuple":
        step = """
instance [Arg a] [StubFn phi] : StubFn (a → phi) where
  specs := #[Arg.spec (a := a)] ++ StubFn.specs (phi := phi)
  run f c o p := do
    let isObj := (Arg.spec (a := a)).isObject
    let (idx, o', p') := if isObj then (o, o + 1, p) else (p, o, p + 1)
    let x ← Arg.make (a := a) c idx
    StubFn.run (f x) c o' p'
"""
    elif variant == "noinline_helpers":
        step = """
@[noinline] def stepArgIdx (isObj : Bool) (o p : UInt32) : UInt32 × UInt32 × UInt32 :=
  if isObj then (o, o + 1, p) else (p, o, p + 1)

instance [Arg a] [StubFn phi] : StubFn (a → phi) where
  specs := #[Arg.spec (a := a)] ++ StubFn.specs (phi := phi)
  run f c o p := do
    let (idx, o', p') := stepArgIdx (Arg.spec (a := a)).isObject o p
    let x ← Arg.make (a := a) c idx
    StubFn.run (f x) c o' p'
"""
    elif variant in ("inline_isobject", "inline_isobject_no_argspec"):
        step = """
@[inline] def stepArgIdx (isObj : Bool) (o p : UInt32) : UInt32 × UInt32 × UInt32 :=
  if isObj then (o, o + 1, p) else (p, o, p + 1)

instance [Arg a] [StubFn phi] : StubFn (a → phi) where
  specs := #[Arg.spec (a := a)] ++ StubFn.specs (phi := phi)
  run f c o p := do
    let (idx, o', p') := stepArgIdx (Arg.spec (a := a)).isObject o p
    let x ← Arg.make (a := a) c idx
    StubFn.run (f x) c o' p'
"""
    else:
        raise ValueError(f"Unknown variant: {variant}")
    return base + readers + step

MIXED_TYPES = [
    ("Between 0 100", lambda i: f"a{i}.val"),
    ("Bool",          lambda i: f"(if a{i} then 1 else 0)"),
    ("Pick 7",        lambda i: f"Int.ofNat a{i}.val"),
    ("Flags 8",       lambda i: f"Int.ofNat a{i}.val.toNat"),
    ("UInt32",        lambda i: f"Int.ofNat a{i}.toNat"),
]

def make_harness(k: int, shape: str) -> str:
    params = []
    terms = []
    for i in range(k):
        ty, expr = MIXED_TYPES[i % len(MIXED_TYPES)] if shape == "mixed" else MIXED_TYPES[0]
        params.append(f"(a{i} : {ty})")
        terms.append(expr(i))
    return f"""import MLib

@[noinline] def sink (v : Int) : EIO Stop Unit := do
  if v == -1 then throw (.check "neg")

def ep{k} {" ".join(params)} : EIO Stop Unit := sink ({" + ".join(terms)})

def dispatch{k} (c : Call) : IO (Except Stop Unit) :=
  StubFn.run ep{k} c 0 0
"""

def worst_fn_lines(c_text: str) -> int:
    lines = c_text.splitlines()
    best = 0; cur = 0; in_fn = False; depth = 0
    for ln in lines:
        if not in_fn:
            if (ln.startswith("LEAN_EXPORT ") or ln.startswith("static ")) and "(" in ln and ln.rstrip().endswith("{"):
                in_fn = True; depth = ln.count("{") - ln.count("}"); cur = 1
        else:
            cur += 1; depth += ln.count("{") - ln.count("}")
            if depth <= 0:
                if cur > best: best = cur
                in_fn = False; cur = 0
    return best

variants = [
    "original_inline_readers",
    "two_calls_noinline",
    "one_call_multitest",
    "one_call_let_after_bound_fx",
    "one_call_let_after",
    "one_call_three_tests_before",
    "one_call_pair_after",
    "one_call_tuple",
    "one_call_multitest_small0",
    "two_calls_inline_isobject_only",
    "noinline_helpers",
    "inline_isobject",
    "inline_isobject_no_argspec",
]
arities = [1, 2, 4, 6, 8, 10]
heartbeat_probes = [
    ("original_inline_readers", [11, 12]),
    ("one_call_multitest", [11, 12]),
    ("two_calls_noinline", [11, 12]),
    ("two_calls_inline_isobject_only", [12, 13, 14]),
    ("one_call_let_after", [24]),
    ("one_call_tuple", [24]),
    ("noinline_helpers", [24]),
]

rows = []
hb_rows = []
c_hashes = {}

with tempfile.TemporaryDirectory() as tmp:
    for tc_name, tc_bin in TOOLCHAINS:
        print(f"=== {tc_name} ===", flush=True)
        vdirs = {}
        for v in variants:
            vdir = os.path.join(tmp, tc_name.replace("/", "_").replace(":", "_"), v)
            os.makedirs(vdir, exist_ok=True)
            vdirs[v] = vdir
            lib_lean = os.path.join(vdir, "MLib.lean")
            lib_olean = os.path.join(vdir, "MLib.olean")
            lib_c = os.path.join(vdir, "MLib.c")
            with open(lib_lean, "w") as f:
                f.write(make_lib(v))
            env = os.environ.copy()
            env["LEAN_PATH"] = vdir
            subprocess.run([tc_bin, "-R", vdir, lib_lean, "-o", lib_olean, "-c", lib_c], check=True, env=env, cwd=vdir)
            shapes = ("mixed", "homogeneous") if v in (
                "original_inline_readers", "two_calls_noinline", "one_call_multitest",
                "one_call_tuple", "noinline_helpers", "inline_isobject", "inline_isobject_no_argspec"
            ) else ("mixed",)
            for shape in shapes:
                for k in arities:
                    h_lean = os.path.join(vdir, f"H_{shape}_{k}.lean")
                    h_olean = os.path.join(vdir, f"H_{shape}_{k}.olean")
                    h_c = os.path.join(vdir, f"H_{shape}_{k}.c")
                    with open(h_lean, "w") as f:
                        f.write(make_harness(k, shape))
                    t0 = time.monotonic()
                    subprocess.run([tc_bin, "-R", vdir, h_lean, "-o", h_olean, "-c", h_c], check=True, env=env, cwd=vdir)
                    dt = round(time.monotonic() - t0, 3)
                    with open(h_c, "rb") as f:
                        raw = f.read()
                    txt = raw.decode()
                    hsh = hashlib.sha256(raw).hexdigest()
                    c_hashes[(tc_name, v, shape, k)] = hsh
                    rec = {
                        "toolchain": tc_name,
                        "shape": shape,
                        "variant": v,
                        "k": k,
                        "c_bytes": len(raw),
                        "c_lines": txt.count("\n"),
                        "worst_fn_lines": worst_fn_lines(txt),
                        "compile_s": dt,
                    }
                    rows.append(rec)
                    if shape == "mixed" and k in (2, 6, 10):
                        print(f"  {v:30s} k={k:2d}  c_lines={rec['c_lines']:7d}  worst_fn={rec['worst_fn_lines']:7d}  {dt:.2f}s", flush=True)

        print(f"--- Heartbeat / high-arity checks ({tc_name}) ---", flush=True)
        for v, ks in heartbeat_probes:
            vdir = vdirs[v]
            env = os.environ.copy()
            env["LEAN_PATH"] = vdir
            for k in ks:
                h_lean = os.path.join(vdir, f"H_hb_{k}.lean")
                h_olean = os.path.join(vdir, f"H_hb_{k}.olean")
                h_c = os.path.join(vdir, f"H_hb_{k}.c")
                with open(h_lean, "w") as f:
                    f.write(make_harness(k, "mixed"))
                t0 = time.monotonic()
                p = subprocess.run([tc_bin, "-R", vdir, h_lean, "-o", h_olean, "-c", h_c],
                                   env=env, cwd=vdir, capture_output=True, text=True)
                dt = round(time.monotonic() - t0, 3)
                ok = p.returncode == 0
                c_lines = open(h_c).read().count("\n") if ok and os.path.exists(h_c) else None
                err = (p.stderr or p.stdout).strip().splitlines()[:3] if not ok else []
                hb_rows.append({
                    "toolchain": tc_name, "variant": v, "k": k, "ok": ok,
                    "c_lines": c_lines, "compile_s": dt, "error_head": err,
                })
                print(f"  hb {v:30s} k={k:2d}  ok={str(ok):5s}  c_lines={str(c_lines):8s}  {dt:.2f}s  {err[:1]}", flush=True)

# Verify attribute [inline] Arg.spec no-op
argspec_checked = 0
argspec_identical = 0
for tc_name, _ in TOOLCHAINS:
    for shape in ("mixed", "homogeneous"):
        for k in arities:
            argspec_checked += 1
            if c_hashes[(tc_name, "inline_isobject", shape, k)] == c_hashes[(tc_name, "inline_isobject_no_argspec", shape, k)]:
                argspec_identical += 1

payload = {
    "meta": {
        "platform": platform.platform(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "toolchains": [t[0] for t in TOOLCHAINS],
        "argspec_inline_noop": {"checked": argspec_checked, "byte_identical": argspec_identical},
    },
    "results": rows,
    "heartbeat_probes": hb_rows,
}
with open(OUT_JSON, "w") as f:
    json.dump(payload, f, indent=2)
print(f"Arg.spec [inline] no-op: {argspec_identical}/{argspec_checked} byte-identical")
print("Saved:", OUT_JSON)
