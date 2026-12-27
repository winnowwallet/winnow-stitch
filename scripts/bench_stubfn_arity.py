#!/usr/bin/env python3
"""Synthetic StubFn arity benchmark on stock leanprover/lean4:v4.35.0 and v4.37.0.

Measures mixed-type stubs (cycling Between, Bool, Pick, Flags, UInt32 — matching real harness
endpoints) and homogeneous Between stubs across k in [1, 2, 4, 6, 8, 10] for six variants:
  1. original_inline_readers: two recursive StubFn.run calls + readers inlined inside Arg.make
  2. two_calls_noinline:      two recursive StubFn.run calls + @[noinline] readers
  3. one_call_multitest:      one recursive StubFn.run call, testing isObject separately per cursor (STILL O(2^k)!)
  4. one_call_tuple:          one recursive StubFn.run call, testing isObject ONCE into a tuple (O(k))
  5. noinline_helpers:        one recursive StubFn.run call via @[noinline] stepArgIdx + @[noinline] readers (Stitch/Basic.lean)
  6. inline_isobject:         @[inline] ArgSpec.isObject + @[inline] Arg.spec (compile-time folding) + @[noinline] readers
"""
import json, os, platform, subprocess, tempfile, time

TOOLCHAINS = [
    ("leanprover/lean4:v4.35.0", os.path.expanduser("~/.elan/toolchains/leanprover--lean4---v4.35.0/bin/lean")),
    ("leanprover/lean4:v4.37.0", os.path.expanduser("~/.elan/toolchains/leanprover--lean4---v4.37.0/bin/lean")),
]
OUT_JSON = os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(__file__))), "results", "stubfn_arity_stock.json")

def make_lib(variant: str) -> str:
    isobj_attr = "@[inline] " if variant == "inline_isobject" else ""
    spec_attr = "attribute [inline] Arg.spec\n" if variant == "inline_isobject" else ""
    inline_readers = variant in ("original_inline_readers", "one_call_multitest", "one_call_tuple")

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

    if variant in ("original_inline_readers", "two_calls_noinline"):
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
    elif variant == "inline_isobject":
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
    "one_call_tuple",
    "noinline_helpers",
    "inline_isobject",
]
arities = [1, 2, 4, 6, 8, 10]
rows = []

with tempfile.TemporaryDirectory() as tmp:
    for tc_name, tc_bin in TOOLCHAINS:
        print(f"=== {tc_name} ===")
        for v in variants:
            vdir = os.path.join(tmp, tc_name.replace("/", "_").replace(":", "_"), v)
            os.makedirs(vdir, exist_ok=True)
            lib_lean = os.path.join(vdir, "MLib.lean")
            lib_olean = os.path.join(vdir, "MLib.olean")
            lib_c = os.path.join(vdir, "MLib.c")
            with open(lib_lean, "w") as f:
                f.write(make_lib(v))
            env = os.environ.copy()
            env["LEAN_PATH"] = vdir
            subprocess.run([tc_bin, "-R", vdir, lib_lean, "-o", lib_olean, "-c", lib_c], check=True, env=env, cwd=vdir)
            for shape in ("mixed", "homogeneous"):
                for k in arities:
                    h_lean = os.path.join(vdir, f"H_{shape}_{k}.lean")
                    h_olean = os.path.join(vdir, f"H_{shape}_{k}.olean")
                    h_c = os.path.join(vdir, f"H_{shape}_{k}.c")
                    with open(h_lean, "w") as f:
                        f.write(make_harness(k, shape))
                    t0 = time.monotonic()
                    subprocess.run([tc_bin, "-R", vdir, h_lean, "-o", h_olean, "-c", h_c], check=True, env=env, cwd=vdir)
                    dt = round(time.monotonic() - t0, 3)
                    with open(h_c) as f:
                        txt = f.read()
                    rec = {
                        "toolchain": tc_name,
                        "shape": shape,
                        "variant": v,
                        "k": k,
                        "c_bytes": len(txt.encode()),
                        "c_lines": txt.count("\n"),
                        "worst_fn_lines": worst_fn_lines(txt),
                        "compile_s": dt,
                    }
                    rows.append(rec)
                    if shape == "mixed":
                        print(f"  {shape:11s} {v:23s} k={k:2d}  c_lines={rec['c_lines']:7d}  worst_fn={rec['worst_fn_lines']:7d}  {dt:.2f}s", flush=True)

payload = {
    "meta": {
        "platform": platform.platform(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "toolchains": [t[0] for t in TOOLCHAINS],
    },
    "results": rows,
}
with open(OUT_JSON, "w") as f:
    json.dump(payload, f, indent=2)
print("Saved:", OUT_JSON)
