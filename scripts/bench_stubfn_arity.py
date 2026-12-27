#!/usr/bin/env python3
"""Synthetic StubFn arity benchmark on stock leanprover/lean4:v4.35.0 (and v4.37.0).
Uses the exact inductive ArgSpec / ArgSpec.isObject / IO (Except Stop Unit) shape from Stitch/Basic.lean.
Compares 4 lowering variants across k in [1, 2, 4, 6, 8, 10]:
  1. original:          `if (Arg.spec a).isObject then ... else ...` (two recursive StubFn.run calls) + inline readBetween
  2. let_isobj:         single StubFn.run call with `let isObj := ...; let (idx,o',p') := if isObj ...` + inline readBetween
  3. noinline_helpers:  @[noinline] stepArgIdx + @[noinline] readBetween (our Stitch/Basic.lean fix)
  4. inline_isobject:   @[inline] ArgSpec.isObject + @[inline] Arg.spec (compile-time folding, zero runtime branch) + @[noinline] readBetween
"""
import json, os, subprocess, tempfile, time

TOOLCHAINS = [
    ("leanprover/lean4:v4.35.0", os.path.expanduser("~/.elan/toolchains/leanprover--lean4---v4.35.0/bin/lean")),
    ("leanprover/lean4:v4.37.0", os.path.expanduser("~/.elan/toolchains/leanprover--lean4---v4.37.0/bin/lean")),
]
OUT_JSON = os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(__file__))), "results", "stubfn_arity_stock.json")

def make_lib(variant: str) -> str:
    isobj_attr = "@[inline] " if variant == "inline_isobject" else ""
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

@[extern "c_read_int"]
opaque cReadInt (ctx : UInt64) (idx : UInt32) (lo hi : Int64) : IO Int64
"""
    if variant in ("original", "let_isobj"):
        reader = """
def readBetween (lo hi : Int) (c : Call) (idx : UInt32) : IO (Between lo hi) := do
  let raw ← cReadInt c.ctx idx (Int64.ofInt lo) (Int64.ofInt hi)
  if hi <= lo then return ⟨lo⟩
  else
    let span : Nat := (hi - lo).toNat + 1
    return ⟨lo + Int.ofNat (raw.toInt.natAbs % span)⟩

instance {lo hi : Int} : Arg (Between lo hi) where
  spec := .param 2 0 true (Int64.ofInt lo) (Int64.ofInt hi)
  make c idx := readBetween lo hi c idx
"""
    else:
        spec_attr = "attribute [inline] Arg.spec\n" if variant == "inline_isobject" else ""
        reader = f"""
@[noinline] def readBetween (lo hi : Int) (c : Call) (idx : UInt32) : IO (Between lo hi) := do
  let raw ← cReadInt c.ctx idx (Int64.ofInt lo) (Int64.ofInt hi)
  if hi <= lo then return ⟨lo⟩
  else
    let span : Nat := (hi - lo).toNat + 1
    return ⟨lo + Int.ofNat (raw.toInt.natAbs % span)⟩

{spec_attr}instance {{lo hi : Int}} : Arg (Between lo hi) where
  spec := .param 2 0 true (Int64.ofInt lo) (Int64.ofInt hi)
  make c idx := readBetween lo hi c idx
"""

    if variant == "original":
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
    elif variant == "let_isobj":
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
    return base + reader + step

def make_harness(k: int) -> str:
    params = " ".join(f"(a{i} : Between 0 100)" for i in range(k))
    sums = " + ".join(f"a{i}.val" for i in range(k))
    return f"""import MLib

@[noinline] def sink (v : Int) : EIO Stop Unit := do
  if v == -1 then throw (.check "neg")

def ep{k} {params} : EIO Stop Unit := sink ({sums})

def dispatch{k} (c : Call) : IO (Except Stop Unit) :=
  StubFn.run ep{k} c 0 0
"""

def worst_fn_lines(c_text: str) -> int:
    lines = c_text.splitlines()
    best = 0
    cur = 0
    in_fn = False
    depth = 0
    for ln in lines:
        if not in_fn:
            if (ln.startswith("LEAN_EXPORT ") or ln.startswith("static ")) and "(" in ln and ln.rstrip().endswith("{"):
                in_fn = True
                depth = ln.count("{") - ln.count("}")
                cur = 1
        else:
            cur += 1
            depth += ln.count("{") - ln.count("}")
            if depth <= 0:
                if cur > best:
                    best = cur
                in_fn = False
                cur = 0
    return best

results = []
variants = ["original", "let_isobj", "noinline_helpers", "inline_isobject"]
arities = [1, 2, 4, 6, 8, 10]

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
            for k in arities:
                h_lean = os.path.join(vdir, f"H{k}.lean")
                h_olean = os.path.join(vdir, f"H{k}.olean")
                h_c = os.path.join(vdir, f"H{k}.c")
                with open(h_lean, "w") as f:
                    f.write(make_harness(k))
                t0 = time.monotonic()
                subprocess.run([tc_bin, "-R", vdir, h_lean, "-o", h_olean, "-c", h_c], check=True, env=env, cwd=vdir)
                dt = round(time.monotonic() - t0, 3)
                with open(h_c) as f:
                    txt = f.read()
                rec = {
                    "toolchain": tc_name,
                    "variant": v,
                    "k": k,
                    "c_bytes": len(txt.encode()),
                    "c_lines": txt.count("\n"),
                    "worst_fn_lines": worst_fn_lines(txt),
                    "compile_s": dt,
                }
                results.append(rec)
                print(f"  {v:18s} k={k:2d}  c_bytes={rec['c_bytes']:9d}  c_lines={rec['c_lines']:7d}  worst_fn={rec['worst_fn_lines']:7d}  {dt:.2f}s", flush=True)

with open(OUT_JSON, "w") as f:
    json.dump(results, f, indent=2)
print("Saved:", OUT_JSON)
