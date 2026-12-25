/-
Shared helpers, object types, and one-time master-key warmup for Winnow's native Lean harnesses.

A Taproot account, a SegWit v0 account, and a nested Taproot account are distinct STITCH++ object
types so the fuzzer chains each account family's coins and spends cleanly without mixing them.
-/
import Stitch
import Winnow
import TestKit.Fixtures
import TestKit.Stitch
import TestKit.StitchWallet

namespace WinnowHarness
open Stitch Winnow Winnow.Keys TestKit TestKit.Stitch

/-- Exact precomputed 64-byte BIP39 seeds for the 13 deterministic test fixture entropy bytes
(`TestKit.master b`). Seeding `TestKit.masterCache` directly via `HDKey.ofSeed` yields bit-for-bit
identical `HDKey`s while avoiding 13 × 2048 PBKDF2-HMAC-SHA512 rounds on every worker/triage startup. -/
private def fixtureSeeds : Array (UInt8 × String) := #[
  (0xa1, "ce917fa2f76a0b18da681c45bdc4c04b7f9e994889edac893b968aace729c2e1e088c3f679650e13871c453d4fdc6b751d9113bb4f5d7d7f701a7e082f8ea34c"),
  (0xb2, "9a665ad7c2bdbfe31b47cc93b889e0de7ddcfff97e8d3c8e51d94ffc43f0e1523016f8d99645be9e19de08de34dead6b9e4dadc3dc7aece2071ef925b6257baf"),
  (0xc3, "5cac699c4fdf43dab52a1640671762abd27376d5bdf644f9a16155027ee4e582508caa5d0997cf7ae4e60d062ef051042ca8c00aa365949ef349bac5b29de458"),
  (0xa4, "ec71fa5899a5d909a53bd3adea04d68eac6bca081dcffd097498647d2a98ca3cefaa68d493fc887c2dab03c715ed6b4b1bf6373dec470e3156bcd36215ad553a"),
  (0xd4, "1611e0094958daf80e24fba4c66abaeb634ee888196bd80e7e41e3f73d8afac7c5045d1830f4c1f1b154b5196316f8c42ea89dbf7f746d9d500c8e25455321fa"),
  (0xd5, "3286b3c5efccd4eec7c9a50e52e59705f963390ff03639530d971abd51bf4c6ae6046a2d48c0c3e153c891ddc7cfa5c18ecd0541e86b34f8e8251f8f9cbecd21"),
  (0xd6, "d2a79edb88f61f93e781098f2222c29bb13579a215763dbf5b81b96d4deb15fbfab8ef5c23a3aa4f9573d2f853bfb354cb3d57d9200c160b189aa01ae200bbf3"),
  (0x0d, "6221c480afbab684a18bb7b3b92b8caa7074c5ce44e4e61772825e5ba8e1d41212ab2cd5dcd46f3fdf3e4532803d037703489fff58ad208fa593672c345b6870"),
  (0xe5, "8b88ada53d1da96d44ae662e627cacd6f0a645dd0bea40086aea05efc69010ab9e983666b0f224176d9699256ddbf13a8d0d6526c184067dd96e972646663e2e"),
  (0x20, "03b7883d8ebd7796f652e1026536bb43b463731a1284ed1e9e350a27bb9caca19a9b59d55b68b943396a5027f32a9206f110f0f445c5fb26591f0d02cafdc7bb"),
  (0x21, "ed1da8e0947fdb27229f1a611c3b3fa3264991aa0e97044ffa2365736d8d99a5e179f052de872de4f6f7e25a4b14b6fad9c06dd2c4ac0a1a91b74a33883d9116"),
  (0x22, "850facb71e402f819bcd6f5c6f5923dcc9e53b2003ed4d41154e62b956b006f641c75d08c8144ecfc3957c3cdc3b0a13874fd961caf5649e9d844651f10e601d"),
  (0x23, "d9693fd831ac6caf2a8e7181aec668c73c0f2a2f861728f379d7a4bb6e195df836825c1e361d8a4ee1c67c6eae16025485633345292d48db7f0afbfcd3a26ed3"),
]

private def hexVal (c : Char) : UInt8 :=
  if '0' ≤ c && c ≤ '9' then (c.toNat - '0'.toNat).toUInt8
  else if 'a' ≤ c && c ≤ 'f' then (c.toNat - 'a'.toNat + 10).toUInt8
  else (c.toNat - 'A'.toNat + 10).toUInt8

private def decodeHex (s : String) : ByteArray := Id.run do
  let cs := s.toList.toArray
  let mut out := ByteArray.emptyWithCapacity (cs.size / 2)
  for i in [0:cs.size / 2] do
    out := out.push ((hexVal cs[2 * i]! <<< 4) ||| hexVal cs[2 * i + 1]!)
  return out

initialize Stitch.atStart do
  let mut cache ← TestKit.masterCache.get
  for (b, h) in fixtureSeeds do
    if !cache.any (·.1 == b) then
      match HDKey.ofSeed (decodeHex h) with
      | .ok m => cache := cache.push (b, m)
      | .error e => throw (IO.userError s!"fixture master 0x{b}: {e.name}")
  TestKit.masterCache.set cache
  discard (TestKit.Stitch.run (discard TestKit.Stitch.accountKeyOnce))

initialize keyExprCache : IO.Ref (Array (UInt8 × String)) ← IO.mkRef #[]

/-- Cached `TestKit.keyExpression` for deterministic fixture byte `b` (`m/86'/1'/0'`), avoiding
3 hardened `SecpCt` BIP32 derivations on every `ledger_session_new` / `nested_account` call. -/
def cachedKeyExpression (b : UInt8) : IO String := do
  if let some (_, s) := (← keyExprCache.get).find? (·.1 == b) then return s
  let m ← TestKit.master (n := IO) b
  let s ← TestKit.keyExpression (n := IO) m
  keyExprCache.modify (·.push (b, s))
  return s

/-- Run a `TestKit.Stitch.CM` call inside a STITCH++ `Stub`: refusals become bails; broken
invariants log any detail lines (lines after the first) and fail a STITCH++ check on the first
line so findings group cleanly by invariant name. -/
def runCM {α : Type} (act : TestKit.Stitch.CM α) : Stub α := do
  match ← TestKit.Stitch.run act with
  | .made v => return v
  | .refused why => bail why
  | .broken what =>
    match what.splitOn "\n" with
    | [] => check false what; bail "unreachable"
    | [head] => check false head; bail "unreachable"
    | head :: rest =>
      log ("\n".intercalate rest)
      check false head
      bail "unreachable"

/-- `mantissa × 10^exponent`: satoshi amounts across every order of magnitude. -/
def amountOf (mantissa : Int) (exponent : Int) : UInt64 := Id.run do
  let mut amt : UInt64 := mantissa.toNat.toUInt64
  for _ in [0:exponent.toNat] do
    amt := amt * 10
  return amt

/-- Wrapper object types so Taproot, SegWit v0, and Nested accounts/coins/spends stay distinct in
STITCH++'s type-guided object pool. -/
structure TaprootVault where
  v : TestKit.Stitch.Vault

structure TaprootCoins where
  c : TestKit.Stitch.Coins

structure TaprootSpend where
  s : TestKit.Stitch.Spend

structure WshVault where
  v : TestKit.Stitch.Vault

structure WshCoins where
  c : TestKit.Stitch.Coins

structure WshSpend where
  s : TestKit.Stitch.Spend

instance : Object TaprootVault := ⟨"Account"⟩
instance : Object TaprootCoins := ⟨"Coins"⟩
instance : Object TaprootSpend := ⟨"Spend"⟩
instance : Object WshVault := ⟨"WshAccount"⟩
instance : Object WshCoins := ⟨"WshCoins"⟩
instance : Object WshSpend := ⟨"WshSpend"⟩
instance : Object TestKit.Stitch.Sim := ⟨"Wallet"⟩

end WinnowHarness
