#!/usr/bin/env python3
"""Reproducible byte-target baseline for `ledger-frames` (from winnow-lean Lean/Fuzz.lean + TestKit/Fuzz.lean).

Implements the exact SplitMix64 RNG, byte mutator (`TestKit.Fuzz.mutate`), and `ledger-frames` check
augmented with the continuation-frame progress assertion (`reply.isNone && cur.expected.isSome && next.buffer.size == cur.buffer.size`)
against the unpatched v0.9.45 `BluetoothFraming.Reassembler.receive`.

Measures three configurations across 1,000 and 10,000 iterations/seed (Winnow's CI budget is 10,000):
  1. With the 3 original seeds (including the hand-written 2-frame seed `0500000003aabb050001cc`):
     seeds 1..5 (detailed) and seeds 1..300.
  2. Without the hand-written 2-frame seed (only empty + 1-frame seed `0500000004deadbeef`):
     seeds 1..100.
  3. Without the hand-written 2-frame seed, WITH header stamping (`tag = 0x05`, big-endian `nextSequence`,
     matching `guided = true` in `ledger_reassembler_feed`): seeds 1..100.
"""
import json, os, platform

MASK64 = (1 << 64) - 1

class Rng:
    def __init__(self, seed: int):
        self.state = seed & MASK64
    def next(self) -> int:
        self.state = (self.state + 0x9E3779B97F4A7C15) & MASK64
        s = self.state
        a = ((s ^ (s >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
        b = ((a ^ (a >> 27)) * 0x94D049BB133111EB) & MASK64
        return (b ^ (b >> 31)) & MASK64
    def index(self, upper: int) -> int:
        if upper == 0:
            return 0
        return self.next() % upper

BOMBS = [
    bytes([0xFF]),
    bytes([0xFD, 0xFF, 0xFF]),
    bytes([0xFE, 0xFF, 0xFF, 0xFF, 0xFF]),
    bytes([0xFF] * 9),
]

def mutate(source: bytes, rng: Rng, maximum: int = 16384) -> bytes:
    b = bytearray(source[:maximum])
    one = rng.index(2) == 0
    many = 1 + rng.index(8)
    edits = 1 if one else many
    for _ in range(edits):
        op = rng.index(7)
        if op == 0:
            if not b: continue
            i = rng.index(len(b))
            b[i] ^= 1 << rng.index(8)
        elif op == 1:
            if not b: continue
            i = rng.index(len(b))
            b[i] = rng.next() & 0xFF
        elif op == 2:
            if len(b) >= maximum: continue
            val = rng.next() & 0xFF
            pos = rng.index(len(b) + 1)
            b[pos:pos] = bytes([val])
        elif op == 3:
            if not b: continue
            i = rng.index(len(b))
            del b[i]
        elif op == 4:
            if not b: continue
            k = rng.index(len(b))
            del b[k:]
        elif op == 5:
            if not b or len(b) >= maximum: continue
            start = rng.index(len(b))
            length = min(1 + rng.index(min(32, len(b) - start)), maximum - len(b))
            piece = bytes(b[start:start + length])
            pos = rng.index(len(b) + 1)
            b[pos:pos] = piece
        else:
            room = maximum - len(b)
            if room == 0: continue
            bomb = BOMBS[rng.index(len(BOMBS))][:room]
            pos = rng.index(len(b) + 1)
            b[pos:pos] = bomb
    return bytes(b)

def receive_unpatched(expected, buf: bytes, next_seq: int, frame: bytes):
    if len(frame) < 3 or frame[0] != 0x05:
        return None
    seq = (frame[1] << 8) | frame[2]
    if seq != next_seq:
        return None
    payload = frame[3:]
    exp = expected
    if seq == 0:
        if len(frame) < 5:
            return None
        exp = (frame[3] << 8) | frame[4]
        payload = frame[5:]
    if exp is None:
        return None
    new_buf = buf + payload
    new_seq = (seq + 1) & 0xFFFF
    if len(new_buf) < exp:
        return (exp, new_buf, new_seq, None)
    return (None, b"", 0, new_buf[:exp])

def run_target(seeds, seed_val: int, iterations: int = 10000, stamp_header: bool = False):
    rng = Rng(seed_val)
    cont_hits = 0
    first_hit = None
    for it in range(1, iterations + 1):
        src = seeds[rng.index(len(seeds))]
        data = mutate(src, rng, 16384)
        exp, buf, next_seq = None, b"", 0
        offset = 0
        while offset < len(data):
            length = min(len(data) - offset, 3 + rng.index(20))
            frame = data[offset:offset + length]
            offset += length
            if stamp_header and len(frame) >= 3:
                frame = bytes([0x05, (next_seq >> 8) & 0xFF, next_seq & 0xFF]) + frame[3:]
            res = receive_unpatched(exp, buf, next_seq, frame)
            if res is not None:
                n_exp, n_buf, n_seq, reply = res
                if reply is None and exp is not None and len(n_buf) == len(buf):
                    cont_hits += 1
                    if first_hit is None:
                        first_hit = it
                exp, buf, next_seq = n_exp, n_buf, n_seq
    return first_hit, cont_hits

SEEDS_FULL = [
    b"",
    bytes.fromhex("0500000004deadbeef"),
    bytes.fromhex("0500000003aabb050001cc"),
]
SEEDS_NO_2FRAME = [
    b"",
    bytes.fromhex("0500000004deadbeef"),
]

if __name__ == "__main__":
    out = {
        "meta": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "python": platform.python_version(),
            "ci_budget_iterations": 10000,
        }
    }
    for iters in (1000, 10000):
        k = f"iters_{iters}"
        s15 = []
        for s in range(1, 6):
            fh, ch = run_target(SEEDS_FULL, s, iters, stamp_header=False)
            s15.append({"seed": s, "first_hit_iter": fh, "total_hits": ch})
        hits_300 = 0
        firsts_300 = []
        for s in range(1, 301):
            fh, _ = run_target(SEEDS_FULL, s, iters, stamp_header=False)
            if fh is not None:
                hits_300 += 1
                firsts_300.append(fh)
        hits_no2 = 0
        for s in range(1, 101):
            fh, _ = run_target(SEEDS_NO_2FRAME, s, iters, stamp_header=False)
            if fh is not None:
                hits_no2 += 1
        hits_no2_stamped = 0
        firsts_stamped = []
        for s in range(1, 101):
            fh, _ = run_target(SEEDS_NO_2FRAME, s, iters, stamp_header=True)
            if fh is not None:
                hits_no2_stamped += 1
                firsts_stamped.append(fh)
        out[k] = {
            "with_2frame_seed_1_to_5": s15,
            "with_2frame_seed_1_to_300": {
                "seeds": 300,
                "seeds_hitting": hits_300,
                "median_first_hit": sorted(firsts_300)[len(firsts_300)//2] if firsts_300 else None,
                "min_first_hit": min(firsts_300) if firsts_300 else None,
                "max_first_hit": max(firsts_300) if firsts_300 else None,
            },
            "without_2frame_seed_1_to_100": {"seeds": 100, "seeds_hitting": hits_no2},
            "without_2frame_seed_header_stamped_1_to_100": {
                "seeds": 100,
                "seeds_hitting": hits_no2_stamped,
                "median_first_hit": sorted(firsts_stamped)[len(firsts_stamped)//2] if firsts_stamped else None,
                "max_first_hit": max(firsts_stamped) if firsts_stamped else None,
            },
        }
    print(json.dumps(out, indent=2))
    dest = os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(__file__))), "results", "ledger_frames_baseline.json")
    with open(dest, "w") as f:
        json.dump(out, f, indent=2)
    print("Saved:", dest)
