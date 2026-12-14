from z3 import *

M32 = 0xffffffff
M64 = (1 << 64) - 1

def mwc_step(s0, s1):
    s0 = (18273 * (s0 & 0xFFFF) + (s0 >> 16)) & M32
    s1 = (36969 * (s1 & 0xFFFF) + (s1 >> 16)) & M32
    bits = ((s0 << 14) + (s1 & 0x3FFFF)) & M32
    bits = bits >> 16
    return s0, s1, bits

def z3_from_bits(bits_val, timeout_ms=10000):
    s0 = BitVec('s0', 32)
    s1 = BitVec('s1', 32)

    next0 = (18273 * (s0 & 0xFFFF) + LShR(s0, 16)) & BitVecVal(M32, 32)
    next1 = (36969 * (s1 & 0xFFFF) + LShR(s1, 16)) & BitVecVal(M32, 32)
    out = ((next0 << 14) + (next1 & BitVecVal(0x3FFFF, 32))) & BitVecVal(M32, 32)

    out16 = Extract(31, 16, out)
    solver = Solver()
    solver.set(timeout=timeout_ms)
    solver.add(out16 == BitVecVal(bits_val, 16))

    if solver.check() == sat:
        m = solver.model()
        return m[s0].as_long(), m[s1].as_long()
    return None

def z3_candidates(bits_val, max_count=100, timeout_ms=30000):
    s0 = BitVec('s0', 32); s1 = BitVec('s1', 32)
    n0 = (18273 * (s0 & 0xFFFF) + LShR(s0, 16)) & BitVecVal(M32, 32)
    n1 = (36969 * (s1 & 0xFFFF) + LShR(s1, 16)) & BitVecVal(M32, 32)
    out = ((n0 << 14) + (n1 & BitVecVal(0x3FFFF, 32))) & BitVecVal(M32, 32)
    out16 = Extract(31, 16, out)

    solver = Solver(); solver.set(timeout=timeout_ms)
    solver.add(out16 == BitVecVal(bits_val, 16))

    results = []
    while len(results) < max_count and solver.check() == sat:
        m = solver.model()
        a, b = m[s0].as_long(), m[s1].as_long()
        results.append((a, b))
        solver.add(Or(s0 != BitVecVal(a, 32), s1 != BitVecVal(b, 32)))
    return results

# 실험
true_s0, true_s1 = 3546610816, 1375948951
s0, s1, b = mwc_step(true_s0, true_s1)
print(f"실제 s0={true_s0}, s1={true_s1}, bits={b}")

res = z3_from_bits(b)
if res:
    print(f"Z3 후보 s0={res[0]}, s1={res[1]}")
    print(f"실제와 일치? {res[0]==true_s0 and res[1]==true_s1}")

print(z3_candidates(655310))