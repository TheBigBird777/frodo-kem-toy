"""Tests for frodo.py -- plain asserts, run: python3 test_frodo.py"""
import frodo

pk, sk = frodo.keygen()

# roundtrip, several times (sampling is randomised)
for _ in range(5):
    ct, ss = frodo.encaps(pk)
    assert frodo.decaps(sk, ct) == ss

# wrong key: implicit rejection -- no exception, just a different secret
pk2, sk2 = frodo.keygen()
ct, ss = frodo.encaps(pk)
assert frodo.decaps(sk2, ct) != ss

# tampered ciphertext -> different secret
bp, v = ct
v_bad = [row[:] for row in v]
v_bad[0][0] = (v_bad[0][0] + frodo.Q // 2) % frodo.Q
assert frodo.decaps(sk, (bp, v_bad)) != ss

bp_bad = [row[:] for row in bp]
bp_bad[0][0] = (bp_bad[0][0] + 1) % frodo.Q
assert frodo.decaps(sk, (bp_bad, v)) != ss

print("all tests passed")
