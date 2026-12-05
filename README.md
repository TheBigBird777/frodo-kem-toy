# frodo-kem-toy

A teaching model of **FrodoKEM** — the conservative post-quantum KEM
built on plain Learning With Errors (no ring or module structure) —
in pure, stdlib-only Python matrix arithmetic.

## Usage

```python
import frodo

pk, sk = frodo.keygen()
ct, ss = frodo.encaps(pk)
assert frodo.decaps(sk, ct) == ss

# wrong key: no error, just a different secret (implicit rejection)
pk2, sk2 = frodo.keygen()
assert frodo.decaps(sk2, ct) != ss
```

Run the tests:

```
python3 test_frodo.py
```

## How it maps to the real FrodoKEM

- Public matrix `A` expanded from a short seed (here: SHAKE256)
- `B = A*S + E` with small secret/error matrices
- Encapsulation: `B' = S'*A + E'`, `V = S'*B + E'' + Encode(mu)`, with
  the message encoded as `0` vs `q/2` per matrix entry
- Decapsulation recovers `mu` from `V - B'*S` by nearest-value decoding
- The shared secret hashes the recovered message *and* the ciphertext,
  so a wrong key silently yields a different secret

## Parameter warning

| | this toy | FrodoKEM-640 |
|---|---|---|
| n | **64** | 640 |
| q | 2^15 | 2^15 |
| nbar | 8 | 8 |
| error range | [-2, 2] | per spec tables |

At n = 64 the LWE instance is trivially breakable. **These are
educational parameters, chosen so the algebra runs instantly — the
output is not secure and this is not FrodoKEM.** Not constant-time,
not audited.

## Support

If this project saved you time, you can support its development on Ko-fi: https://ko-fi.com/shirebound
