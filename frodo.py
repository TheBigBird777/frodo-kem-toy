"""FrodoKEM-style LWE key encapsulation with tiny educational parameters.

The construction mirrors FrodoKEM (the conservative, unstructured-LWE
KEM that was a NIST PQC candidate): a public matrix A (expanded from a
seed), secret/error matrices with small entries, and a message encoded
as multiples of q/2 in an nbar x nbar matrix. Decapsulation with the
wrong key does not fail loudly -- it produces a *different* shared
secret (implicit rejection, via hashing the recovered matrix together
with the ciphertext, in the spirit of the FO transform).

Parameters here (n = 64, q = 2^15, nbar = 8) are FAR below FrodoKEM's
real ones (n = 640..1344, q = 2^15/2^16). This is a teaching model of
the algebra, not a secure KEM.
"""

import hashlib
import secrets

N = 64          # LWE dimension          (real FrodoKEM: 640+)
NBAR = 8        # matrix width           (real FrodoKEM: 8)
Q = 1 << 15     # modulus                (real FrodoKEM: 2^15 / 2^16)
KEY_BITS = NBAR * NBAR  # 1 bit encoded per matrix entry -> 64-bit seed


def _shake(data, out):
    return hashlib.shake_256(data).digest(out)


def _expand_a(seed):
    """Deterministic uniform matrix A in Z_q^(n x n) from a 16-byte seed."""
    need = N * N * 2
    buf = _shake(b"frodo-A" + seed, need)
    return [[(buf[2 * (i * N + j)] | (buf[2 * (i * N + j) + 1] << 8)) % Q
             for j in range(N)] for i in range(N)]


def _sample_small(rows, cols):
    """Error entries in [-2, 2] with a bell-ish distribution."""
    out = []
    for _ in range(rows):
        row = []
        for _ in range(cols):
            v = sum(secrets.choice((-1, 1)) for _ in range(4)) // 2
            row.append(v)
        out.append(row)
    return out


def _matmul(a, b):
    rows, inner, cols = len(a), len(b), len(b[0])
    return [[sum(a[i][t] * b[t][j] for t in range(inner)) % Q
             for j in range(cols)] for i in range(rows)]


def _matadd(a, b, sign=1):
    return [[(x + sign * y) % Q for x, y in zip(ra, rb)]
            for ra, rb in zip(a, b)]


def _transpose(a):
    return [list(row) for row in zip(*a)]


def keygen():
    """Returns (pk, sk): pk = (seed_A, B); sk = (S, pk) with B = A*S + E."""
    seed_a = secrets.token_bytes(16)
    a = _expand_a(seed_a)
    s = _sample_small(N, NBAR)
    e = _sample_small(N, NBAR)
    b = _matadd(_matmul(a, s), e)
    pk = (seed_a, b)
    return pk, (s, pk)


def _encode(mu_bits):
    return [[(mu_bits[i * NBAR + j] * (Q // 2)) % Q for j in range(NBAR)]
            for i in range(NBAR)]


def _decode(m):
    bits = []
    for row in m:
        for x in row:
            d0 = min(x, Q - x)              # distance to 0
            d1 = abs(x - Q // 2)             # distance to q/2
            bits.append(0 if d0 <= d1 else 1)
    return bits


def _bits_to_bytes(bits):
    out = bytearray()
    for i in range(0, len(bits), 8):
        byte = 0
        for b in bits[i:i + 8]:
            byte = (byte << 1) | b
        out.append(byte)
    return bytes(out)


def encaps(pk):
    """Returns (ct, ss): ct = (B', V), ss 32 bytes."""
    seed_a, b = pk
    a = _expand_a(seed_a)
    mu = [secrets.randbelow(2) for _ in range(KEY_BITS)]
    sp = _sample_small(NBAR, N)          # S'
    ep = _sample_small(NBAR, N)          # E'
    epp = _sample_small(NBAR, NBAR)      # E''
    bp = _matadd(_matmul(sp, a), ep)                     # S'A + E'
    v = _matadd(_matadd(_matmul(sp, b), epp), _encode(mu))  # S'B + E'' + mu
    ct = (bp, v)
    ss = _shake(b"frodo-ss" + _bits_to_bytes(mu)
                + _mat_bytes(bp) + _mat_bytes(v), 32)
    return ct, ss


def decaps(sk, ct):
    """Returns ss. Wrong key / tampered ct -> a different ss, no error."""
    s, pk = sk
    bp, v = ct
    m = _matadd(v, _matmul(bp, s), sign=-1)   # V - B'*S ~ encode(mu)
    mu = _decode(m)
    return _shake(b"frodo-ss" + _bits_to_bytes(mu)
                  + _mat_bytes(bp) + _mat_bytes(v), 32)


def _mat_bytes(m):
    return b"".join(x.to_bytes(2, "big") for row in m for x in row)
