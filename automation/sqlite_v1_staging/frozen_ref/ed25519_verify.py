"""Pure-Python Ed25519 verifier (RFC 8032), no third-party dependencies.

Used only to independently verify the handover-package V2 test vector and to
validate the Ed25519 receiver implementation. Not a signing implementation for
production keys. Calibrated against RFC 8032 Test 1 before use.
"""

import hashlib

p = 2 ** 255 - 19
l = 2 ** 252 + 27742317777372353535851937790883648493


def inv(x):
    return pow(x, p - 2, p)


d = (-121665 * inv(121666)) % p
I = pow(2, (p - 1) // 4, p)

By = (4 * inv(5)) % p


def xrecover(y):
    xx = ((y * y - 1) * inv(d * y * y + 1)) % p
    x = pow(xx, (p + 3) // 8, p)
    if (x * x - xx) % p != 0:
        x = (x * I) % p
    if x % 2 != 0:
        x = p - x
    return x


Bx = xrecover(By)
B = [Bx % p, By % p]


def edwards(P, Q):
    x1, y1 = P
    x2, y2 = Q
    x3 = ((x1 * y2 + x2 * y1) * inv(1 + d * x1 * x2 * y1 * y2)) % p
    y3 = ((y1 * y2 + x1 * x2) * inv(1 - d * x1 * x2 * y1 * y2)) % p
    return [x3, y3]


def scalarmult(P, e):
    if e == 0:
        return [0, 1]
    Q = scalarmult(P, e // 2)
    Q = edwards(Q, Q)
    if e & 1:
        Q = edwards(Q, P)
    return Q


def encodepoint(P):
    x, y = P
    bits = ((y & ((1 << 256) - 1)) | ((x & 1) << 255))
    return bits.to_bytes(32, "little")


def isoncurve(P):
    x, y = P
    return (-x * x + y * y - 1 - d * x * x * y * y) % p == 0


def decodepoint(s):
    if len(s) != 32:
        return None
    n = int.from_bytes(s, "little")
    y = n & ((1 << 255) - 1)
    sign = n >> 255
    x = xrecover(y)
    if x % 2 != sign:
        x = p - x
    P = [x, y]
    if not isoncurve(P):
        return None
    return P


def H(m):
    return hashlib.sha512(m).digest()


def Hint(M):
    return int.from_bytes(H(M), "little") % l


def _clamp(h32):
    """RFC 8032 clamp: clear low 3 bits of byte 0, clear high bit of byte 31, set bit 254."""
    s = bytearray(h32[:32])
    s[0] &= 248
    s[31] &= 127
    s[31] |= 64
    return int.from_bytes(s, "little")


def publickey(sk):
    h = H(sk)
    a = _clamp(h[:32])
    A = scalarmult(B, a)
    return encodepoint(A)


def signature(M, sk, pk):
    h = H(sk)
    a = _clamp(h[:32])
    prefix = h[32:]
    r = Hint(prefix + M)
    R = scalarmult(B, r)
    S = (r + Hint(encodepoint(R) + pk + M) * a) % l
    return encodepoint(R) + S.to_bytes(32, "little")


def verify(sig, msg, pk):
    """Return True iff sig is a valid Ed25519 signature of msg under pk."""
    if len(sig) != 64 or len(pk) != 32:
        return False
    R = decodepoint(sig[:32])
    if R is None:
        return False
    A = decodepoint(pk)
    if A is None:
        return False
    S = int.from_bytes(sig[32:], "little")
    if S >= l:
        return False
    h = Hint(encodepoint(R) + pk + msg)
    lhs = encodepoint(scalarmult(B, S))
    rhs = encodepoint(edwards(R, scalarmult(A, h)))
    return lhs == rhs
