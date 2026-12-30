"""ML-KEM-768 encapsulation-key generation for the TLS hybrid probe.

Only KeyGen is implemented: the auditor needs a valid client key share and never
finishes the handshake, so encapsulation and decapsulation are unused. The
algorithm is FIPS 203 (ML-KEM-768). No third-party KEM package is required.
"""

from __future__ import annotations

import hashlib
import os

_Q = 3329
_N = 256
_K = 3
_ETA1 = 2
_EK_BYTES = 1184  # 384 * k + 32


def encapsulation_key() -> bytes:
    """Return a fresh ML-KEM-768 encapsulation key (1184 bytes)."""
    return _keygen(os.urandom(32))[0]


def _keygen(d: bytes) -> tuple[bytes, bytes]:
    g = hashlib.sha3_512(d + bytes([_K])).digest()
    rho, sigma = g[:32], g[32:]
    matrix = [[_sample_ntt(rho, j, i) for j in range(_K)] for i in range(_K)]
    nonce = 0
    secret = []
    error = []
    for _ in range(_K):
        secret.append(_sample_poly_cbd(_ETA1, _prf(sigma, nonce)))
        nonce += 1
    for _ in range(_K):
        error.append(_sample_poly_cbd(_ETA1, _prf(sigma, nonce)))
        nonce += 1
    secret_hat = [_ntt(poly) for poly in secret]
    error_hat = [_ntt(poly) for poly in error]
    public_hat = []
    for i in range(_K):
        acc = [0] * _N
        for j in range(_K):
            acc = _add(acc, _multiply_ntts(matrix[i][j], secret_hat[j]))
        public_hat.append(_add(acc, error_hat[i]))
    ek = b"".join(_byte_encode_12(poly) for poly in public_hat) + rho
    dk = b"".join(_byte_encode_12(poly) for poly in secret_hat)
    return ek, dk


def _prf(seed: bytes, nonce: int) -> bytes:
    return hashlib.shake_256(seed + bytes([nonce])).digest(128)


def _sample_ntt(rho: bytes, column: int, row: int) -> list[int]:
    xof = hashlib.shake_128(rho + bytes([column, row]))
    coefficients: list[int] = []
    offset = 0
    block = xof.digest(504)
    while len(coefficients) < _N:
        if offset + 3 > len(block):
            block = xof.digest(len(block) + 168)
        b0, b1, b2 = block[offset], block[offset + 1], block[offset + 2]
        offset += 3
        d1 = b0 + 256 * (b1 % 16)
        d2 = (b1 // 16) + 16 * b2
        if d1 < _Q:
            coefficients.append(d1)
        if d2 < _Q and len(coefficients) < _N:
            coefficients.append(d2)
    return coefficients


def _sample_poly_cbd(eta: int, data: bytes) -> list[int]:
    bits = []
    for byte in data:
        for shift in range(8):
            bits.append((byte >> shift) & 1)
    poly = []
    for i in range(_N):
        x = sum(bits[2 * i * eta + j] for j in range(eta))
        y = sum(bits[2 * i * eta + eta + j] for j in range(eta))
        poly.append((x - y) % _Q)
    return poly


def _bitrev7(value: int) -> int:
    result = 0
    for _ in range(7):
        result = (result << 1) | (value & 1)
        value >>= 1
    return result


def _ntt(poly: list[int]) -> list[int]:
    hat = list(poly)
    index = 1
    length = 128
    while length >= 2:
        start = 0
        while start < _N:
            zeta = pow(17, _bitrev7(index), _Q)
            index += 1
            for j in range(start, start + length):
                t = (zeta * hat[j + length]) % _Q
                hat[j + length] = (hat[j] - t) % _Q
                hat[j] = (hat[j] + t) % _Q
            start += 2 * length
        length //= 2
    return hat


def _multiply_ntts(left: list[int], right: list[int]) -> list[int]:
    out = [0] * _N
    for i in range(128):
        gamma = pow(17, 2 * _bitrev7(i) + 1, _Q)
        a0, a1 = left[2 * i], left[2 * i + 1]
        b0, b1 = right[2 * i], right[2 * i + 1]
        out[2 * i] = (a0 * b0 + a1 * b1 * gamma) % _Q
        out[2 * i + 1] = (a0 * b1 + a1 * b0) % _Q
    return out


def _add(left: list[int], right: list[int]) -> list[int]:
    return [(a + b) % _Q for a, b in zip(left, right, strict=True)]


def _byte_encode_12(poly: list[int]) -> bytes:
    bits: list[int] = []
    for coefficient in poly:
        value = coefficient % _Q
        for shift in range(12):
            bits.append((value >> shift) & 1)
    out = bytearray(384)
    for i, bit in enumerate(bits):
        out[i // 8] |= bit << (i % 8)
    return bytes(out)


def valid_encapsulation_key(data: bytes) -> bool:
    """FIPS 203 modulus check: every 12-bit coefficient is in 0..q-1."""
    if len(data) != _EK_BYTES:
        return False
    body = data[:-32]
    for offset in range(0, len(body), 3):
        b0, b1, b2 = body[offset], body[offset + 1], body[offset + 2]
        d1 = b0 + 256 * (b1 % 16)
        d2 = (b1 // 16) + 16 * b2
        if d1 >= _Q or d2 >= _Q:
            return False
    return True
