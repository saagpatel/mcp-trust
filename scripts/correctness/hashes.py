"""Hash answers: Python's hashlib, and published test vectors or a separate SHA-256."""

from __future__ import annotations

import hashlib
import json
from math import isqrt
from pathlib import Path
from typing import Any

VECTORS = json.loads(
    (Path(__file__).resolve().parents[2] / "correctness" / "published_vectors.json").read_text(
        encoding="utf-8"
    )
)["vectors"]


def _name(args: dict[str, Any]) -> str:
    return str(args.get("algorithm", "sha256")).replace("-", "_")


def published(algorithm: str, message: str, **parameters: Any) -> str:
    """The digest that a standards document prints for exactly this input."""
    wanted = {"algorithm": algorithm, "message": message, **parameters}
    found = [
        vector["digest"]
        for vector in VECTORS
        if {key: value for key, value in vector.items() if key not in ("digest", "source")}
        == wanted
    ]
    if len(found) != 1:
        raise LookupError(f"{len(found)} published vectors for {algorithm} of {message!r}")
    return found[0]


def _hashlib(algorithm: str, key: str) -> Any:
    return lambda args: hashlib.new(algorithm, args[key].encode()).hexdigest()


def _cube_root_bits(prime: int) -> int:
    """First 32 bits of the fractional part of the cube root, by whole-number search."""
    low, high = 0, prime << 32
    while low < high:
        middle = (low + high + 1) // 2
        low, high = (middle, high) if middle**3 <= prime << 96 else (low, middle - 1)
    return low & 0xFFFFFFFF


def sha256(message: bytes) -> str:
    """SHA-256 written from FIPS 180-4, constants included. Shares no code with hashlib."""
    primes = [n for n in range(2, 312) if all(n % p for p in range(2, isqrt(n) + 1))]
    state = [isqrt(prime << 64) & 0xFFFFFFFF for prime in primes[:8]]
    constants = [_cube_root_bits(prime) for prime in primes[:64]]

    def turn(value: int, bits: int) -> int:
        return (value >> bits | value << (32 - bits)) & 0xFFFFFFFF

    padded = message + b"\x80" + b"\0" * ((55 - len(message)) % 64)
    padded += (8 * len(message)).to_bytes(8, "big")
    for start in range(0, len(padded), 64):
        w = [int.from_bytes(padded[start + i : start + i + 4], "big") for i in range(0, 64, 4)]
        for i in range(16, 64):
            s0 = turn(w[i - 15], 7) ^ turn(w[i - 15], 18) ^ w[i - 15] >> 3
            s1 = turn(w[i - 2], 17) ^ turn(w[i - 2], 19) ^ w[i - 2] >> 10
            w.append((w[i - 16] + s0 + w[i - 7] + s1) & 0xFFFFFFFF)
        a, b, c, d, e, f, g, h = state
        for i in range(64):
            t1 = h + (turn(e, 6) ^ turn(e, 11) ^ turn(e, 25)) + (e & f ^ ~e & g)
            t1 += constants[i] + w[i]
            t2 = (turn(a, 2) ^ turn(a, 13) ^ turn(a, 22)) + (a & b ^ a & c ^ b & c)
            a, b, c, d, e, f, g, h = (t1 + t2) & 0xFFFFFFFF, a, b, c, d + t1 & 0xFFFFFFFF, e, f, g
        state = [(x + y) & 0xFFFFFFFF for x, y in zip(state, (a, b, c, d, e, f, g, h), strict=True)]
    return "".join(f"{word:08x}" for word in state)


def _verdict(digest: str, args: dict[str, Any]) -> str:
    return "match" if digest == args["hash"].lower() else "no match"


def _kdf(args: dict[str, Any]) -> str:
    password, salt = args["password"].encode(), args["salt"].encode()
    if "iterations" in args:
        name, rounds = args["hash_name"], args["iterations"]
        return hashlib.pbkdf2_hmac(name, password, salt, rounds, args["dklen"]).hex()
    cost = {key: args[key] for key in ("n", "r", "p", "dklen")}
    return hashlib.scrypt(password, salt=salt, **cost).hex()


def _kdf_published(args: dict[str, Any]) -> str:
    rest = {key: value for key, value in args.items() if key != "password"}
    return published("pbkdf2" if "iterations" in args else "scrypt", args["password"], **rest)


A, B = "Python hashlib", "published test vector"
CHECKS = {
    "hash": (
        A,
        lambda args: hashlib.new(_name(args), args["text"].encode()).hexdigest(),
        B,
        lambda args: published(_name(args), args["text"]),
    ),
    "verify_hash": (
        A,
        lambda args: _verdict(hashlib.new(_name(args), args["text"].encode()).hexdigest(), args),
        B,
        lambda args: _verdict(published(_name(args), args["text"]), args),
    ),
    "sha256_text": (
        A,
        lambda args: hashlib.sha256(args["text"].encode()).hexdigest(),
        "SHA-256 written from FIPS 180-4",
        lambda args: sha256(args["text"].encode()),
    ),
    "sha256_parts": (
        A,
        lambda args: hashlib.new(_name(args), "".join(args["data_parts"]).encode()).hexdigest(),
        "SHA-256 written from FIPS 180-4",
        lambda args: sha256("".join(args["data_parts"]).encode()),
    ),
    "kdf": (A, _kdf, B, _kdf_published),
    **{
        f"hash_{name}": (
            A,
            _hashlib(name, "data"),
            B,
            lambda args, name=name: published(name, args["data"]),
        )
        for name in "md5 sha1 sha256 sha384 sha512 sha3_256 sha3_512 blake2b blake2s".split()
    },
}
