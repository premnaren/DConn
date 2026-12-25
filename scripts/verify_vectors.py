#!/usr/bin/env python3
"""Independent cryptographic reference-vector & boundary verification for DConn."""

import hashlib
import hmac
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

C_APP = b"dconn-app-identity-v1"
C_NET = b"dconn-wire-presence-v1"
C_TRANS = b"dconn-identity-transition-v1"
C_CHAL = b"dconn-challenge-v1"
C_REC = b"dconn-pairwise-recognition-v1"


def hkdf_sha256(ikm: bytes, info: bytes, length: int = 32, salt: bytes = b"") -> bytes:
    if not salt:
        salt = b"\x00" * 32
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm = b""
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm += t
        counter += 1
    return okm[:length]


def verify_vectors() -> None:
    ki_a = bytes(range(1, 33))
    ki_b = bytes(range(0xA0, 0xC0))
    vectors = []
    for k, epochs in [(ki_a, [0, 1, 100, 101, 495555, (1 << 32) + 7]), (ki_b, [100])]:
        for ep in epochs:
            e8 = ep.to_bytes(8, "big")
            id_hex = hmac.new(k, C_APP + e8, hashlib.sha256).digest()[:16].hex()
            w_hex = hashlib.sha256(C_NET + bytes.fromhex(id_hex)).digest()[:8].hex()
            vectors.extend([id_hex, w_hex])

    chal_ctx = hashlib.sha256(C_CHAL + bytes([0x12] * 32) + bytes([0x34] * 16)).digest()
    id_100 = hmac.new(ki_a, C_APP + (100).to_bytes(8, "big"), hashlib.sha256).digest()[:16]
    w_100 = hashlib.sha256(C_NET + id_100).digest()[:8]
    pre_sha = hashlib.sha256(
        C_TRANS + (100).to_bytes(8, "big") + w_100 + id_100 + bytes([0x0A] * 32) + chal_ctx
    ).digest().hex()
    k_ab = hkdf_sha256(bytes([0x42] * 32), C_REC, 32)
    e100 = (100).to_bytes(8, "big")
    tag_ab = hmac.new(
        k_ab, e100 + bytes([0x0A] * 32) + bytes([0x0B] * 32) + bytes([0xA1] * 8), hashlib.sha256
    ).digest()[:8].hex()
    tag_ba = hmac.new(
        k_ab, e100 + bytes([0x0B] * 32) + bytes([0x0A] * 32) + bytes([0xA1] * 8), hashlib.sha256
    ).digest()[:8].hex()
    vectors.extend([chal_ctx.hex(), pre_sha, k_ab.hex(), tag_ab, tag_ba])

    for rel in [
        "Tests/DConnIdentityTests/IdentityDerivationTests.swift",
        "DYNAMIC_IDENTITY_SPEC.md",
        "TESTING.md",
    ]:
        text = (ROOT / rel).read_text(encoding="utf-8")
        missing = [v for v in vectors if v not in text]
        if missing:
            raise AssertionError(f"{rel} is missing expected reference vectors: {missing}")

    print(f"VECTOR_CHECK_PASS unique_vectors={len(set(vectors))} files=3")


def verify_rotation_fairness() -> None:
    for n in (10, 12, 17, 20):
        fps = [hashlib.sha256(f"peer-{i}".encode()).digest() for i in range(n)]

        def select(cycle: int, epoch: int) -> list[bytes]:
            e8 = epoch.to_bytes(8, "big")
            ordered = sorted(fps, key=lambda fp: hashlib.sha256(e8 + fp).digest())
            offset = ((cycle % n) * (8 % n)) % n
            return [ordered[(offset + i) % n] for i in range(8)]

        covered = set()
        for c in range((n + 7) // 8):
            covered.update(select(c, 42))
        if len(covered) != n:
            raise AssertionError(f"Cycle coverage failure for N={n}")

        counts = {fp: 0 for fp in fps}
        for c in range(n):
            for fp in select(c, 42):
                counts[fp] += 1
        if not all(v == 8 for v in counts.values()):
            raise AssertionError(f"Uniform frequency skew for N={n}")

    print("ROTATION_FAIRNESS_PASS N=[10,12,17,20]")


def verify_core_boundaries_and_storage_guard() -> None:
    core_dirs = ["Identity", "Security", "Privacy", "Networking", "Messaging"]
    forbidden_imports = re.compile(r"\bimport\s+(CoreBluetooth|SwiftUI|Security)\b")
    for sub in core_dirs:
        for f in (ROOT / "DConn" / sub).rglob("*.swift"):
            text = f.read_text(encoding="utf-8")
            no_comments = re.sub(r"//.*", "", re.sub(r"/\*.*?\*/", "", text, flags=re.S))
            m = forbidden_imports.search(no_comments)
            if m:
                raise AssertionError(f"Forbidden import '{m.group(0)}' in core file {f.relative_to(ROOT)}")
            if "InMemoryIdentitySecretStore" in no_comments:
                raise AssertionError(f"Test store leaked into core file {f.relative_to(ROOT)}")
            if re.search(r"\bUserDefaults\s*[.(]", no_comments):
                raise AssertionError(f"Forbidden UserDefaults usage in core file {f.relative_to(ROOT)}")

    for f in (ROOT / "DConn").rglob("*.swift"):
        text = f.read_text(encoding="utf-8")
        no_comments = re.sub(r"//.*", "", re.sub(r"/\*.*?\*/", "", text, flags=re.S))
        if "InMemoryIdentitySecretStore" in no_comments:
            raise AssertionError(f"Production DConn target {f.relative_to(ROOT)} must never reference InMemoryIdentitySecretStore")

    print("CORE_BOUNDARIES_AND_STORAGE_GUARD_PASS")


if __name__ == "__main__":
    verify_vectors()
    verify_rotation_fairness()
    verify_core_boundaries_and_storage_guard()
    sys.exit(0)
