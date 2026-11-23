#!/usr/bin/env python3
"""QUIC v2 (RFC 9369) constant derivation checks.

Every v2 constant in include/fiber/quic/QuicVersion.h is reproducible from a
derivation string the RFC itself specifies. This script recomputes them from
first principles and cross-checks against the RFC 9369 Appendix A vectors —
the "no hand-copying" discipline: if a constant in the header is mistyped,
the matching test in tests/QuicVersionTest.cpp (which pins these same values)
goes red, and this script demonstrates where the right value comes from.

Usage: python3 feature/quic_v2_kat.py
"""

import hashlib
import hmac


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand_label(secret: bytes, label: str, length: int) -> bytes:
    # RFC 8446 §7.1 HKDF-Expand-Label with an empty context: the info is the
    # HkdfLabel (length, "tls13 " + label, empty context) followed by the
    # HKDF-Expand counter byte.
    full = b"tls13 " + label.encode()
    info = length.to_bytes(2, "big") + len(full).to_bytes(1, "big") + full + b"\x00" + b"\x01"
    return hmac.new(secret, info, hashlib.sha256).digest()[:length]


def check(name: str, got: str, expect: str) -> None:
    status = "OK  " if got == expect else "FAIL"
    print(f"{status} {name:22s} {got}")
    if got != expect:
        print(f"     expected              {expect}")


def main() -> None:
    # §3.1: the version number is the first four bytes of this digest.
    check("version", hashlib.sha256(b"QUICv2 version number").digest()[:4].hex(), "6b3343cf")

    # §3.3.1: the initial salt is the first 20 bytes of this digest.
    salt = hashlib.sha256(b"QUICv2 salt").digest()[:20]
    check("initial salt", salt.hex(), "0dede3def700a6db819381be6e269dcbf9bd2ed9")

    # §3.3.3: retry integrity statics derive from this secret.
    secret = hashlib.sha256(b"QUICv2 retry secret").digest()
    check("retry secret", secret.hex(),
          "c4dd2484d681aefa4ff4d69c2c20299984a765a5d3c31982f38fc74162155e9f")
    check("retry key", hkdf_expand_label(secret, "quicv2 key", 16).hex(), "8fb4b01b56ac48e260fbcbcead7ccc92")
    check("retry nonce", hkdf_expand_label(secret, "quicv2 iv", 12).hex(), "d86969bc2d7c6d9990efb04a")

    # Appendix A.1: initial secrets for DCID 0x8394c8f03e515708.
    cid = bytes.fromhex("8394c8f03e515708")
    initial = hkdf_extract(salt, cid)
    check("A.1 initial secret", initial.hex(),
          "2062e8b3cd8d52092614b8071d0aa1fb7c2e3ac193f78b280e72d8f5751f6aba")
    client = hkdf_expand_label(initial, "client in", 32)
    server = hkdf_expand_label(initial, "server in", 32)
    check("A.1 client secret", client.hex(),
          "14ec9d6eb9fd7af83bf5a668bc17a7e283766aade7ecd0891f70f9ff7f4bf47b")
    check("A.1 server secret", server.hex(),
          "0263db1782731bf4588e7e4d93b7463907cb8cd8200b5da55a8bd488eafc37c1")
    check("A.1 client key", hkdf_expand_label(client, "quicv2 key", 16).hex(),
          "8b1a0bc121284290a29e0971b5cd045d")
    check("A.1 client iv", hkdf_expand_label(client, "quicv2 iv", 12).hex(), "91f73e2351d8fa91660e909f")
    check("A.1 client hp", hkdf_expand_label(client, "quicv2 hp", 16).hex(),
          "45b95e15235d6f45a6b19cbcb0294ba9")
    check("A.1 server key", hkdf_expand_label(server, "quicv2 key", 16).hex(),
          "82db637861d55e1d011f19ea71d5d2a7")
    check("A.1 server iv", hkdf_expand_label(server, "quicv2 iv", 12).hex(), "dd13c276499c0249d3310652")
    check("A.1 server hp", hkdf_expand_label(server, "quicv2 hp", 16).hex(),
          "edf6d05c83121201b436e16877593c3a")

    # Appendix A.5: quicv2 labels applied to a 1-RTT secret.
    app = bytes.fromhex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b")
    check("A.5 key", hkdf_expand_label(app, "quicv2 key", 32).hex(),
          "3bfcddd72bcf02541d7fa0dd1f5f9eeea817e09a6963a0e6c7df0f9a1bab90f2")
    check("A.5 iv", hkdf_expand_label(app, "quicv2 iv", 12).hex(), "a6b5bc6ab7dafce30ffff5dd")
    check("A.5 hp", hkdf_expand_label(app, "quicv2 hp", 32).hex(),
          "d659760d2ba434a226fd37b35c69e2da8211d10c4f12538787d65645d5d1b8e2")
    check("A.5 ku", hkdf_expand_label(app, "quicv2 ku", 32).hex(),
          "c69374c49e3d2a9466fa689e49d476db5d0dfbc87d32ceeaa6343fd0ae4c7d88")


if __name__ == "__main__":
    main()
