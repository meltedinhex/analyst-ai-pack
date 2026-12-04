#!/usr/bin/env python3
"""Check a PE for an embedded Authenticode signature and summarize the certificate blob.

Parses the PE optional-header security data directory (index 4) to detect an embedded PKCS#7
signature (WIN_CERTIFICATE), reporting its presence, size, and revision/type. Deep certificate
parsing and cryptographic verification require a PKCS#7 library / OS tooling; this gives a fast,
dependency-free presence check. It parses bytes statically and never executes the sample.
"""
from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path

WIN_CERT_TYPE = {0x0001: "X509", 0x0002: "PKCS_SIGNED_DATA", 0x0003: "RESERVED",
                 0x0004: "TS_STACK_SIGNED"}


def check(path: str) -> dict:
    data = Path(path).read_bytes()
    if data[:2] != b"MZ":
        return {"error": "not a PE"}
    if len(data) < 64:
        return {"error": "truncated DOS header"}
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew < 64 or e_lfanew + 24 > len(data):
        return {"error": "PE header offset is outside the file"}
    if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        return {"error": "no PE signature"}
    opt = e_lfanew + 24
    opt_size = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    if opt_size < 2 or opt + opt_size > len(data):
        return {"error": "truncated optional header"}
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic not in (0x10B, 0x20B):
        return {"error": "unsupported PE optional-header magic"}
    pe32_plus = magic == 0x20B
    dd_offset = opt + (112 if pe32_plus else 96)
    if dd_offset > opt + opt_size:
        return {"error": "optional header omits the data-directory count"}
    directory_count = struct.unpack_from("<I", data, dd_offset - 4)[0]
    if directory_count <= 4:
        return {"signed_embedded": False,
                "note": "no security data directory (may still be catalog-signed)"}
    sec_dir = dd_offset + 4 * 8  # security directory is index 4
    if sec_dir + 8 > opt + opt_size:
        return {"error": "truncated security data directory"}
    rva, size = struct.unpack_from("<II", data, sec_dir)
    if not rva and not size:
        return {"signed_embedded": False,
                "note": "no embedded signature (may still be catalog-signed)"}
    # For the security directory, 'rva' is a file offset (not an RVA)
    if (rva < opt + opt_size or rva % 8 or size < 8
            or rva > len(data) or size > len(data) - rva):
        return {"error": "certificate table range is invalid or truncated"}
    dwlen, wrev, wtype = struct.unpack_from("<IHH", data, rva)
    if dwlen < 8 or dwlen > size:
        return {"error": "WIN_CERTIFICATE length is outside the certificate table"}
    return {
        "signed_embedded": True,
        "certificate_table_offset": rva,
        "certificate_table_size": size,
        "win_cert_length": dwlen,
        "revision": hex(wrev),
        "type": WIN_CERT_TYPE.get(wtype, hex(wtype)),
        "note": "presence only; verify cryptographically with signtool / "
                "Get-AuthenticodeSignature",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check Authenticode signature presence")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("check")
    p.add_argument("file")
    args = parser.parse_args(argv)
    try:
        result = check(args.file)
    except OSError as exc:
        result = {"error": str(exc)}
    print(json.dumps(result, indent=2))
    return 2 if "error" in result else 0


if __name__ == "__main__":
    sys.exit(main())
