#!/usr/bin/env bash
set -euo pipefail

# Build a compact KGEO v1 binary GeoIP database (`geoip.bin`) for Kaisen.
#
# Binary layout (big-endian):
#   Header (16 bytes):
#     [0..4]   "KGEO"
#     [4]      version = 1
#     [5..8]   reserved (0)
#     [8..12]  v4_count (u32)
#     [12..16] v6_count (u32)
#   IPv4 records (10 bytes each): start(u32), end(u32), cc([u8; 2])
#   IPv6 records (34 bytes each): start(u128), end(u128), cc([u8; 2])
#
# Usage:
#   # 1. Build from a directory of <CC>.txt CIDR files (e.g. CN.txt, JP.txt):
#   ./scripts/build-geoip.sh --from-dir ./cidrs --output geoip.bin
#
#   # 2. Fetch official APNIC delegated allocation list (covers CN, JP, HK, TW, SG, KR, AU, ...):
#   ./scripts/build-geoip.sh --fetch-apnic --countries CN,JP --output geoip.bin

python3 - "$@" <<'PY'
import argparse
import ipaddress
import os
import struct
import sys
import urllib.request

APNIC_URL = "https://ftp.apnic.net/stats/apnic/delegated-apnic-latest"


def merge_ranges(ranges):
    if not ranges:
        return []
    ranges.sort(key=lambda r: (r[0], r[1]))
    merged = [ranges[0]]
    for start, end, cc in ranges[1:]:
        p_start, p_end, p_cc = merged[-1]
        if p_cc == cc and start <= p_end + 1:
            if end > p_end:
                merged[-1] = (p_start, end, p_cc)
        else:
            merged.append((start, end, cc))
    return merged


def parse_cidr_file(path, cc, v4_out, v6_out):
    with open(path, "r", encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            net = ipaddress.ip_network(line, strict=False)
            start = int(net.network_address)
            end = int(net.broadcast_address)
            if net.version == 4:
                v4_out.append((start, end, cc))
            else:
                v6_out.append((start, end, cc))


def fetch_apnic(countries, v4_out, v6_out):
    print(f"Downloading {APNIC_URL} ...", file=sys.stderr)
    with urllib.request.urlopen(APNIC_URL, timeout=60) as resp:
        text = resp.read().decode("utf-8", errors="replace")

    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        parts = line.split("|")
        if len(parts) < 7:
            continue
        _reg, cc, rtype, start_ip, value, _date, status = parts[:7]
        if status not in ("allocated", "assigned"):
            continue
        cc = cc.upper()
        if len(cc) != 2 or not cc.isalpha():
            continue
        if countries and cc not in countries:
            continue
        cc_bytes = cc.encode("ascii")
        if rtype == "ipv4":
            start = int(ipaddress.IPv4Address(start_ip))
            count = int(value)
            v4_out.append((start, start + count - 1, cc_bytes))
        elif rtype == "ipv6":
            net = ipaddress.IPv6Network(f"{start_ip}/{int(value)}", strict=False)
            v6_out.append((int(net.network_address), int(net.broadcast_address), cc_bytes))


def write_kgeo(path, v4_ranges, v6_ranges):
    v4 = merge_ranges(v4_ranges)
    v6 = merge_ranges(v6_ranges)
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "wb") as f:
        f.write(struct.pack(">4sBBBBII", b"KGEO", 1, 0, 0, 0, len(v4), len(v6)))
        for start, end, cc in v4:
            f.write(struct.pack(">II2s", start, end, cc))
        for start, end, cc in v6:
            f.write(start.to_bytes(16, "big"))
            f.write(end.to_bytes(16, "big"))
            f.write(cc)
    size_kb = os.path.getsize(path) / 1024.0
    print(f"Wrote {path}: {len(v4)} IPv4 + {len(v6)} IPv6 ranges ({size_kb:.1f} KiB)")


def main():
    parser = argparse.ArgumentParser(description="Build Kaisen KGEO v1 binary GeoIP database.")
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--from-dir", help="Directory containing <CC>.txt CIDR files (e.g. CN.txt, JP.txt)")
    src.add_argument("--fetch-apnic", action="store_true", help="Fetch delegated IPv4/IPv6 ranges from APNIC")
    parser.add_argument("--countries", default="CN,JP", help="Comma-separated ISO-3166 codes to include (empty for all)")
    parser.add_argument("--output", "-o", required=True, help="Output KGEO file path (e.g. geoip.bin)")
    args = parser.parse_args()

    countries = {c.strip().upper() for c in args.countries.split(",") if c.strip()}
    v4, v6 = [], []

    if args.from_dir:
        for entry in sorted(os.listdir(args.from_dir)):
            if not entry.endswith(".txt"):
                continue
            cc = os.path.splitext(entry)[0].upper()
            if len(cc) != 2 or not cc.isalpha():
                continue
            if countries and cc not in countries:
                continue
            parse_cidr_file(os.path.join(args.from_dir, entry), cc.encode("ascii"), v4, v6)
    elif args.fetch_apnic:
        fetch_apnic(countries, v4, v6)

    write_kgeo(args.output, v4, v6)


if __name__ == "__main__":
    main()
PY
