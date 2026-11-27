#!/usr/bin/env python3
"""
Deterministic 200,000-packet synthetic L4+L7 HTTP/WAF benchmark corpus generator.
Generates framed binary records: [u32_le frame_len][16B L4 header][L7 HTTP payload]
for defensive WAF throughput, latency, ReDoS resilience, and 3-way parity verification.
"""
import hashlib
import random
import struct
import sys

SEED = 0x534849454C443031  # "SHIELD01"
TOTAL_PKTS = 200_000


def pack_l4(src_ip, dst_ip, sport, dport, proto, flags, payload, declared_len=None):
    if declared_len is None:
        declared_len = len(payload)
    hdr = struct.pack(
        "!IIHHBBH",
        src_ip,
        dst_ip,
        sport,
        dport,
        proto,
        flags,
        declared_len & 0xFFFF,
    )
    return hdr + payload


def make_clean_pkt(rng, idx):
    methods = [b"GET", b"POST", b"PUT", b"HEAD"]
    paths = [
        b"/api/v1/items",
        b"/api/v2/catalog",
        b"/static/js/app.bundle.js",
        b"/healthz",
        b"/v1/orders/status",
        b"/metrics/summary",
        b"/docs/guide/index.html",
        b"/api/v1/profile",
    ]
    hosts = [b"api.example.com", b"shop.example.com", b"cdn.example.net", b"edge.local"]
    uas = [b"Mozilla/5.0", b"curl/8.5.0", b"Go-http-client/2.0", b"EdgeProbe/1.2"]
    m = methods[idx % len(methods)]
    p = paths[(idx // 4) % len(paths)]
    h = hosts[(idx // 16) % len(hosts)]
    ua = uas[(idx // 64) % len(uas)]
    qval = f"page={(idx % 97) + 1}&id={idx}&tag=v{(idx % 7)}".encode()
    if m == b"POST":
        body = f'{{"req":{idx},"ok":true,"qty":{(idx % 12) + 1}}}'.encode()
        pay = (
            m + b" " + p + b"?" + qval + b" HTTP/1.1\r\n"
            b"Host: " + h + b"\r\n"
            b"User-Agent: " + ua + b"\r\n"
            b"Content-Type: application/json\r\n\r\n" + body
        )
    else:
        pay = (
            m + b" " + p + b"?" + qval + b" HTTP/1.1\r\n"
            b"Host: " + h + b"\r\n"
            b"User-Agent: " + ua + b"\r\n"
            b"Accept: application/json\r\n\r\n"
        )
    dport = (80, 443, 8080, 8443)[idx % 4]
    proto = 6 if (idx % 10) != 9 else 17
    flags = 0x18 if proto == 6 else 0x00
    return pack_l4(0x0A000001 + (idx & 0xFFFF), 0x0A010001, 1024 + (idx % 50000), dport, proto, flags, pay)


def make_redos_adversarial(idx, n_as):
    pay = (
        b"GET /api/search?q="
        + (b"a" * n_as)
        + b"! HTTP/1.1\r\nHost: waf.example.com\r\nX-Req: "
        + str(idx).encode()
        + b"\r\n\r\n"
    )
    return pack_l4(0xC0A80101 + (idx & 0xFF), 0x0A010001, 20000 + (idx % 30000), 443, 6, 0x18, pay)


def make_rule1_pkt(idx):
    kind = idx % 3
    if kind == 0:
        # Truncated header (<16 bytes)
        return bytes([10, 0, 0, idx & 0xFF, 1, 2, 3, 4])
    elif kind == 1:
        # Oversized frame (>4608 bytes)
        pay = b"GET /blob?d=" + (b"x" * 4620) + b" HTTP/1.1\r\nHost: a\r\n\r\n"
        return pack_l4(0x0A000001, 0x0A010001, 12345, 80, 6, 0x18, pay)
    else:
        # Header declared payload length mismatch
        pay = b"GET /mismatch/" + str(idx).encode() + b" HTTP/1.1\r\nHost: a\r\n\r\n"
        return pack_l4(0x0A000001, 0x0A010001, 12345, 80, 6, 0x18, pay, declared_len=len(pay) + 7)


def make_rule2_pkt(idx):
    bad_flags = (0x00, 0x03, 0x06, 0x29)[idx % 4]
    pay = b"GET /probe/" + str(idx).encode() + b" HTTP/1.1\r\nHost: waf.local\r\n\r\n"
    return pack_l4(0x0A020001 + (idx & 0xFF), 0x0A010001, 30000 + (idx % 10000), 443, 6, bad_flags, pay)


def make_rule3_pkt(idx):
    pay = b"GET /admin/" + str(idx).encode() + b" HTTP/1.1\r\nHost: waf.local\r\n\r\n"
    kind = idx % 5
    if kind == 4:
        return pack_l4(0x0A030001, 0x0A010001, 40000, 443, 99, 0x00, pay)
    bad_port = (22, 23, 445, 3389)[kind]
    return pack_l4(0x0A030001, 0x0A010001, 40000 + (idx % 1000), bad_port, 6, 0x18, pay)


def make_rule10_pkt(idx):
    variants = [
        b"GET /items?id=1 UNION SELECT col FROM tbl HTTP/1.1\r\nHost: x\r\n\r\n",
        b"GET /items?id=1 uNiOn SeLeCt col FROM tbl HTTP/1.1\r\nHost: x\r\n\r\n",
        b"GET /auth?u=test' OR 1=1&r=" + str(idx).encode() + b" HTTP/1.1\r\nHost: x\r\n\r\n",
        b"GET /auth?u=test' or '1'='1&r=" + str(idx).encode() + b" HTTP/1.1\r\nHost: x\r\n\r\n",
        b"POST /q HTTP/1.1\r\nHost: x\r\n\r\nq=DrOp TaBlE sample_" + str(idx).encode(),
        b"GET /q?s=abc;--comment_" + str(idx).encode() + b" HTTP/1.1\r\nHost: x\r\n\r\n",
    ]
    return pack_l4(0x0A040001, 0x0A010001, 15000 + (idx % 20000), 443, 6, 0x18, variants[idx % len(variants)])


def make_rule20_pkt(idx):
    variants = [
        b"GET /c?m=<script>noop(" + str(idx).encode() + b")</script> HTTP/1.1\r\nHost: x\r\n\r\n",
        b"GET /c?m=<ScRiPt>noop(" + str(idx).encode() + b")</script> HTTP/1.1\r\nHost: x\r\n\r\n",
        b"GET /r?u=JaVaScRiPt:void(" + str(idx).encode() + b") HTTP/1.1\r\nHost: x\r\n\r\n",
        b"POST /bio HTTP/1.1\r\nHost: x\r\n\r\n<img src=x OnErRoR=fn(" + str(idx).encode() + b")>",
    ]
    return pack_l4(0x0A050001, 0x0A010001, 16000 + (idx % 20000), 443, 6, 0x18, variants[idx % len(variants)])


def make_rule30_pkt(idx):
    variants = [
        b"GET /files/../../sample_" + str(idx).encode() + b".txt HTTP/1.1\r\nHost: x\r\n\r\n",
        b"GET /dl?f=%2e%2e%2fitem_" + str(idx).encode() + b" HTTP/1.1\r\nHost: x\r\n\r\n",
        b"GET /dl?f=%2E%2E%2fitem_" + str(idx).encode() + b" HTTP/1.1\r\nHost: x\r\n\r\n",
        b"GET /check?p=/etc/passwd&n=" + str(idx).encode() + b" HTTP/1.1\r\nHost: x\r\n\r\n",
    ]
    return pack_l4(0x0A060001, 0x0A010001, 17000 + (idx % 20000), 443, 6, 0x18, variants[idx % len(variants)])


def make_rule40_pkt(idx):
    variants = [
        b"GET / HTTP/1.1\r\nHost: x\r\nUser-Agent: ${jndi:test://" + str(idx).encode() + b"}\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: x\r\nUser-Agent: ${JnDi:test://" + str(idx).encode() + b"}\r\n\r\n",
        b"POST /job HTTP/1.1\r\nHost: x\r\n\r\narg=$(cat sample_" + str(idx).encode() + b")",
        b"GET /job?x=1;sh -c test_" + str(idx).encode() + b" HTTP/1.1\r\nHost: x\r\n\r\n",
    ]
    return pack_l4(0x0A070001, 0x0A010001, 18000 + (idx % 20000), 443, 6, 0x18, variants[idx % len(variants)])


def make_rule50_pkt(idx):
    n_as = (idx % 48) + 1
    pay = b"GET /api/search?q=" + (b"a" * n_as) + b";&id=" + str(idx).encode() + b" HTTP/1.1\r\nHost: x\r\n\r\n"
    return pack_l4(0x0A080001, 0x0A010001, 19000 + (idx % 20000), 443, 6, 0x18, pay)


def main():
    out_path = sys.argv[1] if len(sys.argv) > 1 else "corpus_200k.bin"
    rng = random.Random(SEED)
    pkts = []

    for i in range(169_000):
        pkts.append(make_clean_pkt(rng, i))
    for i in range(500):
        pkts.append(make_redos_adversarial(i, 4096))
    for i in range(500):
        pkts.append(make_redos_adversarial(500 + i, 512))
    for i in range(3_000):
        pkts.append(make_rule1_pkt(i))
    for i in range(3_000):
        pkts.append(make_rule2_pkt(i))
    for i in range(3_000):
        pkts.append(make_rule3_pkt(i))
    for i in range(6_000):
        pkts.append(make_rule10_pkt(i))
    for i in range(5_000):
        pkts.append(make_rule20_pkt(i))
    for i in range(4_000):
        pkts.append(make_rule30_pkt(i))
    for i in range(4_000):
        pkts.append(make_rule40_pkt(i))
    for i in range(2_000):
        pkts.append(make_rule50_pkt(i))

    assert len(pkts) == TOTAL_PKTS
    rng.shuffle(pkts)

    h = hashlib.sha256()
    total_bytes = 0
    with open(out_path, "wb") as f:
        for p in pkts:
            rec = struct.pack("<I", len(p)) + p
            f.write(rec)
            h.update(rec)
            total_bytes += len(rec)

    print(f"CORPUS_PATH={out_path}")
    print(f"CORPUS_PKTS={len(pkts)}")
    print(f"CORPUS_BYTES={total_bytes}")
    print(f"CORPUS_SHA256={h.hexdigest()}")


if __name__ == "__main__":
    main()
