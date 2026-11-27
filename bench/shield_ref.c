/*
 * bench/shield_ref.c — Reference C (gcc -O3 -mcpu=native) L4/L7 DFA WAF + FIPS 180-4 SHA-256 Forensic Chain
 * Bit-exact parity oracle for omega-shield pure seeded OM-2 benchmark on DGX Spark Grace AArch64.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define SHIELD_HDR_LEN   16u
#define SHIELD_MAX_FRAME 4608u
#define SHIELD_LOG_CAP   32768u
#define SHIELD_HIST_CAP  65536u
#define SHIELD_PKT_CAP   200000u
#define SHIELD_RX_CAP    16777216u

static uint8_t dfa_tr[256][256];
static uint8_t dfa_acc[256];
static uint8_t dfa_fail[256];
static uint8_t dfa_q[256];
static uint32_t dfa_n = 1;
static uint32_t dfa_sqa = 0;

static uint8_t rx_slab[SHIELD_RX_CAP];
static uint8_t pkt_buf[8192];

static uint8_t fc_head[32];
static uint64_t fc_cnt = 0;
static uint64_t fc_log_cnt = 0;
static uint8_t fc_prev[SHIELD_LOG_CAP][32];
static uint8_t fc_pkt_sha[SHIELD_LOG_CAP][32];
static uint64_t fc_rule[SHIELD_LOG_CAP];
static uint8_t fc_hash[SHIELD_LOG_CAP][32];

static uint64_t st_total = 0, st_allow = 0, st_drop = 0;
static uint64_t st_rule_cnt[64];
static uint8_t st_verdicts[SHIELD_PKT_CAP];
static uint64_t st_lat_hist[SHIELD_HIST_CAP];
static uint64_t st_lat_over = 0, st_lat_max = 0, st_lat_sum = 0, st_lat_cnt = 0;

static inline uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

/* Standalone FIPS 180-4 SHA-256 (software implementation for apples-to-apples comparison) */
static const uint32_t SH_K[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

static inline uint32_t rotr32(uint32_t x, uint32_t n) { return (x >> n) | (x << (32u - n)); }

static void sha256_block(uint32_t h[8], const uint8_t blk[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)blk[i*4] << 24) | ((uint32_t)blk[i*4+1] << 16) |
               ((uint32_t)blk[i*4+2] << 8) | (uint32_t)blk[i*4+3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i-15], 7) ^ rotr32(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = rotr32(w[i-2], 17) ^ rotr32(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=h[0], b=h[1], c=h[2], d=h[3], e=h[4], f=h[5], g=h[6], hh=h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = hh + S1 + ch + SH_K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
}

static void sha256_bytes(const uint8_t *data, size_t n, uint8_t dig[32]) {
    uint32_t h[8] = {
        0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
        0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u
    };
    size_t nb = n / 64u;
    for (size_t b = 0; b < nb; b++) sha256_block(h, data + b * 64u);
    uint8_t pad[128];
    memset(pad, 0, sizeof(pad));
    size_t r = n % 64u;
    if (r) memcpy(pad, data + nb * 64u, r);
    pad[r] = 0x80u;
    size_t end = (r >= 56u) ? 128u : 64u;
    uint64_t bits = (uint64_t)n * 8ull;
    for (int j = 0; j < 8; j++) pad[end - 1u - (size_t)j] = (uint8_t)((bits >> (j * 8)) & 0xffu);
    sha256_block(h, pad);
    if (end == 128u) sha256_block(h, pad + 64u);
    for (int j = 0; j < 8; j++) {
        dig[j*4+0] = (uint8_t)(h[j] >> 24);
        dig[j*4+1] = (uint8_t)(h[j] >> 16);
        dig[j*4+2] = (uint8_t)(h[j] >> 8);
        dig[j*4+3] = (uint8_t)(h[j]);
    }
}

static uint8_t ascii_lower(uint8_t b) { return (b >= 'A' && b <= 'Z') ? (uint8_t)(b + 32u) : b; }

static void dfa_add_pat(const char *pat, uint8_t rule) {
    uint32_t cur = 0;
    for (size_t i = 0; pat[i]; i++) {
        uint8_t c = ascii_lower((uint8_t)pat[i]);
        uint32_t nxt = dfa_tr[cur][c];
        if (nxt == 0) {
            nxt = dfa_n++;
            dfa_tr[cur][c] = (uint8_t)nxt;
        }
        cur = nxt;
    }
    dfa_acc[cur] = rule;
}

static void dfa_init(void) {
    memset(dfa_tr, 0, sizeof(dfa_tr));
    memset(dfa_acc, 0, sizeof(dfa_acc));
    memset(dfa_fail, 0, sizeof(dfa_fail));
    dfa_n = 1;

    dfa_add_pat("union select", 10);
    dfa_add_pat("' or 1=1", 10);
    dfa_add_pat("' or '1'='1", 10);
    dfa_add_pat("drop table", 10);
    dfa_add_pat(";--", 10);

    dfa_add_pat("<script", 20);
    dfa_add_pat("javascript:", 20);
    dfa_add_pat("onerror=", 20);

    dfa_add_pat("../", 30);
    dfa_add_pat("%2e%2e", 30);
    dfa_add_pat("/etc/passwd", 30);

    dfa_add_pat("${jndi:", 40);
    dfa_add_pat("$(cat ", 40);
    dfa_add_pat(";sh -c", 40);

    /* Rule 50: q=(a+)+; */
    uint32_t cur = 0;
    const uint8_t seq[3] = {'q', '=', 'a'};
    for (int i = 0; i < 3; i++) {
        uint32_t nxt = dfa_tr[cur][seq[i]];
        if (!nxt) { nxt = dfa_n++; dfa_tr[cur][seq[i]] = (uint8_t)nxt; }
        cur = nxt;
    }
    dfa_sqa = cur;
    uint32_t semi = dfa_tr[cur][';'];
    if (!semi) { semi = dfa_n++; dfa_tr[cur][';'] = (uint8_t)semi; }
    dfa_acc[semi] = 50;

    uint32_t qh = 0, qt = 0;
    for (uint32_t c = 0; c < 256; c++) {
        if (dfa_tr[0][c]) {
            dfa_fail[dfa_tr[0][c]] = 0;
            dfa_q[qt++] = dfa_tr[0][c];
        }
    }
    while (qh < qt) {
        uint32_t u = dfa_q[qh++];
        uint32_t fu = dfa_fail[u];
        for (uint32_t c = 0; c < 256; c++) {
            uint32_t v = dfa_tr[u][c];
            uint32_t fv = dfa_tr[fu][c];
            if (v) {
                dfa_fail[v] = (uint8_t)fv;
                if (!dfa_acc[v]) dfa_acc[v] = dfa_acc[fv];
                dfa_q[qt++] = (uint8_t)v;
            } else {
                dfa_tr[u][c] = (uint8_t)fv;
            }
        }
    }
    dfa_tr[dfa_sqa]['a'] = (uint8_t)dfa_sqa;
    for (uint32_t s = 0; s < dfa_n; s++) {
        for (uint32_t k = 'A'; k <= 'Z'; k++) dfa_tr[s][k] = dfa_tr[s][k + 32u];
    }
    for (uint32_t s = 0; s < dfa_n; s++) {
        if (dfa_acc[s]) memset(dfa_tr[s], (int)s, 256);
    }
}

static inline uint32_t shield_inspect(const uint8_t *buf, uint32_t flen) {
    if (flen < SHIELD_HDR_LEN || flen > SHIELD_MAX_FRAME) return 1u;
    uint32_t dlen = ((uint32_t)buf[14] << 8) | (uint32_t)buf[15];
    if (dlen != flen - SHIELD_HDR_LEN) return 1u;
    uint32_t proto = buf[12];
    uint32_t flags = buf[13];
    if (proto == 6u) {
        if (flags == 0u || (flags & 3u) == 3u || (flags & 6u) == 6u || (flags & 41u) == 41u) return 2u;
    } else if (proto != 17u) {
        return 3u;
    }
    uint32_t dport = ((uint32_t)buf[10] << 8) | (uint32_t)buf[11];
    if (dport == 22u || dport == 23u || dport == 445u || dport == 3389u) return 3u;

    const uint8_t *p = buf + SHIELD_HDR_LEN;
    uint32_t plen = flen - SHIELD_HDR_LEN;
    uint32_t st = 0;
    uint32_t i = 0;
    uint32_t lim4 = plen & ~3u;
    for (; i < lim4; i += 4u) {
        st = dfa_tr[st][p[i]];
        st = dfa_tr[st][p[i+1u]];
        st = dfa_tr[st][p[i+2u]];
        st = dfa_tr[st][p[i+3u]];
    }
    for (; i < plen; i++) st = dfa_tr[st][p[i]];
    return dfa_acc[st];
}

static void fc_reset(void) {
    memset(fc_head, 0, 32);
    fc_cnt = 0;
    fc_log_cnt = 0;
}

static void fc_record(const uint8_t *buf, uint32_t flen, uint64_t rule_id) {
    uint8_t pkt_sha[32];
    uint32_t n = flen > 8192u ? 8192u : flen;
    sha256_bytes(buf, n, pkt_sha);
    uint8_t pre[72];
    memcpy(pre, fc_head, 32);
    memcpy(pre + 32, pkt_sha, 32);
    for (int i = 0; i < 8; i++) pre[64 + i] = (uint8_t)((rule_id >> (i * 8)) & 0xffu);
    uint8_t h_next[32];
    sha256_bytes(pre, 72, h_next);
    if (fc_log_cnt < SHIELD_LOG_CAP) {
        memcpy(fc_prev[fc_log_cnt], fc_head, 32);
        memcpy(fc_pkt_sha[fc_log_cnt], pkt_sha, 32);
        fc_rule[fc_log_cnt] = rule_id;
        memcpy(fc_hash[fc_log_cnt], h_next, 32);
        fc_log_cnt++;
    }
    memcpy(fc_head, h_next, 32);
    fc_cnt++;
}

static uint64_t fc_verify(void) {
    uint8_t cur[32];
    memset(cur, 0, 32);
    for (uint64_t i = 0; i < fc_log_cnt; i++) {
        if (memcmp(fc_prev[i], cur, 32) != 0) return i + 1u;
        uint8_t pre[72], h[32];
        memcpy(pre, cur, 32);
        memcpy(pre + 32, fc_pkt_sha[i], 32);
        for (int b = 0; b < 8; b++) pre[64 + b] = (uint8_t)((fc_rule[i] >> (b * 8)) & 0xffu);
        sha256_bytes(pre, 72, h);
        if (memcmp(h, fc_hash[i], 32) != 0) return i + 1u;
        memcpy(cur, h, 32);
    }
    if (fc_log_cnt == fc_cnt && memcmp(cur, fc_head, 32) != 0) return fc_log_cnt + 1u;
    return 0;
}

static size_t load_batch(FILE *fp, size_t max_pkts) {
    size_t off = 0, cnt = 0;
    while (cnt < max_pkts) {
        uint8_t hdr[4];
        if (fread(hdr, 1, 4, fp) != 4) break;
        uint32_t flen = (uint32_t)hdr[0] | ((uint32_t)hdr[1] << 8) | ((uint32_t)hdr[2] << 16) | ((uint32_t)hdr[3] << 24);
        if (off + 4u + flen > SHIELD_RX_CAP) {
            fseek(fp, -4L, SEEK_CUR);
            break;
        }
        memcpy(rx_slab + off, hdr, 4);
        if (flen > 0 && fread(rx_slab + off + 4u, 1, flen, fp) != flen) break;
        off += 4u + flen;
        cnt++;
    }
    return cnt;
}

static void lat_reset(void) {
    memset(st_lat_hist, 0, sizeof(st_lat_hist));
    st_lat_over = 0; st_lat_max = 0; st_lat_sum = 0; st_lat_cnt = 0;
}

static inline void lat_record(uint64_t dt) {
    st_lat_cnt++;
    st_lat_sum += dt;
    if (dt > st_lat_max) st_lat_max = dt;
    if (dt < SHIELD_HIST_CAP) st_lat_hist[dt]++;
    else st_lat_over++;
}

static uint64_t lat_pct(uint64_t num, uint64_t den) {
    if (!st_lat_cnt) return 0;
    uint64_t target = (st_lat_cnt * num) / den;
    if (!target) target = 1;
    uint64_t acc = 0;
    for (uint64_t i = 0; i < SHIELD_HIST_CAP; i++) {
        acc += st_lat_hist[i];
        if (acc >= target) return i;
    }
    return st_lat_max;
}

static uint64_t run_pass(const char *path, int mode) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return 0;
    if (mode == 0 || mode == 1) {
        st_total = st_allow = st_drop = 0;
        memset(st_rule_cnt, 0, sizeof(st_rule_cnt));
        if (mode == 1) fc_reset();
    } else {
        lat_reset();
        if (mode == 3) fc_reset();
    }
    uint64_t tot_ns = 0, pkt_idx = 0;
    for (;;) {
        size_t nb = load_batch(fp, 50000);
        if (!nb) break;
        size_t off = 0;
        uint64_t t0 = now_ns();
        for (size_t j = 0; j < nb; j++) {
            uint32_t flen = (uint32_t)rx_slab[off] | ((uint32_t)rx_slab[off+1] << 8) |
                            ((uint32_t)rx_slab[off+2] << 16) | ((uint32_t)rx_slab[off+3] << 24);
            const uint8_t *p = rx_slab + off + 4u;
            if (mode >= 2) {
                uint64_t tp0 = now_ns();
                uint32_t r = shield_inspect(p, flen);
                if (mode == 3 && r != 0) fc_record(p, flen, r);
                uint64_t tp1 = now_ns();
                lat_record(tp1 > tp0 ? tp1 - tp0 : 0);
            } else {
                uint32_t r = shield_inspect(p, flen);
                if (mode == 1 && r != 0) fc_record(p, flen, r);
                if (pkt_idx + j < SHIELD_PKT_CAP) st_verdicts[pkt_idx + j] = (uint8_t)r;
                if (r == 0) st_allow++; else st_drop++;
                if (r < 64u) st_rule_cnt[r]++;
            }
            off += 4u + flen;
        }
        uint64_t t1 = now_ns();
        if (t1 > t0) tot_ns += (t1 - t0);
        pkt_idx += nb;
    }
    if (mode < 2) st_total = pkt_idx;
    fclose(fp);
    return tot_ns;
}

static void print_hex32(const uint8_t d[32]) {
    for (int i = 0; i < 32; i++) printf("%02x", d[i]);
    putchar('\n');
}

static uint32_t build_redos(uint32_t n_as) {
    static const char pre[] = "GET /api/search?q=";
    static const char suf[] = "! HTTP/1.1\nHost: waf.local\n\n";
    memset(pkt_buf, 0, 16);
    pkt_buf[0]=10; pkt_buf[3]=1; pkt_buf[4]=10; pkt_buf[6]=2; pkt_buf[7]=80;
    pkt_buf[8]=192; pkt_buf[9]=1; pkt_buf[11]=80; pkt_buf[12]=6; pkt_buf[13]=24;
    uint32_t p = 16;
    memcpy(pkt_buf + p, pre, sizeof(pre) - 1); p += (uint32_t)(sizeof(pre) - 1);
    memset(pkt_buf + p, 'a', n_as); p += n_as;
    memcpy(pkt_buf + p, suf, sizeof(suf) - 1); p += (uint32_t)(sizeof(suf) - 1);
    uint32_t plen = p - 16u;
    pkt_buf[14] = (uint8_t)(plen >> 8);
    pkt_buf[15] = (uint8_t)(plen & 0xffu);
    return p;
}

static void run_redos(void) {
    const uint32_t ns[] = {16,20,22,24,26,28,64,256,1024,4096};
    const uint32_t reps[] = {2000,2000,2000,2000,2000,2000,2000,2000,1000,500};
    for (size_t k = 0; k < 10; k++) {
        uint32_t flen = build_redos(ns[k]);
        volatile uint32_t rc = 0;
        uint64_t t0 = now_ns();
        for (uint32_t i = 0; i < reps[k]; i++) rc = shield_inspect(pkt_buf, flen);
        uint64_t dt = now_ns() - t0;
        if (!dt) dt = 1;
        printf("REDOS_N=%u RC=%u AVG_NS=%llu\n", ns[k], (unsigned)rc, (unsigned long long)(dt / reps[k]));
    }
}

int main(int argc, char **argv) {
    dfa_init();
    if (argc < 2) {
        fprintf(stderr, "usage: shield-ref --bench <corpus.bin> | --redos\n");
        return 1;
    }
    if (strcmp(argv[1], "--redos") == 0) {
        run_redos();
        return 0;
    }
    if (strcmp(argv[1], "--bench") == 0 && argc >= 3) {
        uint64_t dfa_ns = run_pass(argv[2], 0);
        uint64_t full_ns = run_pass(argv[2], 1);
        if (!st_total) { fprintf(stderr, "ERROR: empty corpus\n"); return 2; }
        uint64_t tv0 = now_ns();
        uint64_t vrc = fc_verify();
        uint64_t vns = now_ns() - tv0;
        (void)run_pass(argv[2], 2);
        uint64_t p50_d = lat_pct(50,100), p99_d = lat_pct(99,100), p999_d = lat_pct(999,1000), max_d = st_lat_max, over_d = st_lat_over;
        (void)run_pass(argv[2], 3);
        uint64_t p50_f = lat_pct(50,100), p99_f = lat_pct(99,100), p999_f = lat_pct(999,1000), max_f = st_lat_max;
        uint8_t vsha[32];
        sha256_bytes(st_verdicts, st_total < SHIELD_PKT_CAP ? st_total : SHIELD_PKT_CAP, vsha);

        printf("DFA_STATES=%u\n", dfa_n);
        printf("TOTAL_PKTS=%llu\n", (unsigned long long)st_total);
        printf("ALLOW_PKTS=%llu\n", (unsigned long long)st_allow);
        printf("DROP_PKTS=%llu\n", (unsigned long long)st_drop);
        printf("DFA_ONLY_TOTAL_NS=%llu\n", (unsigned long long)dfa_ns);
        printf("DFA_ONLY_PKTS_PER_SEC=%llu\n", (unsigned long long)((st_total * 1000000000ull) / (dfa_ns ? dfa_ns : 1)));
        printf("DFA_ONLY_AVG_NS=%llu\n", (unsigned long long)(dfa_ns / st_total));
        printf("FULL_CHAIN_TOTAL_NS=%llu\n", (unsigned long long)full_ns);
        printf("FULL_CHAIN_PKTS_PER_SEC=%llu\n", (unsigned long long)((st_total * 1000000000ull) / (full_ns ? full_ns : 1)));
        printf("FULL_CHAIN_AVG_NS=%llu\n", (unsigned long long)(full_ns / st_total));
        printf("LAT_DFA_P50_NS=%llu\n", (unsigned long long)p50_d);
        printf("LAT_DFA_P99_NS=%llu\n", (unsigned long long)p99_d);
        printf("LAT_DFA_P999_NS=%llu\n", (unsigned long long)p999_d);
        printf("LAT_DFA_MAX_NS=%llu\n", (unsigned long long)max_d);
        printf("LAT_DFA_OVER65K=%llu\n", (unsigned long long)over_d);
        printf("LAT_FULL_P50_NS=%llu\n", (unsigned long long)p50_f);
        printf("LAT_FULL_P99_NS=%llu\n", (unsigned long long)p99_f);
        printf("LAT_FULL_P999_NS=%llu\n", (unsigned long long)p999_f);
        printf("LAT_FULL_MAX_NS=%llu\n", (unsigned long long)max_f);
        printf("FORENSIC_CHAIN_LEN=%llu\n", (unsigned long long)fc_cnt);
        printf("FORENSIC_LOG_STORED=%llu\n", (unsigned long long)fc_log_cnt);
        printf("FORENSIC_VERIFY_RC=%llu\n", (unsigned long long)vrc);
        printf("FORENSIC_VERIFY_NS=%llu\n", (unsigned long long)vns);
        printf("FORENSIC_HEAD_SHA256="); print_hex32(fc_head);
        printf("VERDICT_SHA256="); print_hex32(vsha);
        for (int i = 0; i < 64; i++) {
            if (st_rule_cnt[i]) printf("RULE_%d=%llu\n", i, (unsigned long long)st_rule_cnt[i]);
        }
        run_redos();
        return 0;
    }
    return 1;
}
