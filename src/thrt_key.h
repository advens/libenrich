/* thrt_key.h: typed canonical keys for the string indicators of a .thrt.
 *
 * A feed and a log write the same indicator in different ways: case, a
 * trailing dot, a scheme, a default port, percent escapes, an IDN label,
 * a defanged "hxxp" or "[.]". A key is the indicator's type tag, a colon
 * and its canonical form, so the builder and every lookup agree on one
 * spelling. Addresses are not keys: they stay in the range tables.
 *
 *   h:  host, matched exactly
 *   d:  domain, matched for itself and every subdomain
 *   u:  URL without scheme, userinfo or fragment
 *   x:  hex digest (md5, sha1, sha224, sha256, sha384, sha512)
 *   e:  email address
 *   o:  any other value, trimmed and otherwise verbatim
 *
 * Every function writes into a caller buffer, checks every write against
 * its capacity, and returns 0 when the value is refused or does not fit.
 * No allocation: the lookup path calls these per field.
 *
 * Copyright 2026 Advens.
 *
 * This file is part of libenrich.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *       http://www.apache.org/licenses/LICENSE-2.0
 *       -or-
 *       see LICENSE in the source distribution
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef THRT_KEY_H
#define THRT_KEY_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>

#include "thrt_ipparse.h"

#ifndef IP_TEXT_MAX
#define IP_TEXT_MAX 46 /* INET6_ADDRSTRLEN */
#endif

#define THRT_KEY_HOST 'h'
#define THRT_KEY_DOMAIN 'd'
#define THRT_KEY_URL 'u'
#define THRT_KEY_DIGEST 'x'
#define THRT_KEY_EMAIL 'e'
#define THRT_KEY_OTHER 'o'
/* Not a key: thrt_key_guess() found an address, which the range tables
 * hold. */
#define THRT_KEY_IP 'i'

/* The bit of a key tag in a key_types mask, 0 for an unknown tag. */
static inline uint32_t thrt_key_bit(char tag) {
    switch (tag) {
    case THRT_KEY_HOST: return 1u;
    case THRT_KEY_DOMAIN: return 2u;
    case THRT_KEY_URL: return 4u;
    case THRT_KEY_DIGEST: return 8u;
    case THRT_KEY_EMAIL: return 16u;
    case THRT_KEY_OTHER: return 32u;
    case THRT_KEY_IP: return 64u;
    default: return 0u;
    }
}

/* Longest canonical key. A URL path or query byte that must be escaped
 * takes three bytes, punycode is bounded by the 253-byte host limit, and
 * the tag takes two. A caller sizes its buffer with
 * THRT_KEY_CAP(input length). */
#define THRT_HOST_MAX 253
#define THRT_LABEL_MAX 63
#define THRT_KEY_CAP(len) (3 * (len) + 2 + THRT_HOST_MAX + 8)
/* Longest value a key is made from (ENRICH_VALUE_MAX). */
#define THRT_KEY_INPUT_MAX 4096

/* thrt_key_make() flags. */
#define THRT_KEY_REFANG 0x1u /* undo "hxxp", "[.]", "[@]"; feeds only */

/* Where the host sits inside a "u:" key, so a lookup can try it next. */
typedef struct {
    size_t host_off;
    size_t host_len;
    int host_ip; /* 0, 4 or 6: the host is an address */
} thrt_url_parts_t;

/* ------------------------------------------------------------------------
 * Small helpers.
 * ------------------------------------------------------------------------ */

static inline char thrt_lower(char c) {
    return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

static inline int thrt_is_space(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

/* What one pass over a value learns about its bytes. */
typedef struct {
    unsigned char hex;   /* every byte is 0-9 a-f A-F */
    unsigned char v4;    /* every byte is 0-9 or '.' */
    unsigned char v6;    /* every byte is 0-9 a-f A-F ':' '.' */
    unsigned char host;  /* every byte is a-z A-Z 0-9 '-' '_' '.' */
    unsigned char ndh;   /* some byte is a letter, '-' or '_' */
    unsigned char dot;   /* some byte is '.' */
    unsigned char spec;  /* some byte is '/' '@' '?' ':' */
    unsigned char blank; /* some byte is a space, tab, CR or LF */
} thrt_scan_t;

/* 16 bytes at a time with SSE2 (every x86-64) or NEON (every AArch64),
 * byte by byte elsewhere or with THRT_SCAN_SCALAR defined (the tests
 * build both). The last chunk is padded with '0', which every "all"
 * class holds and no "some" class does. */
#if defined(THRT_SCAN_SCALAR)
#elif defined(__SSE2__) || defined(_M_X64)
    #include <emmintrin.h>
    #define THRT_SCAN_SSE2 1
#elif defined(__aarch64__) || defined(_M_ARM64)
    #include <arm_neon.h>
    #define THRT_SCAN_NEON 1
#endif

#if defined(THRT_SCAN_SSE2)
/* Bytes in [lo, lo + n): shifted so the range starts at -128, then a
 * signed compare. */
static inline __m128i thrt_in_range(__m128i x, unsigned char lo, unsigned char n) {
    return _mm_cmplt_epi8(_mm_add_epi8(x, _mm_set1_epi8((char)(unsigned char)(0x80u - lo))),
                          _mm_set1_epi8((char)(unsigned char)(0x80u + n)));
}

static inline __m128i thrt_eq(__m128i x, char c) {
    return _mm_cmpeq_epi8(x, _mm_set1_epi8(c));
}

static __attribute__((unused)) void thrt_scan(const char *v, size_t len, thrt_scan_t *r) {
    __m128i hex = _mm_set1_epi8(-1), v4 = hex, v6 = hex, host = hex;
    __m128i ndh = _mm_setzero_si128(), dot = ndh, spec = ndh, blank = ndh;
    size_t i = 0;
    for (;;) {
        __m128i x, lc, dg, af, az, dt, co, hy;
        if (i + 16 <= len) {
            x = _mm_loadu_si128((const __m128i *)(const void *)(v + i));
        } else {
            char pad[16];
            if (i == len) break;
            memset(pad, '0', sizeof pad);
            memcpy(pad, v + i, len - i);
            x = _mm_loadu_si128((const __m128i *)(const void *)pad);
        }
        lc = _mm_or_si128(x, _mm_set1_epi8(0x20));
        dg = thrt_in_range(x, '0', 10);
        af = thrt_in_range(lc, 'a', 6);
        az = thrt_in_range(lc, 'a', 26);
        dt = thrt_eq(x, '.');
        co = thrt_eq(x, ':');
        hy = _mm_or_si128(thrt_eq(x, '-'), thrt_eq(x, '_'));
        hex = _mm_and_si128(hex, _mm_or_si128(dg, af));
        v4 = _mm_and_si128(v4, _mm_or_si128(dg, dt));
        v6 = _mm_and_si128(v6, _mm_or_si128(_mm_or_si128(dg, af), _mm_or_si128(co, dt)));
        host = _mm_and_si128(host, _mm_or_si128(_mm_or_si128(dg, az), _mm_or_si128(hy, dt)));
        ndh = _mm_or_si128(ndh, _mm_or_si128(az, hy));
        dot = _mm_or_si128(dot, dt);
        spec = _mm_or_si128(spec, _mm_or_si128(_mm_or_si128(thrt_eq(x, '/'), thrt_eq(x, '@')),
                                               _mm_or_si128(thrt_eq(x, '?'), co)));
        blank = _mm_or_si128(blank, _mm_or_si128(_mm_or_si128(thrt_eq(x, ' '), thrt_eq(x, '\t')),
                                                 _mm_or_si128(thrt_eq(x, '\r'), thrt_eq(x, '\n'))));
        if (i + 16 > len) break;
        i += 16;
    }
    r->hex = _mm_movemask_epi8(hex) == 0xFFFF;
    r->v4 = _mm_movemask_epi8(v4) == 0xFFFF;
    r->v6 = _mm_movemask_epi8(v6) == 0xFFFF;
    r->host = _mm_movemask_epi8(host) == 0xFFFF;
    r->ndh = _mm_movemask_epi8(ndh) != 0;
    r->dot = _mm_movemask_epi8(dot) != 0;
    r->spec = _mm_movemask_epi8(spec) != 0;
    r->blank = _mm_movemask_epi8(blank) != 0;
}

static __attribute__((unused)) void thrt_lower_copy(char *out, const char *v, size_t len) {
    size_t i = 0;
    for (; i + 16 <= len; i += 16) {
        __m128i x = _mm_loadu_si128((const __m128i *)(const void *)(v + i));
        __m128i up = _mm_and_si128(thrt_in_range(x, 'A', 26), _mm_set1_epi8(0x20));
        _mm_storeu_si128((__m128i *)(void *)(out + i), _mm_or_si128(x, up));
    }
    for (; i < len; i++) out[i] = thrt_lower(v[i]);
}

#elif defined(THRT_SCAN_NEON)
static inline uint8x16_t thrt_in_range(uint8x16_t x, unsigned char lo, unsigned char n) {
    return vcltq_u8(vsubq_u8(x, vdupq_n_u8(lo)), vdupq_n_u8(n));
}

static inline uint8x16_t thrt_eq(uint8x16_t x, char c) {
    return vceqq_u8(x, vdupq_n_u8((unsigned char)c));
}

static __attribute__((unused)) void thrt_scan(const char *v, size_t len, thrt_scan_t *r) {
    uint8x16_t hex = vdupq_n_u8(0xFF), v4 = hex, v6 = hex, host = hex;
    uint8x16_t ndh = vdupq_n_u8(0), dot = ndh, spec = ndh, blank = ndh;
    size_t i = 0;
    for (;;) {
        uint8x16_t x, lc, dg, af, az, dt, co, hy;
        if (i + 16 <= len) {
            x = vld1q_u8((const uint8_t *)v + i);
        } else {
            uint8_t pad[16];
            if (i == len) break;
            memset(pad, '0', sizeof pad);
            memcpy(pad, v + i, len - i);
            x = vld1q_u8(pad);
        }
        lc = vorrq_u8(x, vdupq_n_u8(0x20));
        dg = thrt_in_range(x, '0', 10);
        af = thrt_in_range(lc, 'a', 6);
        az = thrt_in_range(lc, 'a', 26);
        dt = thrt_eq(x, '.');
        co = thrt_eq(x, ':');
        hy = vorrq_u8(thrt_eq(x, '-'), thrt_eq(x, '_'));
        hex = vandq_u8(hex, vorrq_u8(dg, af));
        v4 = vandq_u8(v4, vorrq_u8(dg, dt));
        v6 = vandq_u8(v6, vorrq_u8(vorrq_u8(dg, af), vorrq_u8(co, dt)));
        host = vandq_u8(host, vorrq_u8(vorrq_u8(dg, az), vorrq_u8(hy, dt)));
        ndh = vorrq_u8(ndh, vorrq_u8(az, hy));
        dot = vorrq_u8(dot, dt);
        spec = vorrq_u8(spec, vorrq_u8(vorrq_u8(thrt_eq(x, '/'), thrt_eq(x, '@')), vorrq_u8(thrt_eq(x, '?'), co)));
        blank = vorrq_u8(blank, vorrq_u8(vorrq_u8(thrt_eq(x, ' '), thrt_eq(x, '\t')),
                                         vorrq_u8(thrt_eq(x, '\r'), thrt_eq(x, '\n'))));
        if (i + 16 > len) break;
        i += 16;
    }
    r->hex = vminvq_u8(hex) != 0;
    r->v4 = vminvq_u8(v4) != 0;
    r->v6 = vminvq_u8(v6) != 0;
    r->host = vminvq_u8(host) != 0;
    r->ndh = vmaxvq_u8(ndh) != 0;
    r->dot = vmaxvq_u8(dot) != 0;
    r->spec = vmaxvq_u8(spec) != 0;
    r->blank = vmaxvq_u8(blank) != 0;
}

static __attribute__((unused)) void thrt_lower_copy(char *out, const char *v, size_t len) {
    size_t i = 0;
    for (; i + 16 <= len; i += 16) {
        uint8x16_t x = vld1q_u8((const uint8_t *)v + i);
        uint8x16_t up = vandq_u8(thrt_in_range(x, 'A', 26), vdupq_n_u8(0x20));
        vst1q_u8((uint8_t *)out + i, vorrq_u8(x, up));
    }
    for (; i < len; i++) out[i] = thrt_lower(v[i]);
}

#else
static __attribute__((unused)) void thrt_scan(const char *v, size_t len, thrt_scan_t *r) {
    unsigned char hex = 1, v4 = 1, v6 = 1, host = 1, ndh = 0, dot = 0, spec = 0, blank = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)v[i], lc = (unsigned char)(c | 0x20);
        unsigned char dg = (unsigned char)(c - '0') < 10, af = (unsigned char)(lc - 'a') < 6;
        unsigned char az = (unsigned char)(lc - 'a') < 26, dt = c == '.', co = c == ':';
        unsigned char hy = (unsigned char)((c == '-') | (c == '_'));
        hex &= (unsigned char)(dg | af);
        v4 &= (unsigned char)(dg | dt);
        v6 &= (unsigned char)(dg | af | co | dt);
        host &= (unsigned char)(dg | az | hy | dt);
        ndh |= (unsigned char)(az | hy);
        dot |= dt;
        spec |= (unsigned char)((c == '/') | (c == '@') | (c == '?') | co);
        blank |= (unsigned char)((c == ' ') | (c == '\t') | (c == '\r') | (c == '\n'));
    }
    r->hex = hex;
    r->v4 = v4;
    r->v6 = v6;
    r->host = host;
    r->ndh = ndh;
    r->dot = dot;
    r->spec = spec;
    r->blank = blank;
}

static __attribute__((unused)) void thrt_lower_copy(char *out, const char *v, size_t len) {
    for (size_t i = 0; i < len; i++) out[i] = thrt_lower(v[i]);
}
#endif

static __attribute__((unused)) void thrt_trim(const char **v, size_t *len) {
    const char *s = *v;
    size_t n = *len;
    while (n > 0 && thrt_is_space(s[0])) {
        s++;
        n--;
    }
    while (n > 0 && thrt_is_space(s[n - 1])) n--;
    *v = s;
    *len = n;
}

/* Case-insensitive compare of n bytes of s against a lowercase literal. */
static __attribute__((unused)) int thrt_ieq(const char *s, size_t len, const char *lit) {
    size_t n = strlen(lit);
    if (len < n) return 0;
    for (size_t i = 0; i < n; i++)
        if (thrt_lower(s[i]) != lit[i]) return 0;
    return 1;
}

/* Undo the usual defanging of feed values. The output is never longer
 * than the input, so cap >= len always suffices. Returns the new length,
 * or 0 when cap is too small. */
static __attribute__((unused)) size_t thrt_refang(const char *v, size_t len, char *out, size_t cap) {
    static const struct {
        const char *from;
        char to;
    } subs[] = {
        {"[.]", '.'}, {"(.)", '.'}, {"{.}", '.'}, {"[dot]", '.'}, {"(dot)", '.'}, {"{dot}", '.'},
        {"[:]", ':'}, {"[@]", '@'}, {"[at]", '@'}, {"(at)", '@'}, {"[/]", '/'},
    };
    size_t i = 0, o = 0;
    if (cap < len) return 0;
    /* A defanged scheme: hxxp, hxxps, hXXp, fxp. */
    if (thrt_ieq(v, len, "hxxp")) {
        memcpy(out, "http", 4);
        i = o = 4;
    } else if (thrt_ieq(v, len, "fxp://")) {
        memcpy(out, "ftp", 3);
        i = o = 3;
    }
    while (i < len) {
        size_t k;
        if (v[i] == '[' || v[i] == '(' || v[i] == '{') {
            for (k = 0; k < sizeof subs / sizeof subs[0]; k++) {
                if (thrt_ieq(v + i, len - i, subs[k].from)) break;
            }
            if (k < sizeof subs / sizeof subs[0]) {
                out[o++] = subs[k].to;
                i += strlen(subs[k].from);
                continue;
            }
        }
        out[o++] = v[i++];
    }
    return o;
}

/* ------------------------------------------------------------------------
 * Punycode (RFC 3492), for one IDN label.
 * ------------------------------------------------------------------------ */

static __attribute__((unused)) uint32_t thrt_puny_adapt(uint32_t delta, uint32_t numpoints, int first) {
    uint32_t k = 0;
    delta = first ? delta / 700 : delta / 2;
    delta += delta / numpoints;
    while (delta > ((36 - 1) * 26) / 2) {
        delta /= 36 - 1;
        k += 36;
    }
    return k + (36 * delta) / (delta + 38);
}

static inline char thrt_puny_digit(uint32_t d) {
    return (char)(d < 26 ? 'a' + d : '0' + (d - 26));
}

/* Encode n code points as "xn--" plus punycode into out. Returns the
 * length, or 0 on overflow or a label longer than THRT_LABEL_MAX. */
static __attribute__((unused)) size_t thrt_punycode(const uint32_t *cp, size_t n, char *out, size_t cap) {
    uint32_t cur = 128, delta = 0, bias = 72, h, b = 0;
    size_t o = 4;
    if (cap < 4) return 0;
    memcpy(out, "xn--", 4);
    for (size_t j = 0; j < n; j++) {
        if (cp[j] < 0x80) {
            if (o >= cap) return 0;
            out[o++] = (char)cp[j];
            b++;
        }
    }
    h = b;
    if (b > 0) {
        if (o >= cap) return 0;
        out[o++] = '-';
    }
    while (h < n) {
        uint32_t m = UINT32_MAX;
        for (size_t j = 0; j < n; j++)
            if (cp[j] >= cur && cp[j] < m) m = cp[j];
        if ((uint64_t)(m - cur) * (h + 1) > UINT32_MAX - delta) return 0;
        delta += (m - cur) * (h + 1);
        cur = m;
        for (size_t j = 0; j < n; j++) {
            if (cp[j] < cur && ++delta == 0) return 0;
            if (cp[j] == cur) {
                uint32_t q = delta;
                for (uint32_t k = 36;; k += 36) {
                    uint32_t t = k <= bias ? 1 : (k >= bias + 26 ? 26 : k - bias);
                    if (q < t) break;
                    if (o >= cap) return 0;
                    out[o++] = thrt_puny_digit(t + (q - t) % (36 - t));
                    q = (q - t) / (36 - t);
                }
                if (o >= cap) return 0;
                out[o++] = thrt_puny_digit(q);
                bias = thrt_puny_adapt(delta, h + 1, h == b);
                delta = 0;
                h++;
            }
        }
        delta++;
        cur++;
    }
    return o > THRT_LABEL_MAX ? 0 : o;
}

/* Decode one UTF-8 sequence. Returns its length, 0 when invalid
 * (overlong, surrogate, past U+10FFFF, truncated). */
static __attribute__((unused)) size_t thrt_utf8_next(const unsigned char *s, size_t len, uint32_t *cp) {
    uint32_t c = s[0], min;
    size_t n;
    if (c < 0x80) {
        *cp = c;
        return 1;
    }
    if ((c & 0xE0) == 0xC0) {
        n = 2;
        c &= 0x1F;
        min = 0x80;
    } else if ((c & 0xF0) == 0xE0) {
        n = 3;
        c &= 0x0F;
        min = 0x800;
    } else if ((c & 0xF8) == 0xF0) {
        n = 4;
        c &= 0x07;
        min = 0x10000;
    } else {
        return 0;
    }
    if (len < n) return 0;
    for (size_t i = 1; i < n; i++) {
        if ((s[i] & 0xC0) != 0x80) return 0;
        c = (c << 6) | (s[i] & 0x3F);
    }
    if (c < min || c > 0x10FFFF || (c >= 0xD800 && c <= 0xDFFF)) return 0;
    *cp = c;
    return n;
}

/* ------------------------------------------------------------------------
 * Hosts.
 * ------------------------------------------------------------------------ */

static inline int thrt_host_char(char c) {
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
}

/* RFC 5952 text of an IPv6 address: lowercase, no leading zeros, the
 * longest run of two or more zero groups as "::". Needs 40 bytes. */
static __attribute__((unused)) size_t thrt_ipv6_text(const uint8_t a[16], char *out, size_t cap) {
    static const char hx[] = "0123456789abcdef";
    uint16_t g[8];
    int best = -1, best_len = 0, run = -1, run_len = 0;
    size_t o = 0;
    if (cap < 40) return 0;
    for (int i = 0; i < 8; i++) g[i] = (uint16_t)((a[2 * i] << 8) | a[2 * i + 1]);
    for (int i = 0; i < 8; i++) {
        if (g[i] == 0) {
            if (run < 0) run = i;
            run_len++;
            if (run_len > best_len) {
                best = run;
                best_len = run_len;
            }
        } else {
            run = -1;
            run_len = 0;
        }
    }
    if (best_len < 2) best = -1;
    for (int i = 0; i < 8; i++) {
        if (i == best) {
            out[o++] = ':';
            out[o++] = ':';
            i += best_len - 1;
            continue;
        }
        if (o > 0 && out[o - 1] != ':') out[o++] = ':';
        int started = 0;
        for (int s = 12; s >= 0; s -= 4) {
            unsigned d = (g[i] >> s) & 0xF;
            if (d || started || s == 0) {
                out[o++] = hx[d];
                started = 1;
            }
        }
    }
    return o;
}

/* Canonical host into out. An address comes back in its standard text
 * (an IPv6 one without brackets) with *is_ip set to 4 or 6. A name is
 * ASCII-lowercased, loses one trailing dot, and has each non-ASCII label
 * encoded as punycode; labels are 1 to 63 bytes of [a-z0-9_-] and the
 * name at most 253. Returns 0 for anything else. */
static __attribute__((unused)) size_t thrt_host_canon(const char *h, size_t len, char *out, size_t cap, int *is_ip) {
    uint32_t v4;
    uint8_t v6[16];
    size_t o = 0, i = 0;
    *is_ip = 0;
    if (len == 0) return 0;
    if (h[0] == '[') {
        if (len < 3 || h[len - 1] != ']' || !thrt_ipv6_strict(h + 1, len - 2, v6)) return 0;
        *is_ip = 6;
        return thrt_ipv6_text(v6, out, cap);
    }
    /* The root dot goes first, so "192.0.2.1." is the address. */
    if (h[len - 1] == '.') len--;
    if (len == 0) return 0;
    if (len <= 15 && thrt_ipv4_strict(h, len, &v4)) {
        if (cap < len) return 0;
        memcpy(out, h, len);
        *is_ip = 4;
        return len;
    }
    if (len < IP_TEXT_MAX && memchr(h, ':', len) != NULL) {
        if (!thrt_ipv6_strict(h, len, v6)) return 0;
        *is_ip = 6;
        return thrt_ipv6_text(v6, out, cap);
    }
    if (len > 4 * THRT_HOST_MAX) return 0;
    while (i < len) {
        size_t end = i, ascii = 1;
        while (end < len && h[end] != '.') {
            if ((unsigned char)h[end] >= 0x80) ascii = 0;
            end++;
        }
        if (end == i) return 0;
        if (o > 0) {
            if (o >= cap) return 0;
            out[o++] = '.';
        }
        if (ascii) {
            if (end - i > THRT_LABEL_MAX || end - i > cap - o) return 0;
            thrt_scan_t sc;
            thrt_scan(h + i, end - i, &sc);
            if (!sc.host) return 0;
            thrt_lower_copy(out + o, h + i, end - i);
            o += end - i;
        } else {
            uint32_t cp[THRT_LABEL_MAX];
            size_t n = 0, k = i, w;
            while (k < end) {
                size_t step;
                if (n == THRT_LABEL_MAX) return 0;
                step = thrt_utf8_next((const unsigned char *)h + k, end - k, &cp[n]);
                if (step == 0) return 0;
                if (cp[n] < 0x80) {
                    char c = thrt_lower((char)cp[n]);
                    if (!thrt_host_char(c)) return 0;
                    cp[n] = (uint32_t)(unsigned char)c;
                }
                n++;
                k += step;
            }
            w = thrt_punycode(cp, n, out + o, cap - o);
            if (w == 0) return 0;
            o += w;
        }
        i = end + 1;
        if (i == len && h[len - 1] == '.') return 0;
    }
    return o <= THRT_HOST_MAX ? o : 0;
}

/* ------------------------------------------------------------------------
 * URLs.
 * ------------------------------------------------------------------------ */

static inline int thrt_unreserved(unsigned char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' ||
           c == '_' || c == '~';
}

/* Copy with percent escapes normalized (RFC 3986 6.2.2.1 and 6.2.2.2): an
 * escaped unreserved byte is decoded, any other escape gets uppercase
 * hex. A control byte, a space, DEL or a non-ASCII byte is escaped, so a
 * raw byte and its escape give one key. A '%' that does not start an
 * escape becomes "%25", so no escape is formed by what follows it.
 * Returns the length, 0 when out is too small. */
static __attribute__((unused)) size_t thrt_pct_norm(const char *s, size_t len, char *out, size_t cap) {
    static const char hx[] = "0123456789ABCDEF";
    size_t o = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        int a, b;
        if (c == '%' && i + 2 < len && (a = (int)thrt_hexval[(unsigned char)s[i + 1]] - 1) >= 0 &&
            (b = (int)thrt_hexval[(unsigned char)s[i + 2]] - 1) >= 0) {
            c = (unsigned char)(a * 16 + b);
            i += 2;
            if (thrt_unreserved(c)) {
                if (o >= cap) return 0;
                out[o++] = (char)c;
                continue;
            }
        } else if (c > 0x20 && c < 0x7f && c != '%') {
            if (o >= cap) return 0;
            out[o++] = (char)c;
            continue;
        }
        if (cap - o < 3) return 0;
        out[o++] = '%';
        out[o++] = hx[c >> 4];
        out[o++] = hx[c & 15];
    }
    return o;
}

/* Drop the last segment of out, with the '/' before it. */
static __attribute__((unused)) size_t thrt_pop_segment(const char *out, size_t o) {
    while (o > 0 && out[o - 1] != '/') o--;
    return o > 0 ? o - 1 : 0;
}

/* RFC 3986 5.2.4 on a path, from in into out. The output is never longer
 * than the input and never runs ahead of the read, so out may be in. */
static __attribute__((unused)) size_t thrt_remove_dots(const char *in, size_t len, char *out) {
    size_t i = 0, o = 0;
    while (i < len) {
        size_t rest = len - i;
        const char *p = in + i;
        if (rest >= 3 && memcmp(p, "../", 3) == 0) {
            i += 3;
        } else if (rest >= 2 && memcmp(p, "./", 2) == 0) {
            i += 2;
        } else if (rest >= 3 && memcmp(p, "/./", 3) == 0) {
            i += 2;
        } else if (rest == 2 && memcmp(p, "/.", 2) == 0) {
            i += 2;
            out[o++] = '/';
        } else if (rest >= 4 && memcmp(p, "/../", 4) == 0) {
            i += 3;
            o = thrt_pop_segment(out, o);
        } else if (rest == 3 && memcmp(p, "/..", 3) == 0) {
            i += 3;
            o = thrt_pop_segment(out, o);
            out[o++] = '/';
        } else if ((rest == 1 && p[0] == '.') || (rest == 2 && memcmp(p, "..", 2) == 0)) {
            i = len;
        } else {
            if (in[i] == '/') out[o++] = in[i++];
            while (i < len && in[i] != '/') out[o++] = in[i++];
        }
    }
    return o;
}

static __attribute__((unused)) unsigned thrt_default_port(const char *scheme, size_t n) {
    if (n == 4 && memcmp(scheme, "http", 4) == 0) return 80;
    if (n == 5 && memcmp(scheme, "https", 5) == 0) return 443;
    if (n == 3 && memcmp(scheme, "ftp", 3) == 0) return 21;
    if (n == 2 && memcmp(scheme, "ws", 2) == 0) return 80;
    if (n == 3 && memcmp(scheme, "wss", 3) == 0) return 443;
    return 0;
}

/* "u:" key of a URL. The scheme and userinfo are dropped, the host is
 * canonical, the port is kept unless it is 80, 443 or the scheme's
 * default, the path has its dot segments removed and is
 * "/" when empty, escapes are normalized in path and query (a raw
 * control, space or non-ASCII byte is escaped), an empty
 * query and the fragment are dropped. A value without a host, such as
 * "/" or "/?1/", is refused. */
static __attribute__((unused)) size_t thrt_url_key(const char *v, size_t len, char *out, size_t cap, thrt_url_parts_t *parts) {
    char scheme[16];
    size_t sn = 0, i = 0, ae, hs, he, o, w, pe, qe;
    unsigned port = 0, def;
    int has_port = 0, is_ip;

    if (len == 0 || cap < 3) return 0;
    /* scheme "://" */
    while (i < len && i < sizeof scheme &&
           ((v[i] >= 'a' && v[i] <= 'z') || (v[i] >= 'A' && v[i] <= 'Z') ||
            (i > 0 && ((v[i] >= '0' && v[i] <= '9') || v[i] == '+' || v[i] == '.' || v[i] == '-'))))
        i++;
    if (i > 0 && i < sizeof scheme && len - i >= 3 && memcmp(v + i, "://", 3) == 0) {
        sn = i;
        for (size_t k = 0; k < sn; k++) scheme[k] = thrt_lower(v[k]);
        i += 3;
    } else if (len >= 2 && v[0] == '/' && v[1] == '/') {
        i = 2;
    } else {
        i = 0;
    }
    ae = i;
    while (ae < len && v[ae] != '/' && v[ae] != '?' && v[ae] != '#') ae++;
    if (ae == i) return 0;
    /* userinfo */
    hs = i;
    for (size_t k = i; k < ae; k++)
        if (v[k] == '@') hs = k + 1;
    he = ae;
    if (hs < ae && v[hs] == '[') {
        const char *rb = memchr(v + hs, ']', ae - hs);
        if (rb == NULL) return 0;
        he = (size_t)(rb - v) + 1;
        if (he < ae && v[he] != ':') return 0;
    } else {
        const char *c1 = memchr(v + hs, ':', ae - hs);
        if (c1 != NULL && memchr(c1 + 1, ':', (size_t)(v + ae - c1 - 1)) == NULL) he = (size_t)(c1 - v);
    }
    if (he < ae) {
        size_t k = he + 1;
        if (k == ae) {
            /* "host:" has no port */
        } else {
            for (; k < ae; k++) {
                if (v[k] < '0' || v[k] > '9') return 0;
                port = port * 10 + (unsigned)(v[k] - '0');
                if (port > 65535) return 0;
            }
            if (port == 0) return 0;
            has_port = 1;
        }
    }
    out[0] = THRT_KEY_URL;
    out[1] = ':';
    o = 2;
    w = thrt_host_canon(v + hs, he - hs, out + o, cap - o, &is_ip);
    if (w == 0) return 0;
    parts->host_off = o;
    parts->host_len = w;
    parts->host_ip = is_ip;
    o += w;
    if (is_ip == 6) {
        /* An IPv6 host is written in brackets. */
        if (o + 2 > cap) return 0;
        memmove(out + 3, out + 2, w);
        out[2] = '[';
        parts->host_off = 3;
        o++;
        out[o++] = ']';
    }
    /* 80 and 443 are dropped whatever the scheme says: the key has no
     * scheme, so reading it again must give the same key. */
    def = sn > 0 ? thrt_default_port(scheme, sn) : 0;
    if (has_port && port != def && port != 80 && port != 443) {
        char pb[8];
        int pn = 0;
        unsigned p = port;
        do {
            pb[pn++] = (char)('0' + p % 10);
            p /= 10;
        } while (p > 0);
        if (o + 1 + (size_t)pn > cap) return 0;
        out[o++] = ':';
        while (pn > 0) out[o++] = pb[--pn];
    }
    /* path */
    pe = ae;
    while (pe < len && v[pe] != '?' && v[pe] != '#') pe++;
    if (pe == ae) {
        if (o >= cap) return 0;
        out[o++] = '/';
    } else {
        size_t n = thrt_pct_norm(v + ae, pe - ae, out + o, cap - o);
        if (n == 0) return 0;
        /* In place: the output of a step is never longer than what it
         * consumed. */
        n = thrt_remove_dots(out + o, n, out + o);
        if (n == 0) {
            if (o >= cap) return 0;
            out[o + n++] = '/';
        }
        o += n;
    }
    /* query */
    if (pe < len && v[pe] == '?') {
        qe = pe + 1;
        while (qe < len && v[qe] != '#') qe++;
        if (qe > pe + 1) {
            size_t n;
            if (o >= cap) return 0;
            out[o++] = '?';
            n = thrt_pct_norm(v + pe + 1, qe - pe - 1, out + o, cap - o);
            if (n == 0) return 0;
            o += n;
        }
    }
    return o;
}

/* ------------------------------------------------------------------------
 * Keys.
 * ------------------------------------------------------------------------ */

/* Does v contain "://"? */
static __attribute__((unused)) int thrt_has_scheme_sep(const char *v, size_t len) {
    for (size_t i = 0; i + 3 <= len; i++)
        if (v[i] == ':' && v[i + 1] == '/' && v[i + 2] == '/') return 1;
    return 0;
}

static __attribute__((unused)) int thrt_digest_len(size_t n) {
    return n == 32 || n == 40 || n == 56 || n == 64 || n == 96 || n == 128;
}

static __attribute__((unused)) int thrt_all_hex(const char *v, size_t len) {
    thrt_scan_t sc;
    thrt_scan(v, len, &sc);
    return sc.hex;
}

/* Build the key of value v as type. Returns the key length, or 0 when the
 * value is refused for that type. *type_out (optional) receives the type
 * actually used: "*.example.com" given as a host becomes a domain. parts
 * (optional) is filled for a URL. */
static size_t thrt_key_make(int type, const char *v, size_t len, unsigned flags, char *out, size_t cap,
                            int *type_out, thrt_url_parts_t *parts);

/* thrt_key_make() on the refanged value. Apart so that a lookup, which
 * never refangs, does not carry the buffer in its frame. */
static __attribute__((noinline, unused)) size_t thrt_key_make_fanged(int type, const char *v, size_t len, char *out,
                                                                     size_t cap, int *type_out,
                                                                     thrt_url_parts_t *parts) {
    char fang[THRT_KEY_CAP(THRT_KEY_INPUT_MAX)];
    len = thrt_refang(v, len, fang, sizeof fang);
    if (len == 0) return 0;
    return thrt_key_make(type, fang, len, 0, out, cap, type_out, parts);
}

static __attribute__((unused)) size_t thrt_key_make(int type, const char *v, size_t len, unsigned flags, char *out,
                                                    size_t cap, int *type_out, thrt_url_parts_t *parts) {
    thrt_url_parts_t scratch;
    size_t n, o;
    int is_ip;

    if (parts == NULL) parts = &scratch;
    memset(parts, 0, sizeof *parts);
    thrt_trim(&v, &len);
    if (len == 0 || len > THRT_KEY_INPUT_MAX || cap < 3) return 0;
    if ((flags & THRT_KEY_REFANG) && type != THRT_KEY_OTHER && type != THRT_KEY_DIGEST)
        return thrt_key_make_fanged(type, v, len, out, cap, type_out, parts);
    if ((type == THRT_KEY_HOST || type == THRT_KEY_DOMAIN) && len > 2 && v[0] == '*' && v[1] == '.') {
        type = THRT_KEY_DOMAIN;
        v += 2;
        len -= 2;
    }
    if (type_out) *type_out = type;
    switch (type) {
    case THRT_KEY_HOST:
    case THRT_KEY_DOMAIN:
        out[0] = (char)type;
        out[1] = ':';
        n = thrt_host_canon(v, len, out + 2, cap - 2, &is_ip);
        return (n == 0 || is_ip) ? 0 : n + 2;
    case THRT_KEY_URL:
        return thrt_url_key(v, len, out, cap, parts);
    case THRT_KEY_DIGEST:
        if (!thrt_digest_len(len) || !thrt_all_hex(v, len) || cap - 2 < len) return 0;
        out[0] = THRT_KEY_DIGEST;
        out[1] = ':';
        thrt_lower_copy(out + 2, v, len);
        return len + 2;
    case THRT_KEY_EMAIL: {
        const char *at = memchr(v, '@', len);
        size_t ln;
        if (at == NULL || at == v || memchr(at + 1, '@', (size_t)(v + len - at - 1)) != NULL) return 0;
        ln = (size_t)(at - v);
        if (ln + 3 > cap) return 0;
        out[0] = THRT_KEY_EMAIL;
        out[1] = ':';
        for (size_t i = 0; i < ln; i++) {
            if (thrt_is_space(v[i])) return 0;
            out[2 + i] = thrt_lower(v[i]);
        }
        o = 2 + ln;
        out[o++] = '@';
        n = thrt_host_canon(at + 1, len - ln - 1, out + o, cap - o, &is_ip);
        return (n == 0 || is_ip) ? 0 : o + n;
    }
    case THRT_KEY_OTHER:
        if (len + 2 > cap) return 0;
        out[0] = THRT_KEY_OTHER;
        out[1] = ':';
        memcpy(out + 2, v, len);
        return len + 2;
    default:
        return 0;
    }
}

/* Is v a host name a feed or a log would write: thrt_host_canon() reads
 * it, it has a dot, and its last label holds a letter ("1.2" or "v1.2"
 * alone is not a host). An address counts. A name of ASCII letters,
 * digits, '-', '_' and dots is checked in place; anything else goes
 * through thrt_host_canon(). */
static int thrt_host_shaped_ex(const char *v, size_t len, int *fast);

static __attribute__((unused)) int thrt_host_shaped(const char *v, size_t len) {
    int fast;
    return thrt_host_shaped_ex(v, len, &fast);
}

/* thrt_host_shaped(); *fast is set when the ASCII check decided. */
static __attribute__((unused)) int thrt_host_shaped_ex(const char *v, size_t len, int *fast) {
    char buf[THRT_HOST_MAX + 1];
    int is_ip;
    thrt_scan_t sc;
    size_t n;
    *fast = 0;
    if (len == 0) return 0;
    thrt_scan(v, len, &sc);
    if (sc.host && sc.ndh) {
        size_t lab, last = 0;
        const char *d;
        *fast = 1;
        if (v[len - 1] == '.') len--;
        if (len == 0 || len > THRT_HOST_MAX || !sc.dot) return 0;
        /* Labels: 1 to 63 bytes between dots. */
        while ((d = memchr(v + last, '.', len - last)) != NULL) {
            size_t i = (size_t)(d - v);
            if (i == last || i - last > THRT_LABEL_MAX) return 0;
            last = i + 1;
        }
        lab = len - last;
        if (lab == 0 || lab > THRT_LABEL_MAX) return 0;
        /* The last label holds a letter. */
        for (size_t i = last; i < len; i++)
            if ((unsigned char)((v[i] | 0x20) - 'a') < 26) return 1;
        return 0;
    }
    if (len > 4 * THRT_HOST_MAX) return 0;
    n = thrt_host_canon(v, len, buf, sizeof buf, &is_ip);
    if (n == 0) return 0;
    if (is_ip) return 1;
    if (memchr(buf, '.', n) == NULL) return 0;
    for (size_t k = n; k > 0 && buf[k - 1] != '.'; k--)
        if (buf[k - 1] >= 'a' && buf[k - 1] <= 'z') return 1;
    return 0;
}

/* Type of an untyped value, from its shape. A lookup without a field role
 * and a feed line without a type column use it. One scan notes the
 * characters and separators; the address parsers run only on a value
 * made of their characters. */
static int thrt_key_guess_ex(const char *v, size_t len, int *plain);

static __attribute__((unused)) int thrt_key_guess(const char *v, size_t len) {
    int a;
    return thrt_key_guess_ex(v, len, &a);
}

/* thrt_key_guess(). *plain is set when the guess checked the value in
 * full, so its key is the tag, ':' and the trimmed value in lowercase
 * (a host without its root dot): a digest, or a host made of ASCII
 * letters, digits, '-', '_' and dots. */
static __attribute__((unused)) int thrt_key_guess_ex(const char *v, size_t len, int *plain) {
    const size_t none = (size_t)-1;
    size_t slash = none, at = none, qm = none, colon = none, hl;
    thrt_scan_t sc;
    int hex, v4c, v6c, sep = 0;
    uint32_t v4;
    uint8_t v6[16];
    int fast;
    *plain = 0;
    thrt_trim(&v, &len);
    if (len == 0) return THRT_KEY_OTHER;
    thrt_scan(v, len, &sc);
    if (sc.blank) return THRT_KEY_OTHER;
    if (sc.spec) {
        const char *p;
        if ((p = memchr(v, '/', len)) != NULL) slash = (size_t)(p - v);
        if ((p = memchr(v, '@', len)) != NULL) at = (size_t)(p - v);
        if ((p = memchr(v, '?', len)) != NULL) qm = (size_t)(p - v);
        if ((p = memchr(v, ':', len)) != NULL) {
            colon = (size_t)(p - v);
            sep = thrt_has_scheme_sep(p, len - colon);
        }
    }
    hex = sc.hex;
    v4c = sc.v4;
    v6c = sc.v6;
    if (v4c && len <= 15 && thrt_ipv4_strict(v, len, &v4)) return THRT_KEY_IP;
    if (v6c && colon != none && len < IP_TEXT_MAX && thrt_ipv6_strict(v, len, v6)) return THRT_KEY_IP;
    if ((len >= 2 && v[0] == '/' && v[1] == '/') || sep) return THRT_KEY_URL;
    if (hex && thrt_digest_len(len)) {
        *plain = 1;
        return THRT_KEY_DIGEST;
    }
    if (len > 2 && v[0] == '*' && v[1] == '.' && thrt_host_shaped(v + 2, len - 2)) return THRT_KEY_HOST;
    if (at != none && slash == none)
        return thrt_host_shaped(v + at + 1, len - at - 1) ? THRT_KEY_EMAIL : THRT_KEY_OTHER;
    /* The host ends at the first '/', '?' or ':' (a port). */
    hl = len;
    if (slash < hl) hl = slash;
    if (qm < hl) hl = qm;
    if (colon < hl) hl = colon;
    if (at != none && at < hl) return THRT_KEY_OTHER;
    if (!thrt_host_shaped_ex(v, hl, &fast)) return THRT_KEY_OTHER;
    if (hl < len) return THRT_KEY_URL;
    *plain = fast;
    return THRT_KEY_HOST;
}

/* The key type a feed's declared type stands for. An absent or unknown
 * declaration, "auto" included, is read from the value's shape with the
 * rule a lookup without a field role uses. */
static __attribute__((unused)) int thrt_key_type_of(const char *type, const char *value) {
    static const struct {
        const char *name;
        int kt;
    } map[] = {
        {"domain", THRT_KEY_DOMAIN},   {"domain-name", THRT_KEY_DOMAIN}, {"hostname", THRT_KEY_HOST},
        {"host", THRT_KEY_HOST},       {"fqdn", THRT_KEY_HOST},          {"url", THRT_KEY_URL},
        {"uri", THRT_KEY_URL},         {"email", THRT_KEY_EMAIL},        {"email-addr", THRT_KEY_EMAIL},
        {"email-src", THRT_KEY_EMAIL}, {"email-dst", THRT_KEY_EMAIL},    {"hash", THRT_KEY_DIGEST},
        {"md5", THRT_KEY_DIGEST},      {"sha1", THRT_KEY_DIGEST},        {"sha224", THRT_KEY_DIGEST},
        {"sha256", THRT_KEY_DIGEST},   {"sha384", THRT_KEY_DIGEST},      {"sha512", THRT_KEY_DIGEST},
        {"imphash", THRT_KEY_DIGEST},  {"ja3", THRT_KEY_DIGEST},         {"ja3s", THRT_KEY_DIGEST},
    };
    if (type != NULL && type[0] != '\0' && strcasecmp(type, "auto") != 0 && strcasecmp(type, "unknown") != 0) {
        for (size_t i = 0; i < sizeof map / sizeof map[0]; i++)
            if (strcasecmp(type, map[i].name) == 0) return map[i].kt;
        if (strncasecmp(type, "ja3", 3) == 0) return THRT_KEY_DIGEST;
        return THRT_KEY_OTHER;
    }
    {
        int g = thrt_key_guess(value, strlen(value));
        return g == THRT_KEY_IP ? THRT_KEY_OTHER : g;
    }
}

/* The key of a value whose type a feed declares (NULL, "" or "auto" for
 * none). A digest type whose value is not hex (ssdeep, TLSH) gives an
 * "o:" key. A value the declared type cannot read is typed by its shape
 * instead, since feeds mislabel (a MISP "domain" that holds a URL);
 * *retyped is set then. Never "other": a URL with no host, such as "/",
 * stays refused rather than becoming a key every path would match. val
 * is the value, NUL-terminated. Returns 0 when no type reads it. */
static __attribute__((unused)) size_t thrt_key_declared(const char *type, const char *val, size_t len, unsigned flags,
                                                        char *out, size_t cap, int *type_out, int *retyped) {
    int kt = thrt_key_type_of(type, val), g;
    size_t n = thrt_key_make(kt, val, len, flags, out, cap, type_out, NULL);
    *retyped = 0;
    if (n == 0 && kt == THRT_KEY_DIGEST) n = thrt_key_make(THRT_KEY_OTHER, val, len, 0, out, cap, type_out, NULL);
    if (n > 0) return n;
    g = thrt_key_guess(val, len);
    if (g == kt || g == THRT_KEY_IP || g == THRT_KEY_OTHER) return 0;
    n = thrt_key_make(g, val, len, flags, out, cap, type_out, NULL);
    *retyped = n > 0;
    return n;
}

/* The key of a site entry (an overlay row): "i:" and the standard text
 * of an address, else the key of the value as its declared type, or its
 * shape when type is NULL or empty. Returns 0 when refused. */
static __attribute__((unused)) size_t thrt_key_entry(const char *type, const char *v, size_t len, char *out, size_t cap) {
    uint32_t v4;
    uint8_t v6[16];
    char val[THRT_KEY_INPUT_MAX + 1];
    thrt_trim(&v, &len);
    if (len == 0 || len > THRT_KEY_INPUT_MAX || cap < 2 + IP_TEXT_MAX) return 0;
    if (len <= 15 && thrt_ipv4_strict(v, len, &v4)) {
        out[0] = THRT_KEY_IP;
        out[1] = ':';
        memcpy(out + 2, v, len);
        return len + 2;
    }
    if (len < IP_TEXT_MAX && thrt_ipv6_strict(v, len, v6)) {
        size_t n = thrt_ipv6_text(v6, out + 2, cap - 2);
        out[0] = THRT_KEY_IP;
        out[1] = ':';
        return n ? n + 2 : 0;
    }
    memcpy(val, v, len);
    val[len] = '\0';
    {
        int retyped;
        return thrt_key_declared(type, val, len, THRT_KEY_REFANG, out, cap, NULL, &retyped);
    }
}

/* Parent domain of a host key body: "a.b.example" -> "b.example". Returns
 * 0 once two labels remain, so a lookup never walks up to a bare TLD. */
static __attribute__((unused)) int thrt_parent_domain(const char *h, size_t len, size_t *off) {
    const char *dot = memchr(h, '.', len);
    if (dot == NULL) return 0;
    if (memchr(dot + 1, '.', (size_t)(h + len - dot - 1)) == NULL) return 0;
    *off = (size_t)(dot - h) + 1;
    return 1;
}

#endif /* THRT_KEY_H */
