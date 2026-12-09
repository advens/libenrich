/* thrt_wl.h: warninglists and the public suffix list, for the builder.
 *
 * A threat indicator that names something every network reaches (a public
 * suffix, a dynamic DNS zone, a top site, a public resolver) matches
 * ordinary traffic, and a domain indicator covers every subdomain. The
 * builder drops such values before they are stored.
 *
 *   thrt_wl_load_list()  reads one MISP warninglist (list.json). Entries of
 *                        type hostname or string are host names; cidr
 *                        entries are address ranges. Other types are
 *                        refused, so a config cannot name a list that
 *                        would silently do nothing.
 *   thrt_wl_load_psl()   reads public_suffix_list.dat: plain, wildcard
 *                        (*.ck) and exception (!www.ck) rules, ICANN and
 *                        private sections alike.
 *   thrt_wl_host()       names the list a canonical host is on, or NULL. A
 *                        host matches an entry only when it is that entry:
 *                        a subdomain of a listed zone is a specific
 *                        indicator and is kept.
 *   thrt_wl_v4/_v6()     name the list whose ranges hold the whole
 *                        indicator range, or NULL.
 *
 * Names are compared in the canonical host form of thrt_key.h, so an IDN
 * entry and its punycode match. Files are read whole, up to
 * THRT_WL_FILE_MAX bytes; the JSON reader takes only what a warninglist
 * holds and refuses anything malformed.
 *
 * Copyright 2026 Advens.
 * Licensed under the Apache License, Version 2.0. See LICENSE.
 */
#ifndef THRT_WL_H
#define THRT_WL_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "thrt_ipparse.h"
#include "thrt_key.h"

#define THRT_WL_FILE_MAX (256u * 1024u * 1024u)
#define THRT_WL_LISTS_MAX 255u
#define THRT_WL_NAME_MAX 96u
#define THRT_WL_PSL_NAME "public suffix"

typedef struct {
    char *s;       /* canonical host, NUL-terminated; NULL when the slot is free */
    uint32_t hash; /* thrt_wl_hash of s */
    uint8_t list;  /* index into names[], 0 for the public suffix list */
} thrt_wl_slot_t;

typedef struct {
    thrt_wl_slot_t *slots;
    size_t cap; /* power of two, or 0 */
    size_t n;
} thrt_wl_set_t;

typedef struct {
    uint32_t lo, hi;
    uint8_t list;
} thrt_wl_r4_t;

typedef struct {
    uint8_t lo[16], hi[16];
    uint8_t list;
} thrt_wl_r6_t;

typedef struct {
    thrt_wl_set_t hosts;      /* hostname and string entries */
    thrt_wl_set_t psl_plain;  /* "co.uk" */
    thrt_wl_set_t psl_wild;   /* "ck" for "*.ck" */
    thrt_wl_set_t psl_except; /* "www.ck" for "!www.ck" */
    thrt_wl_r4_t *r4;
    size_t n4, cap4;
    thrt_wl_r6_t *r6;
    size_t n6, cap6;
    int sorted;
    char names[THRT_WL_LISTS_MAX + 1][THRT_WL_NAME_MAX]; /* [0] is the public suffix list */
    unsigned nlists;
} thrt_wl_t;

/* FNV-1a; the sets hold host names, not attacker-chosen keys at a rate
 * where flooding matters. */
static uint32_t thrt_wl_hash(const char *v, size_t len) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < len; i++) h = (h ^ (unsigned char)v[i]) * 16777619u;
    return h;
}

static __attribute__((unused)) void thrt_wl_init(thrt_wl_t *w) {
    memset(w, 0, sizeof *w);
    snprintf(w->names[0], sizeof w->names[0], "%s", THRT_WL_PSL_NAME);
}

static void thrt_wl_set_free(thrt_wl_set_t *s) {
    for (size_t i = 0; i < s->cap; i++) free(s->slots[i].s);
    free(s->slots);
    memset(s, 0, sizeof *s);
}

static __attribute__((unused)) void thrt_wl_free(thrt_wl_t *w) {
    thrt_wl_set_free(&w->hosts);
    thrt_wl_set_free(&w->psl_plain);
    thrt_wl_set_free(&w->psl_wild);
    thrt_wl_set_free(&w->psl_except);
    free(w->r4);
    free(w->r6);
    thrt_wl_init(w);
}

static const thrt_wl_slot_t *thrt_wl_set_find(const thrt_wl_set_t *s, const char *v, size_t len) {
    uint32_t h;
    size_t i;
    if (s->cap == 0) return NULL;
    h = thrt_wl_hash(v, len);
    for (i = h & (s->cap - 1);; i = (i + 1) & (s->cap - 1)) {
        const thrt_wl_slot_t *e = &s->slots[i];
        if (e->s == NULL) return NULL;
        if (e->hash == h && strncmp(e->s, v, len) == 0 && e->s[len] == '\0') return e;
    }
}

static int thrt_wl_set_grow(thrt_wl_set_t *s) {
    size_t ncap = s->cap ? s->cap * 2 : 1024;
    thrt_wl_slot_t *ns;
    if (ncap < s->cap || ncap > SIZE_MAX / sizeof *ns) return -1;
    ns = calloc(ncap, sizeof *ns);
    if (ns == NULL) return -1;
    for (size_t i = 0; i < s->cap; i++) {
        size_t j;
        if (s->slots[i].s == NULL) continue;
        for (j = s->slots[i].hash & (ncap - 1); ns[j].s != NULL; j = (j + 1) & (ncap - 1)) {
        }
        ns[j] = s->slots[i];
    }
    free(s->slots);
    s->slots = ns;
    s->cap = ncap;
    return 0;
}

/* Adds v; the first list to name a value keeps it. 0, or -1 on no memory. */
static int thrt_wl_set_add(thrt_wl_set_t *s, const char *v, size_t len, uint8_t list) {
    uint32_t h;
    size_t i;
    char *copy;
    if (thrt_wl_set_find(s, v, len) != NULL) return 0;
    if ((s->n + 1) * 2 > s->cap && thrt_wl_set_grow(s) != 0) return -1;
    copy = malloc(len + 1);
    if (copy == NULL) return -1;
    memcpy(copy, v, len);
    copy[len] = '\0';
    h = thrt_wl_hash(v, len);
    for (i = h & (s->cap - 1); s->slots[i].s != NULL; i = (i + 1) & (s->cap - 1)) {
    }
    s->slots[i] = (thrt_wl_slot_t){copy, h, list};
    s->n++;
    return 0;
}

/* The canonical host of v in out (no tag), its length, or 0 when v is not
 * a host. A leading "*." or "." is dropped. */
static size_t thrt_wl_canon(const char *v, size_t len, char *out, size_t cap) {
    char k[THRT_KEY_CAP(THRT_LABEL_MAX * 4 + 260)];
    size_t n;
    while (len > 0 && (*v == ' ' || *v == '\t')) v++, len--;
    while (len > 0 && (v[len - 1] == ' ' || v[len - 1] == '\t' || v[len - 1] == '\r')) len--;
    if (len >= 2 && v[0] == '*' && v[1] == '.') v += 2, len -= 2;
    else if (len >= 1 && v[0] == '.') v++, len--;
    if (len == 0 || len > THRT_LABEL_MAX * 4 + 255) return 0;
    n = thrt_key_make(THRT_KEY_HOST, v, len, 0, k, sizeof k, NULL, NULL);
    if (n <= 2 || n - 2 >= cap) return 0;
    memcpy(out, k + 2, n - 2);
    out[n - 2] = '\0';
    return n - 2;
}

static int thrt_wl_add_range(thrt_wl_t *w, const parsed_ip_t *ip, uint8_t list) {
    if (ip->family == 4) {
        if (w->n4 == w->cap4) {
            size_t nc = w->cap4 ? w->cap4 * 2 : 256;
            thrt_wl_r4_t *nr;
            if (nc > SIZE_MAX / sizeof *nr) return -1;
            nr = realloc(w->r4, nc * sizeof *nr);
            if (nr == NULL) return -1;
            w->r4 = nr;
            w->cap4 = nc;
        }
        w->r4[w->n4++] = (thrt_wl_r4_t){ip->v4_start, ip->v4_end, list};
    } else {
        if (w->n6 == w->cap6) {
            size_t nc = w->cap6 ? w->cap6 * 2 : 64;
            thrt_wl_r6_t *nr;
            if (nc > SIZE_MAX / sizeof *nr) return -1;
            nr = realloc(w->r6, nc * sizeof *nr);
            if (nr == NULL) return -1;
            w->r6 = nr;
            w->cap6 = nc;
        }
        memcpy(w->r6[w->n6].lo, ip->v6_start, 16);
        memcpy(w->r6[w->n6].hi, ip->v6_end, 16);
        w->r6[w->n6].list = list;
        w->n6++;
    }
    w->sorted = 0;
    return 0;
}

/* Reads a whole file; NULL with a message in err on failure. */
static char *thrt_wl_slurp(const char *path, size_t *len, char *err, size_t errsz) {
    FILE *f = fopen(path, "rb");
    char *buf = NULL;
    size_t cap = 0, n = 0;
    if (f == NULL) {
        snprintf(err, errsz, "%s: cannot open", path);
        return NULL;
    }
    for (;;) {
        size_t got;
        if (n == cap) {
            size_t nc = cap ? cap * 2 : 65536;
            char *nb;
            if (nc > THRT_WL_FILE_MAX + 1) nc = THRT_WL_FILE_MAX + 1;
            if (nc == cap) {
                snprintf(err, errsz, "%s: larger than %u bytes", path, THRT_WL_FILE_MAX);
                free(buf);
                fclose(f);
                return NULL;
            }
            nb = realloc(buf, nc + 1);
            if (nb == NULL) {
                snprintf(err, errsz, "%s: out of memory", path);
                free(buf);
                fclose(f);
                return NULL;
            }
            buf = nb;
            cap = nc;
        }
        got = fread(buf + n, 1, cap - n, f);
        n += got;
        if (got == 0) break;
    }
    if (ferror(f)) {
        snprintf(err, errsz, "%s: read error", path);
        free(buf);
        fclose(f);
        return NULL;
    }
    fclose(f);
    if (buf == NULL) {
        buf = malloc(1);
        if (buf == NULL) {
            snprintf(err, errsz, "%s: out of memory", path);
            return NULL;
        }
    }
    buf[n] = '\0';
    *len = n;
    return buf;
}

/* ---- A JSON reader for one warninglist ------------------------------------
 * It walks the top-level object, keeps the "name" and "type" strings and the
 * strings of the "list" array, and skips every other value. */

typedef struct {
    const char *p, *end;
    int depth;
} thrt_wl_json_t;

static void thrt_wl_ws(thrt_wl_json_t *j) {
    while (j->p < j->end && (*j->p == ' ' || *j->p == '\t' || *j->p == '\n' || *j->p == '\r')) j->p++;
}

/* A JSON string into out (UTF-8, escapes decoded, cut at cap - 1); its
 * decoded length, or -1 when malformed. out may be NULL to skip. */
static long thrt_wl_str(thrt_wl_json_t *j, char *out, size_t cap) {
    size_t n = 0;
    if (j->p >= j->end || *j->p != '"') return -1;
    j->p++;
    while (j->p < j->end && *j->p != '"') {
        unsigned c = (unsigned char)*j->p++;
        char enc[4];
        size_t elen = 1;
        if (c < 0x20) return -1;
        enc[0] = (char)c;
        if (c == '\\') {
            if (j->p >= j->end) return -1;
            c = (unsigned char)*j->p++;
            switch (c) {
            case '"': case '\\': case '/': enc[0] = (char)c; break;
            case 'b': enc[0] = '\b'; break;
            case 'f': enc[0] = '\f'; break;
            case 'n': enc[0] = '\n'; break;
            case 'r': enc[0] = '\r'; break;
            case 't': enc[0] = '\t'; break;
            case 'u': {
                unsigned cp = 0;
                if (j->end - j->p < 4) return -1;
                for (int k = 0; k < 4; k++) {
                    unsigned v = thrt_hexval[(unsigned char)j->p[k]];
                    if (v == 0) return -1;
                    cp = cp << 4 | (v - 1);
                }
                j->p += 4;
                if (cp >= 0xD800 && cp <= 0xDFFF) cp = 0xFFFD; /* no surrogate pairs in host names */
                if (cp < 0x80) enc[0] = (char)cp;
                else if (cp < 0x800) {
                    enc[0] = (char)(0xC0 | cp >> 6);
                    enc[1] = (char)(0x80 | (cp & 0x3F));
                    elen = 2;
                } else {
                    enc[0] = (char)(0xE0 | cp >> 12);
                    enc[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
                    enc[2] = (char)(0x80 | (cp & 0x3F));
                    elen = 3;
                }
                break;
            }
            default: return -1;
            }
        }
        if (out != NULL && n + elen < cap) memcpy(out + n, enc, elen);
        n += elen;
    }
    if (j->p >= j->end) return -1;
    j->p++;
    if (out != NULL && cap > 0) out[n < cap ? n : cap - 1] = '\0';
    return (long)n;
}

static int thrt_wl_skip(thrt_wl_json_t *j);

static int thrt_wl_skip_seq(thrt_wl_json_t *j, char close, int members) {
    j->p++;
    if (++j->depth > 64) return -1;
    thrt_wl_ws(j);
    if (j->p < j->end && *j->p == close) {
        j->p++;
        j->depth--;
        return 0;
    }
    for (;;) {
        thrt_wl_ws(j);
        if (members) {
            if (thrt_wl_str(j, NULL, 0) < 0) return -1;
            thrt_wl_ws(j);
            if (j->p >= j->end || *j->p != ':') return -1;
            j->p++;
            thrt_wl_ws(j);
        }
        if (thrt_wl_skip(j) != 0) return -1;
        thrt_wl_ws(j);
        if (j->p >= j->end) return -1;
        if (*j->p == ',') {
            j->p++;
            continue;
        }
        if (*j->p != close) return -1;
        j->p++;
        j->depth--;
        return 0;
    }
}

static int thrt_wl_skip(thrt_wl_json_t *j) {
    if (j->p >= j->end) return -1;
    switch (*j->p) {
    case '"': return thrt_wl_str(j, NULL, 0) < 0 ? -1 : 0;
    case '{': return thrt_wl_skip_seq(j, '}', 1);
    case '[': return thrt_wl_skip_seq(j, ']', 0);
    default: {
        const char *s = j->p;
        while (j->p < j->end && (unsigned char)*j->p > ' ' && *j->p != ',' && *j->p != ']' && *j->p != '}') j->p++;
        return j->p > s ? 0 : -1;
    }
    }
}

enum { THRT_WL_T_NONE, THRT_WL_T_HOST, THRT_WL_T_CIDR };

static int thrt_wl_entry(thrt_wl_t *w, int type, const char *v, size_t len, uint8_t list) {
    if (type == THRT_WL_T_HOST) {
        char c[THRT_KEY_CAP(THRT_LABEL_MAX * 4 + 260)];
        size_t n = thrt_wl_canon(v, len, c, sizeof c);
        if (n == 0) return 0; /* an address or a pattern in a name list: not a host */
        return thrt_wl_set_add(&w->hosts, c, n, list);
    } else {
        parsed_ip_t ip;
        if (memchr(v, '\0', len) != NULL || !parse_ip_or_cidr(v, 1, &ip)) return 0;
        return thrt_wl_add_range(w, &ip, list);
    }
}

/* Loads one MISP warninglist. 0 on success; -1 with a message in err. */
static __attribute__((unused)) int thrt_wl_load_list(thrt_wl_t *w, const char *path, char *err, size_t errsz) {
    size_t len;
    char *buf = thrt_wl_slurp(path, &len, err, errsz);
    thrt_wl_json_t j;
    char name[THRT_WL_NAME_MAX] = "", type[32] = "";
    const char *list_start = NULL, *list_end = NULL;
    int t = THRT_WL_T_NONE;
    uint8_t idx;
    if (buf == NULL) return -1;
    if (w->nlists >= THRT_WL_LISTS_MAX) {
        snprintf(err, errsz, "%s: more than %u warninglists", path, THRT_WL_LISTS_MAX);
        free(buf);
        return -1;
    }
    j = (thrt_wl_json_t){buf, buf + len, 0};
    thrt_wl_ws(&j);
    if (j.p >= j.end || *j.p != '{') goto bad;
    j.p++;
    thrt_wl_ws(&j);
    if (j.p < j.end && *j.p == '}') goto bad;
    for (;;) {
        char key[16];
        long kl;
        thrt_wl_ws(&j);
        kl = thrt_wl_str(&j, key, sizeof key);
        if (kl < 0) goto bad;
        thrt_wl_ws(&j);
        if (j.p >= j.end || *j.p != ':') goto bad;
        j.p++;
        thrt_wl_ws(&j);
        if (kl == 4 && strcmp(key, "name") == 0 && j.p < j.end && *j.p == '"') {
            if (thrt_wl_str(&j, name, sizeof name) < 0) goto bad;
        } else if (kl == 4 && strcmp(key, "type") == 0 && j.p < j.end && *j.p == '"') {
            if (thrt_wl_str(&j, type, sizeof type) < 0) goto bad;
        } else if (kl == 4 && strcmp(key, "list") == 0 && j.p < j.end && *j.p == '[') {
            list_start = j.p;
            if (thrt_wl_skip(&j) != 0) goto bad;
            list_end = j.p;
        } else if (thrt_wl_skip(&j) != 0) {
            goto bad;
        }
        thrt_wl_ws(&j);
        if (j.p >= j.end) goto bad;
        if (*j.p == ',') {
            j.p++;
            continue;
        }
        if (*j.p != '}') goto bad;
        break;
    }
    if (strcmp(type, "hostname") == 0 || strcmp(type, "string") == 0) t = THRT_WL_T_HOST;
    else if (strcmp(type, "cidr") == 0) t = THRT_WL_T_CIDR;
    if (t == THRT_WL_T_NONE) {
        snprintf(err, errsz, "%s: type \"%s\" is not hostname, string or cidr", path, type);
        free(buf);
        return -1;
    }
    if (list_start == NULL) {
        snprintf(err, errsz, "%s: no list", path);
        free(buf);
        return -1;
    }
    idx = (uint8_t)++w->nlists;
    if (name[0] == '\0') {
        const char *b = strrchr(path, '/');
        snprintf(name, sizeof name, "%s", b ? b + 1 : path);
    }
    snprintf(w->names[idx], sizeof w->names[idx], "%s", name);

    /* Second pass over the array, which the first pass checked. */
    j = (thrt_wl_json_t){list_start + 1, list_end - 1, 0};
    for (;;) {
        thrt_wl_ws(&j);
        if (j.p >= j.end) break;
        if (*j.p == '"') {
            char v[1100];
            long vl = thrt_wl_str(&j, v, sizeof v);
            if (vl < 0) goto bad;
            if ((size_t)vl < sizeof v && thrt_wl_entry(w, t, v, (size_t)vl, idx) != 0) {
                snprintf(err, errsz, "%s: out of memory", path);
                free(buf);
                return -1;
            }
        } else if (thrt_wl_skip(&j) != 0) {
            goto bad;
        }
        thrt_wl_ws(&j);
        if (j.p < j.end && *j.p == ',') j.p++;
    }
    free(buf);
    return 0;
bad:
    snprintf(err, errsz, "%s: not a warninglist (malformed JSON near byte %ld)", path,
             (long)(j.p - buf));
    free(buf);
    return -1;
}

/* Loads the public suffix list. 0 on success; -1 with a message in err. */
static __attribute__((unused)) int thrt_wl_load_psl(thrt_wl_t *w, const char *path, char *err, size_t errsz) {
    size_t len, rules = 0;
    char *buf = thrt_wl_slurp(path, &len, err, errsz);
    char *line, *next;
    if (buf == NULL) return -1;
    for (line = buf; line < buf + len; line = next) {
        char c[THRT_KEY_CAP(THRT_LABEL_MAX * 4 + 260)];
        size_t n, ll;
        char *nl = memchr(line, '\n', (size_t)(buf + len - line));
        thrt_wl_set_t *set = &w->psl_plain;
        const char *r = line;
        next = nl ? nl + 1 : buf + len;
        ll = (size_t)((nl ? nl : buf + len) - line);
        while (ll > 0 && (line[ll - 1] == '\r' || line[ll - 1] == ' ' || line[ll - 1] == '\t')) ll--;
        if (ll == 0 || (ll >= 2 && line[0] == '/' && line[1] == '/')) continue;
        for (size_t k = 0; k < ll; k++)
            if (line[k] == ' ' || line[k] == '\t') {
                ll = k;
                break;
            }
        if (r[0] == '!') {
            set = &w->psl_except;
            r++, ll--;
        } else if (ll > 2 && r[0] == '*' && r[1] == '.') {
            set = &w->psl_wild;
            r += 2, ll -= 2;
        }
        n = thrt_wl_canon(r, ll, c, sizeof c);
        if (n == 0) continue;
        if (thrt_wl_set_add(set, c, n, 0) != 0) {
            snprintf(err, errsz, "%s: out of memory", path);
            free(buf);
            return -1;
        }
        rules++;
    }
    free(buf);
    if (rules == 0) {
        snprintf(err, errsz, "%s: no public suffix rules", path);
        return -1;
    }
    return 0;
}

/* Whether the canonical host h is a public suffix. */
static int thrt_wl_is_suffix(const thrt_wl_t *w, const char *h, size_t len) {
    const char *dot;
    if (thrt_wl_set_find(&w->psl_except, h, len) != NULL) return 0;
    if (thrt_wl_set_find(&w->psl_plain, h, len) != NULL) return 1;
    dot = memchr(h, '.', len);
    return dot != NULL && thrt_wl_set_find(&w->psl_wild, dot + 1, len - (size_t)(dot + 1 - h)) != NULL;
}

/* The list the canonical host h is on, or NULL. */
static __attribute__((unused)) const char *thrt_wl_host(const thrt_wl_t *w, const char *h, size_t len) {
    const thrt_wl_slot_t *e;
    if (thrt_wl_is_suffix(w, h, len)) return w->names[0];
    e = thrt_wl_set_find(&w->hosts, h, len);
    return e ? w->names[e->list] : NULL;
}

static int thrt_wl_cmp4(const void *a, const void *b) {
    const thrt_wl_r4_t *x = a, *y = b;
    return x->lo < y->lo ? -1 : x->lo > y->lo;
}

static int thrt_wl_cmp6(const void *a, const void *b) {
    return memcmp(((const thrt_wl_r6_t *)a)->lo, ((const thrt_wl_r6_t *)b)->lo, 16);
}

/* Sorts the ranges and merges the overlapping ones, so one binary search
 * answers a lookup. A merged range keeps the list of its first part. */
static void thrt_wl_sort(thrt_wl_t *w) {
    size_t o = 0;
    if (w->sorted) return;
    if (w->n4) {
        qsort(w->r4, w->n4, sizeof *w->r4, thrt_wl_cmp4);
        for (size_t i = 1; i < w->n4; i++) {
            if (w->r4[i].lo <= w->r4[o].hi || (w->r4[o].hi != UINT32_MAX && w->r4[i].lo == w->r4[o].hi + 1)) {
                if (w->r4[i].hi > w->r4[o].hi) w->r4[o].hi = w->r4[i].hi;
            } else {
                w->r4[++o] = w->r4[i];
            }
        }
        w->n4 = o + 1;
    }
    o = 0;
    if (w->n6) {
        qsort(w->r6, w->n6, sizeof *w->r6, thrt_wl_cmp6);
        for (size_t i = 1; i < w->n6; i++) {
            if (memcmp(w->r6[i].lo, w->r6[o].hi, 16) <= 0) {
                if (memcmp(w->r6[i].hi, w->r6[o].hi, 16) > 0) memcpy(w->r6[o].hi, w->r6[i].hi, 16);
            } else {
                w->r6[++o] = w->r6[i];
            }
        }
        w->n6 = o + 1;
    }
    w->sorted = 1;
}

/* The list whose ranges hold all of [lo, hi], or NULL. */
static __attribute__((unused)) const char *thrt_wl_v4(thrt_wl_t *w, uint32_t lo, uint32_t hi) {
    size_t a = 0, b;
    thrt_wl_sort(w);
    b = w->n4;
    while (a < b) { /* first range with r.lo > lo */
        size_t m = a + (b - a) / 2;
        if (w->r4[m].lo <= lo) a = m + 1;
        else b = m;
    }
    if (a == 0) return NULL;
    return w->r4[a - 1].hi >= hi ? w->names[w->r4[a - 1].list] : NULL;
}

static __attribute__((unused)) const char *thrt_wl_v6(thrt_wl_t *w, const uint8_t lo[16], const uint8_t hi[16]) {
    size_t a = 0, b;
    thrt_wl_sort(w);
    b = w->n6;
    while (a < b) {
        size_t m = a + (b - a) / 2;
        if (memcmp(w->r6[m].lo, lo, 16) <= 0) a = m + 1;
        else b = m;
    }
    if (a == 0) return NULL;
    return memcmp(w->r6[a - 1].hi, hi, 16) >= 0 ? w->names[w->r6[a - 1].list] : NULL;
}

#endif /* THRT_WL_H */
