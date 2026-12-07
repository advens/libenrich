/* test_thrt_key.c: the canonical keys of thrt_key.h against a corpus.
 *
 * Usage: test_thrt_key <corpus.tsv>
 * Each line is type, value and expected key, tab-separated (see
 * testdata/keys/corpus.tsv). Prints every mismatch and a count.
 *
 * Copyright 2026 Advens.
 * Licensed under the Apache License, Version 2.0. See LICENSE.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "thrt_key.h"

static int failed;
static int checks;

static void check(int ok, const char *what, const char *value, const char *want, const char *got) {
    checks++;
    if (ok) return;
    failed++;
    fprintf(stderr, "FAIL %s [%s]: want [%s] got [%s]\n", what, value, want, got);
}

static void run_line(char *line, unsigned lineno) {
    char *type = line, *value, *want, *nl;
    char key[THRT_KEY_CAP(THRT_KEY_INPUT_MAX)];
    char got[THRT_KEY_CAP(THRT_KEY_INPUT_MAX) + 1];
    char what[32];
    size_t n;

    nl = strchr(line, '\n');
    if (nl) *nl = '\0';
    if (line[0] == '#' || line[0] == '\0') return;
    value = strchr(type, '\t');
    if (value == NULL) {
        fprintf(stderr, "line %u: no value\n", lineno);
        failed++;
        return;
    }
    *value++ = '\0';
    want = strrchr(value, '\t');
    if (want == NULL) {
        fprintf(stderr, "line %u: no expected key\n", lineno);
        failed++;
        return;
    }
    *want++ = '\0';
    snprintf(what, sizeof what, "line %u %.8s", lineno, type);

    if (strcmp(type, "?") == 0) {
        int t = thrt_key_guess(value, strlen(value));
        got[0] = (char)t;
        got[1] = '\0';
        check(strcmp(got, want) == 0, what, value, want, got);
        return;
    }
    {
        int refang = type[0] == 'r';
        int t = refang ? type[1] : type[0];
        unsigned flags = refang ? THRT_KEY_REFANG : 0;
        n = thrt_key_make(t, value, strlen(value), flags, key, sizeof key, NULL, NULL);
        if (n == 0) {
            strcpy(got, "-");
        } else {
            memcpy(got, key, n);
            got[n] = '\0';
        }
        check(strcmp(got, want) == 0, what, value, want, got);
    }
}

/* Properties the corpus cannot state row by row. */
static void check_properties(void) {
    char key[THRT_KEY_CAP(THRT_KEY_INPUT_MAX)];
    char again[THRT_KEY_CAP(THRT_KEY_INPUT_MAX)];
    thrt_url_parts_t parts;
    size_t n, m, off;
    char big[THRT_KEY_INPUT_MAX + 2];

    /* A canonical URL key read again as a URL gives itself. */
    n = thrt_key_make(THRT_KEY_URL, "HTTP://Evil.Example:80/a/../b?q=%7e#f", 37, 0, key, sizeof key, NULL, &parts);
    m = n ? thrt_key_make(THRT_KEY_URL, key + 2, n - 2, 0, again, sizeof again, NULL, NULL) : 0;
    check(n > 0 && m == n && memcmp(key, again, n) == 0, "url idempotent", "HTTP://Evil.Example:80/a/../b", "same",
          "differs");
    check(parts.host_len == 12 && memcmp(key + parts.host_off, "evil.example", 12) == 0, "url host part",
          "HTTP://Evil.Example", "evil.example", "other");

    /* An IP host is flagged, so the lookup goes to the range tables. */
    n = thrt_key_make(THRT_KEY_URL, "http://203.0.113.7/x", 20, 0, key, sizeof key, NULL, &parts);
    check(n > 0 && parts.host_ip == 4, "url ip host", "http://203.0.113.7/x", "4", "not 4");

    /* Parent domains stop at two labels. */
    off = 0;
    check(thrt_parent_domain("a.b.example", 11, &off) && off == 2, "parent a.b.example", "a.b.example", "2", "?");
    check(!thrt_parent_domain("b.example", 9, &off), "parent b.example", "b.example", "none", "one");

    /* A declared type that cannot read the value gives way to its shape. */
    {
        static const struct {
            const char *type, *value, *want;
            int retyped;
        } d[] = {
            {"domain", "https://Evil.Example/a", "u:evil.example/a", 1},
            {"domain", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
             "x:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", 1},
            {"domain", "Evil.Example", "d:evil.example", 0},
            {"url", "/", "-", 0},
            {NULL, "/", "o:/", 0},
            {"ssdeep", "3:AXGBicFlgVNhBGcL6wCrFQEv:AXGHsNhxLsr2C", "o:3:AXGBicFlgVNhBGcL6wCrFQEv:AXGHsNhxLsr2C", 0},
        };
        for (size_t i = 0; i < sizeof d / sizeof d[0]; i++) {
            int rt = -1;
            char got[THRT_KEY_CAP(THRT_KEY_INPUT_MAX) + 1];
            n = thrt_key_declared(d[i].type, d[i].value, strlen(d[i].value), THRT_KEY_REFANG, key, sizeof key, NULL, &rt);
            if (n == 0) {
                strcpy(got, "-");
            } else {
                memcpy(got, key, n);
                got[n] = '\0';
            }
            check(strcmp(got, d[i].want) == 0 && rt == d[i].retyped, "declared", d[i].value, d[i].want, got);
        }
    }

    /* The 16-byte scan and copy agree with a byte by byte reading, at every
     * length around the chunk size and for every byte value. */
    {
        static const char alphabet[] = "09afAFgzGZ.-_:/@?\t\r\n \x80\xff~%";
        unsigned seed = 12345;
        int bad = 0;
        for (int round = 0; round < 20000 && !bad; round++) {
            char buf[80], low[80];
            size_t len = (size_t)(round % 70);
            thrt_scan_t sc;
            unsigned char hex = 1, v4 = 1, v6 = 1, host = 1, ndh = 0, dot = 0, spec = 0, blank = 0;
            for (size_t i = 0; i < len; i++) {
                seed = seed * 1103515245u + 12345u;
                buf[i] = (round & 1) ? (char)(seed >> 16) : alphabet[(seed >> 16) % (sizeof alphabet - 1)];
            }
            for (size_t i = 0; i < len; i++) {
                unsigned char c = (unsigned char)buf[i];
                int dg = c >= '0' && c <= '9', af = (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
                int az = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
                hex &= (unsigned char)(dg || af);
                v4 &= (unsigned char)(dg || c == '.');
                v6 &= (unsigned char)(dg || af || c == ':' || c == '.');
                host &= (unsigned char)(dg || az || c == '-' || c == '_' || c == '.');
                ndh |= (unsigned char)(az || c == '-' || c == '_');
                dot |= (unsigned char)(c == '.');
                spec |= (unsigned char)(c == '/' || c == '@' || c == '?' || c == ':');
                blank |= (unsigned char)(c == ' ' || c == '\t' || c == '\r' || c == '\n');
            }
            thrt_scan(buf, len, &sc);
            if (sc.hex != hex || sc.v4 != v4 || sc.v6 != v6 || sc.host != host || sc.ndh != ndh || sc.dot != dot ||
                sc.spec != spec || sc.blank != blank)
                bad = 1;
            thrt_lower_copy(low, buf, len);
            for (size_t i = 0; i < len; i++)
                if (low[i] != thrt_lower(buf[i])) bad = 1;
        }
        check(!bad, "scan", "random bytes", "agree", "differ");
    }

    /* The input limit holds, and a too-small buffer refuses cleanly. */
    memset(big, 'a', sizeof big);
    check(thrt_key_make(THRT_KEY_OTHER, big, sizeof big, 0, key, sizeof key, NULL, NULL) == 0, "input limit",
          "4098 bytes", "-", "a key");
    check(thrt_key_make(THRT_KEY_HOST, "evil.example.com", 16, 0, key, 10, NULL, NULL) == 0, "small buffer",
          "evil.example.com", "-", "a key");
    check(thrt_key_make(THRT_KEY_URL, "http://evil.example/abcdef", 26, 0, key, 18, NULL, NULL) == 0,
          "small url buffer", "http://evil.example/abcdef", "-", "a key");
}

int main(int argc, char **argv) {
    FILE *f;
    char line[8192];
    unsigned lineno = 0;

    if (argc != 2) {
        fprintf(stderr, "usage: %s corpus.tsv\n", argv[0]);
        return 2;
    }
    f = fopen(argv[1], "r");
    if (f == NULL) {
        perror(argv[1]);
        return 2;
    }
    while (fgets(line, sizeof line, f) != NULL) run_line(line, ++lineno);
    fclose(f);
    check_properties();
    printf("test_thrt_key: %d checks, %d failed\n", checks, failed);
    return failed ? 1 : 0;
}
