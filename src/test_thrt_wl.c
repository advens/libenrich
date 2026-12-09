/* test_thrt_wl.c: warninglists and the public suffix list (thrt_wl.h).
 *
 * Usage: test_thrt_wl <testdata/wl directory>
 *
 * Copyright 2026 Advens.
 * Licensed under the Apache License, Version 2.0. See LICENSE.
 */
#include <stdio.h>
#include <string.h>

#include "thrt_wl.h"

static int failed;
static int checks;

#define CHECK(c)                                                       \
    do {                                                               \
        checks++;                                                      \
        if (!(c)) {                                                    \
            failed++;                                                  \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); \
        }                                                              \
    } while (0)

static const char *host(thrt_wl_t *w, const char *h) { return thrt_wl_host(w, h, strlen(h)); }

static int is(const char *got, const char *want) {
    if (got == NULL || want == NULL) return got == want;
    return strcmp(got, want) == 0;
}

static const char *v4(thrt_wl_t *w, const char *a, const char *b) {
    parsed_ip_t x, y;
    if (!parse_ip_or_cidr(a, 1, &x) || !parse_ip_or_cidr(b, 1, &y)) return "unparsed";
    return thrt_wl_v4(w, x.v4_start, y.v4_end);
}

int main(int argc, char **argv) {
    thrt_wl_t w;
    char path[1024], err[512];

    if (argc != 2) {
        fprintf(stderr, "usage: %s testdata/wl\n", argv[0]);
        return 2;
    }
    thrt_wl_init(&w);

#define LOAD(fn, file) (snprintf(path, sizeof path, "%s/%s", argv[1], file), fn(&w, path, err, sizeof err))
    CHECK(LOAD(thrt_wl_load_psl, "psl.dat") == 0);
    CHECK(LOAD(thrt_wl_load_list, "dyn.json") == 0);
    CHECK(LOAD(thrt_wl_load_list, "top.json") == 0);
    CHECK(LOAD(thrt_wl_load_list, "dns.json") == 0);

    /* A config naming a list that cannot work is an error, not a no-op. */
    CHECK(LOAD(thrt_wl_load_list, "regex.json") != 0 && strstr(err, "regex") != NULL);
    CHECK(LOAD(thrt_wl_load_list, "broken.json") != 0 && strstr(err, "malformed") != NULL);
    CHECK(LOAD(thrt_wl_load_list, "nolist.json") != 0 && strstr(err, "no list") != NULL);
    CHECK(LOAD(thrt_wl_load_list, "missing.json") != 0 && strstr(err, "cannot open") != NULL);
    CHECK(LOAD(thrt_wl_load_psl, "dyn.json") != 0 && strstr(err, "no public suffix") != NULL);

    /* Public suffixes, ICANN and private, wildcards and exceptions. */
    CHECK(is(host(&w, "com.cn"), THRT_WL_PSL_NAME));
    CHECK(is(host(&w, "co.uk"), THRT_WL_PSL_NAME));
    CHECK(is(host(&w, "duckdns.org"), THRT_WL_PSL_NAME));
    CHECK(is(host(&w, "github.io"), THRT_WL_PSL_NAME));
    CHECK(is(host(&w, "anything.ck"), THRT_WL_PSL_NAME));
    CHECK(host(&w, "www.ck") == NULL);
    CHECK(is(host(&w, "xn--p1ai"), THRT_WL_PSL_NAME));
    CHECK(host(&w, "evil.com.cn") == NULL);
    CHECK(host(&w, "evil.duckdns.org") == NULL);

    /* Name lists match the listed name itself, in canonical form. */
    CHECK(is(host(&w, "hopto.org"), "List of known dynamic DNS domains"));
    CHECK(is(host(&w, "zapto.org"), "List of known dynamic DNS domains"));
    CHECK(is(host(&w, "ddns.net"), "List of known dynamic DNS domains"));
    CHECK(is(host(&w, "sytes.net"), "List of known dynamic DNS domains"));
    CHECK(host(&w, "c2.hopto.org") == NULL);
    CHECK(is(host(&w, "facebook.com"), "Top sites"));
    CHECK(is(host(&w, "xn--bcher-kva.example"), "Top sites"));
    CHECK(host(&w, "www.facebook.com") == NULL);
    CHECK(host(&w, "198.51.100.7") == NULL);

    /* Address lists hold an indicator range when it fits inside one. */
    CHECK(is(v4(&w, "192.0.2.53", "192.0.2.53"), "Public DNS resolvers"));
    CHECK(is(v4(&w, "192.0.2.1", "192.0.2.3"), "Public DNS resolvers"));
    CHECK(v4(&w, "192.0.2.4", "192.0.2.4") == NULL);
    CHECK(is(v4(&w, "203.0.113.0/25", "203.0.113.0/25"), "Public DNS resolvers"));
    CHECK(v4(&w, "203.0.112.0/23", "203.0.112.0/23") == NULL);
    CHECK(v4(&w, "198.51.100.7", "198.51.100.7") == NULL);
    {
        parsed_ip_t a;
        CHECK(parse_ip_or_cidr("2001:db8:53::1", 0, &a) && is(thrt_wl_v6(&w, a.v6_start, a.v6_end), "Public DNS resolvers"));
        CHECK(parse_ip_or_cidr("2001:db8:54::1", 0, &a) && thrt_wl_v6(&w, a.v6_start, a.v6_end) == NULL);
    }

    thrt_wl_free(&w);
    CHECK(host(&w, "com.cn") == NULL);
    printf("test_thrt_wl: %d checks, %d failed\n", checks, failed);
    return failed ? 1 : 0;
}
