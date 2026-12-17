/* enrich_lib.c
 * The compiled lookup API declared in enrich.h: load and validate a .thrt,
 * an overlay and a .prev as one snapshot, look values up under the shared
 * policy, and swap snapshots while readers run.
 *
 * Copyright 2026 Advens.
 * Licensed under the Apache License, Version 2.0. See LICENSE.
 */
#include "enrich.h"
#include "thrt_validate.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define CACHE_LINE 64
#define BATCH_CHUNK 64
#ifndef IP_TEXT_MAX
#define IP_TEXT_MAX 46 /* INET6_ADDRSTRLEN */
#endif

/* ------------------------------------------------------------------------
 * Errors
 * ------------------------------------------------------------------------ */

static void seterr(char *err, size_t len, const char *fmt, ...) __attribute__((format(printf, 3, 4)));

static void seterr(char *err, size_t len, const char *fmt, ...) {
    va_list ap;
    if (err == NULL || len == 0) return;
    va_start(ap, fmt);
    vsnprintf(err, len, fmt, ap);
    va_end(ap);
}

const char *enrich_strerror(int status) {
    switch (status) {
        case ENRICH_OK:
            return "ok";
        case ENRICH_EINVAL:
            return "invalid argument";
        case ENRICH_ETOOLONG:
            return "value too long";
        case ENRICH_ENOENT:
            return "file missing";
        case ENRICH_EFORMAT:
            return "file layout invalid";
        case ENRICH_EVERSION:
            return "unsupported format version";
        case ENRICH_ECHECKSUM:
            return "checksum mismatch";
        case ENRICH_ENOMEM:
            return "out of memory";
        case ENRICH_EIO:
            return "cannot open or map file";
        default:
            return "unknown status";
    }
}

/* ------------------------------------------------------------------------
 * File identity: a file replaced by rename has a new inode, a file
 * rewritten in place a new size or mtime.
 * ------------------------------------------------------------------------ */

typedef struct {
    dev_t dev;
    ino_t ino;
    off_t size;
    int64_t mtime_s;
    long mtime_ns;
} file_id_t;

static void file_id_of(const struct stat *st, file_id_t *id) {
    memset(id, 0, sizeof *id);
    id->dev = st->st_dev;
    id->ino = st->st_ino;
    id->size = st->st_size;
#if defined(__APPLE__)
    id->mtime_s = (int64_t)st->st_mtimespec.tv_sec;
    id->mtime_ns = st->st_mtimespec.tv_nsec;
#else
    id->mtime_s = (int64_t)st->st_mtim.tv_sec;
    id->mtime_ns = st->st_mtim.tv_nsec;
#endif
}

static int file_id_eq(const file_id_t *a, const file_id_t *b) {
    return a->dev == b->dev && a->ino == b->ino && a->size == b->size && a->mtime_s == b->mtime_s &&
           a->mtime_ns == b->mtime_ns;
}

/* Open, fstat and map read-only. The fd is closed before returning. */
static int map_file(const char *path, void **map, size_t *size, file_id_t *id) {
    struct stat st;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return errno == ENOENT ? ENRICH_ENOENT : ENRICH_EIO;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
        close(fd);
        return ENRICH_EIO;
    }
    *size = (size_t)st.st_size;
    *map = mmap(NULL, *size, PROT_READ, MAP_SHARED, fd, 0);
    close(fd);
    if (*map == MAP_FAILED) return ENRICH_EIO;
    file_id_of(&st, id);
    return ENRICH_OK;
}

/* ------------------------------------------------------------------------
 * Components. Each is shared by every snapshot that holds it and freed
 * when the last of those snapshots is freed.
 * ------------------------------------------------------------------------ */

typedef struct {
    atomic_uint refs;
    file_id_t id;
    void *map;
    size_t size;
    const thrt_header_t *hdr;
    thrt_metadata_t *meta;
    thrt_ipv4_range_t *v4;
    thrt_ipv6_range_t *v6;
    const void *accel;
    thrt_hash_entry_t *ht;
    const uint8_t *bloom;
    uint32_t bloom_mask; /* bloom_size_bits - 1, a power of two checked at load */
    const char *pool;
    size_t pool_size;
    const thrt_feed_entry_t *feeds;
} thrt_db_t;

typedef struct {
    atomic_uint refs;
    file_id_t id;
    thrt_overlay_t *o;
    uint32_t key_types; /* thrt_key_bit() of every entry's key tag */
} ovl_db_t;

typedef struct {
    atomic_uint refs;
    file_id_t id;
    void *map;
    size_t size;
    const prev_header_t *hdr;
    const prev_entry_t *table;
    uint32_t slots;
} prev_db_t;

static void thrt_db_unref(thrt_db_t *d) {
    if (d == NULL || atomic_fetch_sub(&d->refs, 1) != 1) return;
    munmap(d->map, d->size);
    free(d);
}

static void ovl_db_unref(ovl_db_t *d) {
    if (d == NULL || atomic_fetch_sub(&d->refs, 1) != 1) return;
    thrt_overlay_free(d->o);
    free(d);
}

static void prev_db_unref(prev_db_t *d) {
    if (d == NULL || atomic_fetch_sub(&d->refs, 1) != 1) return;
    munmap(d->map, d->size);
    free(d);
}

/* thrt_validate() status to an ENRICH_* status. */
static int thrt_check(const unsigned char *base, size_t size, const char *path, char *err, size_t err_len) {
    switch (thrt_validate(base, size, path, err, err_len)) {
        case THRT_VALID_OK:
            return ENRICH_OK;
        case THRT_VALID_EVERSION:
            return ENRICH_EVERSION;
        case THRT_VALID_ECHECKSUM:
            return ENRICH_ECHECKSUM;
        default:
            return ENRICH_EFORMAT;
    }
}

static int thrt_db_load(const char *path, thrt_db_t **out, char *err, size_t err_len) {
    thrt_db_t *d;
    void *map;
    size_t size;
    file_id_t id;
    const thrt_header_t *h;
    unsigned char *b;
    int rc = map_file(path, &map, &size, &id);
    if (rc != ENRICH_OK) {
        seterr(err, err_len, "%s: %s", path, enrich_strerror(rc));
        return rc;
    }
    rc = thrt_check(map, size, path, err, err_len);
    if (rc != ENRICH_OK) {
        munmap(map, size);
        return rc;
    }
    d = (thrt_db_t *)calloc(1, sizeof *d);
    if (d == NULL) {
        munmap(map, size);
        seterr(err, err_len, "%s: out of memory", path);
        return ENRICH_ENOMEM;
    }
    b = (unsigned char *)map;
    h = (const thrt_header_t *)map;
    atomic_init(&d->refs, 0);
    d->id = id;
    d->map = map;
    d->size = size;
    d->hdr = h;
    d->meta = (thrt_metadata_t *)(void *)(b + h->offset_metadata);
    d->v4 = (thrt_ipv4_range_t *)(void *)(b + h->offset_ipv4);
    d->v6 = (thrt_ipv6_range_t *)(void *)(b + h->offset_ipv6);
    d->accel = b + h->offset_ip_accel;
    d->ht = (thrt_hash_entry_t *)(void *)(b + h->offset_hashtable);
    d->bloom = h->bloom_size_bits ? b + h->offset_bloom : NULL;
    d->bloom_mask = h->bloom_size_bits - 1u;
    d->pool = (const char *)b + h->offset_strings;
    d->pool_size = size - h->offset_strings;
    d->feeds = (const thrt_feed_entry_t *)(const void *)(b + h->offset_feeds);
    *out = d;
    return ENRICH_OK;
}

static int ovl_db_load(const char *path, ovl_db_t **out, char *err, size_t err_len) {
    struct stat st;
    int why = 0;
    ovl_db_t *d;
    thrt_overlay_t *o;

    if (stat(path, &st) != 0) {
        seterr(err, err_len, "%s: %s", path, strerror(errno));
        return errno == ENOENT ? ENRICH_ENOENT : ENRICH_EIO;
    }
    o = thrt_overlay_load_ex(path, &why);
    if (o == NULL) {
        int rc = why == THRT_OVERLAY_ERR_VERSION    ? ENRICH_EVERSION
                 : why == THRT_OVERLAY_ERR_CHECKSUM ? ENRICH_ECHECKSUM
                 : why == THRT_OVERLAY_ERR_NOMEM    ? ENRICH_ENOMEM
                 : why == THRT_OVERLAY_ERR_FORMAT   ? ENRICH_EFORMAT
                                                    : ENRICH_EIO;
        seterr(err, err_len, "%s: overlay: %s", path, enrich_strerror(rc));
        return rc;
    }
    d = (ovl_db_t *)calloc(1, sizeof *d);
    if (d == NULL) {
        thrt_overlay_free(o);
        seterr(err, err_len, "%s: out of memory", path);
        return ENRICH_ENOMEM;
    }
    atomic_init(&d->refs, 0);
    for (uint32_t i = 0; i < o->header->entry_count; i++)
        d->key_types |= thrt_key_bit(o->string_pool[o->entries[i].value_offset]);
    /* The identity comes from before the load, so a file replaced during
     * the load is seen as changed on the next reload. */
    file_id_of(&st, &d->id);
    d->o = o;
    *out = d;
    return ENRICH_OK;
}

static int prev_db_load(const char *path, prev_db_t **out, char *err, size_t err_len) {
    prev_db_t *d;
    void *map;
    size_t size;
    file_id_t id;
    uint32_t slots = 0;
    const prev_entry_t *table;
    const prev_header_t *h;
    int rc = map_file(path, &map, &size, &id);
    if (rc != ENRICH_OK) {
        seterr(err, err_len, "%s: %s", path, enrich_strerror(rc));
        return rc;
    }
    h = (const prev_header_t *)map;
    if (size < sizeof *h || h->magic != PREV_MAGIC) {
        munmap(map, size);
        seterr(err, err_len, "%s: not a .prev file", path);
        return ENRICH_EFORMAT;
    }
    if (h->version != PREV_VERSION) {
        /* Read the header before it is unmapped. */
        seterr(err, err_len, "%s: .prev version %u, this library reads %u", path, h->version, PREV_VERSION);
        munmap(map, size);
        return ENRICH_EVERSION;
    }
    table = prev_table_map(map, size, &slots);
    if (table == NULL) {
        munmap(map, size);
        seterr(err, err_len, "%s: a table lies outside the file", path);
        return ENRICH_EFORMAT;
    }
    d = (prev_db_t *)calloc(1, sizeof *d);
    if (d == NULL) {
        munmap(map, size);
        seterr(err, err_len, "%s: out of memory", path);
        return ENRICH_ENOMEM;
    }
    atomic_init(&d->refs, 0);
    d->id = id;
    d->map = map;
    d->size = size;
    d->hdr = h;
    d->table = table;
    d->slots = slots;
    *out = d;
    return ENRICH_OK;
}

/* ------------------------------------------------------------------------
 * Snapshots, readers and reclamation.
 * ------------------------------------------------------------------------ */

struct enrich_snap {
    thrt_db_t *thrt;
    ovl_db_t *ovl;
    prev_db_t *prev;
    uint64_t generation;
    uint64_t retire_tag; /* grace period counter value at retirement */
    struct enrich_snap *next;
};

struct enrich_reader {
    /* 0 = outside, else the grace period counter seen at enter(). Alone on
     * its cache line: only this reader writes it. */
    _Alignas(CACHE_LINE) _Atomic uint64_t epoch;
    uint64_t seen; /* last value this thread published */
    enrich_t *e;
    struct enrich_reader *next;
};

struct enrich {
    char *path[3];
    uint32_t flags;
    pthread_mutex_t lock; /* reload, the reader list and the retired list */
    _Atomic(struct enrich_snap *) cur;
    _Atomic uint64_t gp; /* grace period counter, +1 per publish */
    uint64_t generation;
    struct enrich_reader *readers;
    struct enrich_snap *retired;
};

enum { P_THRT = 0, P_OVL = 1, P_PREV = 2 };

static struct enrich_snap *snap_make(thrt_db_t *t, ovl_db_t *o, prev_db_t *p, uint64_t generation) {
    struct enrich_snap *s = (struct enrich_snap *)calloc(1, sizeof *s);
    if (s == NULL) return NULL;
    s->thrt = t;
    s->ovl = o;
    s->prev = p;
    s->generation = generation;
    if (t) atomic_fetch_add(&t->refs, 1);
    if (o) atomic_fetch_add(&o->refs, 1);
    if (p) atomic_fetch_add(&p->refs, 1);
    return s;
}

static void snap_free(struct enrich_snap *s) {
    if (s == NULL) return;
    thrt_db_unref(s->thrt);
    ovl_db_unref(s->ovl);
    prev_db_unref(s->prev);
    free(s);
}

/* A snapshot retired at tag t may be held by a reader whose epoch is
 * below t. Free those every active reader has passed. Lock held. */
static void reclaim_locked(enrich_t *e) {
    uint64_t min = UINT64_MAX;
    struct enrich_snap **pp;
    for (struct enrich_reader *r = e->readers; r != NULL; r = r->next) {
        uint64_t ep = atomic_load(&r->epoch);
        if (ep != 0 && ep < min) min = ep;
    }
    pp = &e->retired;
    while (*pp != NULL) {
        struct enrich_snap *s = *pp;
        if (s->retire_tag <= min) {
            *pp = s->next;
            snap_free(s);
        } else {
            pp = &s->next;
        }
    }
}

/* Swap in a new snapshot and retire the old one. Lock held. */
static void publish_locked(enrich_t *e, struct enrich_snap *s) {
    struct enrich_snap *old = atomic_exchange(&e->cur, s);
    uint64_t tag = atomic_fetch_add(&e->gp, 1) + 1;
    if (old != NULL) {
        old->retire_tag = tag;
        old->next = e->retired;
        e->retired = old;
    }
    reclaim_locked(e);
}

enrich_reader_t *enrich_reader_new(enrich_t *e) {
    void *mem = NULL;
    enrich_reader_t *r;
    if (e == NULL || posix_memalign(&mem, CACHE_LINE, sizeof(enrich_reader_t)) != 0) return NULL;
    r = (enrich_reader_t *)mem;
    memset(r, 0, sizeof *r);
    atomic_init(&r->epoch, 0);
    r->e = e;
    pthread_mutex_lock(&e->lock);
    r->next = e->readers;
    e->readers = r;
    pthread_mutex_unlock(&e->lock);
    return r;
}

void enrich_reader_free(enrich_reader_t *r) {
    enrich_t *e;
    if (r == NULL) return;
    e = r->e;
    atomic_store(&r->epoch, 0);
    pthread_mutex_lock(&e->lock);
    for (struct enrich_reader **pp = &e->readers; *pp != NULL; pp = &(*pp)->next) {
        if (*pp == r) {
            *pp = r->next;
            break;
        }
    }
    reclaim_locked(e);
    pthread_mutex_unlock(&e->lock);
    free(r);
}

const enrich_snap_t *enrich_reader_enter(enrich_reader_t *r) {
    enrich_t *e = r->e;
    uint64_t g = atomic_load_explicit(&e->gp, memory_order_acquire);
    if (r->seen != g) {
        /* Publish the epoch before reading the snapshot pointer. The
         * writer swaps the pointer before it scans the epochs, both
         * seq_cst, and this store and the load below are seq_cst too, so
         * either the writer sees this epoch or the load sees its new
         * snapshot. */
        atomic_store_explicit(&r->epoch, g, memory_order_seq_cst);
        r->seen = g;
    }
    return atomic_load_explicit(&e->cur, memory_order_seq_cst);
}

void enrich_reader_leave(enrich_reader_t *r) {
    atomic_store_explicit(&r->epoch, 0, memory_order_release);
    r->seen = 0;
}

void enrich_reclaim(enrich_t *e) {
    if (e == NULL) return;
    pthread_mutex_lock(&e->lock);
    reclaim_locked(e);
    pthread_mutex_unlock(&e->lock);
}

/* ------------------------------------------------------------------------
 * Open, reload, close.
 * ------------------------------------------------------------------------ */

/* Load whatever changed and publish. first is the first failure. Lock held. */
static int reload_locked(enrich_t *e, unsigned *reloaded, char *err, size_t err_len) {
    struct enrich_snap *cur = atomic_load(&e->cur);
    thrt_db_t *t = cur ? cur->thrt : NULL;
    ovl_db_t *o = cur ? cur->ovl : NULL;
    prev_db_t *p = cur ? cur->prev : NULL;
    thrt_db_t *nt = NULL;
    ovl_db_t *no = NULL;
    prev_db_t *np = NULL;
    unsigned changed = 0;
    int first = ENRICH_OK;
    struct stat st;
    file_id_t id;
    char *ebuf = err;
    size_t elen = err_len;
    int rc;

    if (reloaded) *reloaded = 0;
    if (err && err_len) err[0] = '\0';

#define NOTE_FAIL(rc_)                                                                                                 \
    do {                                                                                                               \
        if (first == ENRICH_OK) {                                                                                      \
            first = (rc_);                                                                                             \
            ebuf = NULL;                                                                                               \
            elen = 0;                                                                                                  \
        }                                                                                                              \
    } while (0)

    if (e->path[P_THRT] != NULL) {
        if (stat(e->path[P_THRT], &st) != 0) {
            seterr(ebuf, elen, "%s: %s", e->path[P_THRT], strerror(errno));
            NOTE_FAIL(errno == ENOENT ? ENRICH_ENOENT : ENRICH_EIO);
        } else {
            file_id_of(&st, &id);
            if (t == NULL || !file_id_eq(&id, &t->id)) {
                rc = thrt_db_load(e->path[P_THRT], &nt, ebuf, elen);
                if (rc == ENRICH_OK)
                    changed |= ENRICH_C_THRT;
                else
                    NOTE_FAIL(rc);
            }
        }
    }
    if (e->path[P_OVL] != NULL) {
        if (stat(e->path[P_OVL], &st) != 0) {
            seterr(ebuf, elen, "%s: %s", e->path[P_OVL], strerror(errno));
            NOTE_FAIL(errno == ENOENT ? ENRICH_ENOENT : ENRICH_EIO);
        } else {
            file_id_of(&st, &id);
            if (o == NULL || !file_id_eq(&id, &o->id)) {
                rc = ovl_db_load(e->path[P_OVL], &no, ebuf, elen);
                if (rc == ENRICH_OK)
                    changed |= ENRICH_C_OVERLAY;
                else
                    NOTE_FAIL(rc);
            }
        }
    }
    if (e->path[P_PREV] != NULL) {
        if (stat(e->path[P_PREV], &st) != 0) {
            seterr(ebuf, elen, "%s: %s", e->path[P_PREV], strerror(errno));
            NOTE_FAIL(errno == ENOENT ? ENRICH_ENOENT : ENRICH_EIO);
        } else {
            file_id_of(&st, &id);
            if (p == NULL || !file_id_eq(&id, &p->id)) {
                rc = prev_db_load(e->path[P_PREV], &np, ebuf, elen);
                if (rc == ENRICH_OK)
                    changed |= ENRICH_C_PREV;
                else
                    NOTE_FAIL(rc);
            }
        }
    }
#undef NOTE_FAIL

    if (changed != 0 || cur == NULL) {
        struct enrich_snap *s = snap_make(nt ? nt : t, no ? no : o, np ? np : p, e->generation + 1);
        if (s == NULL) {
            /* The new components have no holder yet. */
            if (nt) munmap(nt->map, nt->size), free(nt);
            if (no) thrt_overlay_free(no->o), free(no);
            if (np) munmap(np->map, np->size), free(np);
            if (first == ENRICH_OK) seterr(err, err_len, "out of memory");
            return ENRICH_ENOMEM;
        }
        e->generation++;
        publish_locked(e, s);
    }
    if (reloaded) *reloaded = changed;
    return first;
}

int enrich_open(enrich_t **out, const enrich_options_t *opt, char *err, size_t err_len) {
    enrich_t *e;
    const char *src[3];
    int rc;

    if (err && err_len) err[0] = '\0';
    if (out == NULL || opt == NULL || opt->size < offsetof(enrich_options_t, flags) + sizeof(uint32_t) ||
        ((opt->thrt_path == NULL || opt->thrt_path[0] == '\0') &&
         (opt->overlay_path == NULL || opt->overlay_path[0] == '\0') &&
         (opt->prev_path == NULL || opt->prev_path[0] == '\0'))) {
        seterr(err, err_len, "enrich_open: no file to open");
        return ENRICH_EINVAL;
    }
    *out = NULL;
    e = (enrich_t *)calloc(1, sizeof *e);
    if (e == NULL) return ENRICH_ENOMEM;
    src[P_THRT] = opt->thrt_path;
    src[P_OVL] = opt->overlay_path;
    src[P_PREV] = opt->prev_path;
    for (int i = 0; i < 3; i++) {
        if (src[i] == NULL || src[i][0] == '\0') continue;
        e->path[i] = strdup(src[i]);
        if (e->path[i] == NULL) {
            enrich_close(e);
            return ENRICH_ENOMEM;
        }
    }
    e->flags = opt->flags;
    atomic_init(&e->cur, NULL);
    atomic_init(&e->gp, 1);
    if (pthread_mutex_init(&e->lock, NULL) != 0) {
        for (int i = 0; i < 3; i++) free(e->path[i]);
        free(e);
        return ENRICH_ENOMEM;
    }

    pthread_mutex_lock(&e->lock);
    rc = reload_locked(e, NULL, err, err_len);
    pthread_mutex_unlock(&e->lock);
    if (rc == ENRICH_ENOMEM || (rc != ENRICH_OK && !(e->flags & ENRICH_OPT_PARTIAL))) {
        enrich_close(e);
        return rc;
    }
    *out = e;
    return rc;
}

int enrich_reload(enrich_t *e, unsigned *reloaded, char *err, size_t err_len) {
    int rc;
    if (e == NULL) return ENRICH_EINVAL;
    pthread_mutex_lock(&e->lock);
    rc = reload_locked(e, reloaded, err, err_len);
    pthread_mutex_unlock(&e->lock);
    return rc;
}

void enrich_close(enrich_t *e) {
    struct enrich_snap *s;
    struct enrich_reader *r;
    if (e == NULL) return;
    /* Readers left behind by the caller are released with the handle. */
    r = e->readers;
    while (r != NULL) {
        struct enrich_reader *n = r->next;
        free(r);
        r = n;
    }
    s = e->retired;
    while (s != NULL) {
        struct enrich_snap *n = s->next;
        snap_free(s);
        s = n;
    }
    snap_free(atomic_load(&e->cur));
    pthread_mutex_destroy(&e->lock);
    for (int i = 0; i < 3; i++) free(e->path[i]);
    free(e);
}

uint32_t enrich_lookup_flags(const enrich_t *e) {
    return e ? (e->flags & ENRICH_OPT_SKIP_PRIVATE) : 0;
}

/* ------------------------------------------------------------------------
 * Lookup.
 * ------------------------------------------------------------------------ */

typedef struct {
    uint8_t kind;    /* enrich_kind_t of the value */
    uint8_t has_hash;
    uint8_t ktype;   /* THRT_KEY_* the value is read as; 0 when no key */
    uint32_t v4;
    thrt_url_parts_t url; /* where the host sits in a URL key */
    uint8_t v6[16];
    uint64_t hash;   /* first candidate key, for the batch prefetch */
} query_t;

#define KEY_CAP THRT_KEY_CAP(ENRICH_VALUE_MAX)

static inline uint64_t value_hash(const char *v, size_t len) {
    return (uint64_t)(crc32c_platform(0xFFFFFFFFu, v, len) ^ 0xFFFFFFFFu);
}

static int value_check(const char *v, size_t len) {
    if (v == NULL || len == 0) return ENRICH_EINVAL;
    if (len > ENRICH_VALUE_MAX) return ENRICH_ETOOLONG;
    if (memchr(v, '\0', len) != NULL) return ENRICH_EINVAL;
    return ENRICH_OK;
}

/* Read the value as type (THRT_KEY_*, THRT_KEY_IP, or 0 to infer it from
 * its shape), and build its own key into key. An address needs no key. A
 * value its type refuses gets ktype 0 and misses. */
/* An address, read the way the builder reads one: on the value as it
 * is. Returns 1 and fills q, or 0. */
static inline int classify_ip(const char *v, size_t len, query_t *q) {
    if (v == NULL) return 0;
    if (len <= 15 && thrt_ipv4_strict(v, len, &q->v4)) {
        q->kind = ENRICH_KIND_IPV4;
    } else if (len < IP_TEXT_MAX && len > 1 && (v[1] == ':' || memchr(v, ':', len) != NULL) &&
               thrt_ipv6_strict(v, len, q->v6)) {
        q->kind = ENRICH_KIND_IPV6;
    } else {
        return 0;
    }
    q->ktype = THRT_KEY_IP;
    q->has_hash = 0;
    return 1;
}

/* key holds cap bytes, which must be KEY_CAP or THRT_KEY_CAP(len). */
static int classify(const char *v, size_t len, int type, query_t *q, char *key, size_t cap, size_t *klen) {
    int rc = value_check(v, len);
    q->kind = ENRICH_KIND_STRING;
    q->has_hash = 0;
    q->ktype = 0;
    *klen = 0;
    if (rc != ENRICH_OK) return rc;
    if ((type == 0 || type == THRT_KEY_IP) && classify_ip(v, len, q)) return ENRICH_OK;
    if (type == THRT_KEY_IP) return ENRICH_OK;
    if (type == 0) {
        int plain;
        type = thrt_key_guess_ex(v, len, &plain);
        if (plain && len + 2 <= cap) {
            /* The guess checked the whole value: lowercase is its key. */
            thrt_trim(&v, &len);
            if (v[len - 1] == '.') len--;
            key[0] = (char)type;
            key[1] = ':';
            thrt_lower_copy(key + 2, v, len);
            *klen = len + 2;
            q->ktype = (uint8_t)type;
            q->hash = value_hash(key, *klen);
            q->has_hash = 1;
            return ENRICH_OK;
        }
    }
    if (type == THRT_KEY_IP) return ENRICH_OK;
    *klen = thrt_key_make(type, v, len, 0, key, cap, NULL, &q->url);
    if (*klen == 0) return ENRICH_OK;
    q->ktype = (uint8_t)key[0];
    q->hash = value_hash(key, *klen);
    q->has_hash = 1;
    return ENRICH_OK;
}

/* thrt_bloom_check() with a mask instead of a division. The probes are
 * the bits the builder set: its 32-bit sums wrap modulo 2^32, a multiple
 * of the filter size. */
static inline int bloom_maybe(const thrt_db_t *d, uint64_t hash) {
    uint32_t h1 = (uint32_t)hash, h2 = thrt_bloom_h2(h1), m = d->bloom_mask, i;
    i = h1 & m;
    if (!(d->bloom[i >> 3] & (1u << (i & 7)))) return 0;
    i = (h1 + h2) & m;
    if (!(d->bloom[i >> 3] & (1u << (i & 7)))) return 0;
    i = (h1 + (h2 << 1)) & m;
    return (d->bloom[i >> 3] & (1u << (i & 7))) != 0;
}

/* thrt_lookup_string() for a counted value. Offsets were validated at
 * load, and the compare stays inside the pool. The builder keeps every
 * entry within THRT_PROBE_MAX slots of its home slot. */
static const thrt_metadata_t *thrt_find_string(const thrt_db_t *d, const char *v, size_t len, uint64_t hash) {
    uint32_t mask = d->hdr->hash_slots - 1;
    uint32_t idx = (uint32_t)hash & mask;
    for (int probes = 0; probes < THRT_PROBE_MAX; probes++) {
        const thrt_hash_entry_t *e = &d->ht[idx];
        if (e->meta_idx == 0xFFFFFFFFu) return NULL;
        if (e->hash_key == hash && len < d->pool_size - e->string_offset) {
            const char *s = d->pool + e->string_offset;
            if (s[len] == '\0' && memcmp(s, v, len) == 0) return &d->meta[e->meta_idx];
        }
        idx = (idx + 1) & mask;
    }
    return NULL;
}

static int has_report(const enrich_result_t *r) {
    return (r->flags & (ENRICH_R_MATCH | ENRICH_R_WHITELISTED | ENRICH_R_SUPPRESSED)) != 0 || r->tags != NULL ||
           r->labels != NULL || r->overlay_tags != NULL;
}

/* One lookup walks its candidate keys from the most specific to the
 * least. The first overlay entry and the first .thrt entry found stand;
 * later candidates only fill what is still empty. */
typedef struct {
    const enrich_snap_t *s;
    const thrt_db_t *d;
    enrich_result_t *out;
    const thrt_metadata_t *m;
    uint32_t thrt_types; /* key_types of the .thrt, 0 without one */
    uint32_t ovl_types;  /* key_types of the overlay, 0 without one */
    int ovl_done;
    int priv;
    int suppressed;
} walk_t;

static void apply_overlay(walk_t *w, const thrt_overlay_entry_t *oe, uint8_t kind) {
    enrich_result_t *out = w->out;
    out->flags |= ENRICH_R_OVERLAY;
    out->ovl_match_kind = kind;
    if (oe->action == OVERLAY_ACTION_WHITELIST) {
        if (oe->suppress_mode == OVERLAY_SUPPRESS_FULL) {
            w->suppressed = 1;
            return;
        }
        out->flags |= ENRICH_R_WHITELISTED;
    } else if (oe->action == OVERLAY_ACTION_TAG) {
        out->ovl_type_mask = oe->type_mask;
        if (oe->tags_length != 0) {
            out->overlay_tags = w->s->ovl->o->string_pool + oe->tags_offset;
            out->overlay_tags_len = oe->tags_length;
        }
    } else {
        out->flags |= ENRICH_R_MATCH;
        out->ovl_type_mask = oe->type_mask;
        out->ovl_confidence = oe->confidence;
        out->ovl_category_mask = oe->category_mask;
    }
}

/* Look one key up in the overlay, once per walk. Returns 1 when a
 * whitelist ends the walk. */
static int probe_overlay(walk_t *w, const char *key, size_t len, uint64_t h, uint8_t kind) {
    const thrt_overlay_entry_t *oe;
    if (w->ovl_done || !(w->ovl_types & thrt_key_bit(key[0]))) return 0;
    oe = thrt_overlay_find(w->s->ovl->o, h, key, len);
    if (oe == NULL) return 0;
    w->ovl_done = 1;
    apply_overlay(w, oe, kind);
    return w->suppressed;
}

/* Probe one key. Returns 1 when the walk can stop. */
static int probe_key_h(walk_t *w, const char *key, size_t len, uint64_t h, uint8_t kind) {
    if (probe_overlay(w, key, len, h, kind)) return 1;
    if (w->m == NULL && (w->thrt_types & thrt_key_bit(key[0])) &&
        (w->d->bloom == NULL || bloom_maybe(w->d, h))) {
        w->m = thrt_find_string(w->d, key, len, h);
        if (w->m != NULL) w->out->match_kind = kind;
    }
    return w->ovl_done && w->m != NULL;
}

static int probe_key(walk_t *w, const char *key, size_t len, uint8_t kind) {
    if (!((w->thrt_types | w->ovl_types) & thrt_key_bit(key[0]))) return 0;
    return probe_key_h(w, key, len, value_hash(key, len), kind);
}

/* Start the read of the first bloom byte (or the home slot) of a key
 * the .thrt may hold. */
static inline void prefetch_key(const walk_t *w, char tag, uint64_t h) {
    if (!(w->thrt_types & thrt_key_bit(tag))) return;
    if (w->d->bloom != NULL)
        PREFETCH(&w->d->bloom[((uint32_t)h & w->d->bloom_mask) >> 3]);
    else
        PREFETCH(&w->d->ht[(uint32_t)h & (w->d->hdr->hash_slots - 1)]);
}

/* An address: overlay "i:" key, then the range tables. */
static int probe_ip(walk_t *w, int family, uint32_t v4, const uint8_t *v6, uint8_t kind) {
    if (family == 4)
        w->priv |= thrt_is_private_ipv4(v4);
    else
        w->priv |= thrt_is_private_ipv6(v6);
    if (!w->ovl_done && (w->ovl_types & thrt_key_bit(THRT_KEY_IP))) {
        char key[2 + IP_TEXT_MAX];
        size_t n = 2;
        key[0] = THRT_KEY_IP;
        key[1] = ':';
        if (family == 4) {
            for (int sh = 24; sh >= 0; sh -= 8) {
                unsigned b = (v4 >> sh) & 0xFF;
                if (b >= 100) key[n++] = (char)('0' + b / 100);
                if (b >= 10) key[n++] = (char)('0' + b / 10 % 10);
                key[n++] = (char)('0' + b % 10);
                if (sh > 0) key[n++] = '.';
            }
        } else {
            size_t t = thrt_ipv6_text(v6, key + 2, sizeof key - 2);
            n = t ? t + 2 : 0;
        }
        if (n > 0 && probe_overlay(w, key, n, value_hash(key, n), kind)) return 1;
    }
    if (w->m == NULL && w->d != NULL) {
        if (family == 4)
            w->m = thrt_lookup_ip_accel(w->d->v4, w->d->accel, w->d->meta, v4);
        else
            w->m = thrt_lookup_ipv6(w->d->v6, (int)w->d->hdr->ipv6_range_count, w->d->meta, (uint8_t *)v6);
        if (w->m != NULL) w->out->match_kind = kind;
    }
    return w->ovl_done && w->m != NULL;
}

/* The candidates of a host name: "h:" on the name, "d:" on the name,
 * then "d:" on each parent down to two labels. Each is hashed and its
 * bloom byte requested before any is probed, so the cache misses of a
 * walk overlap instead of following one another. CRC32C continues from
 * the tag, so a parent's key is hashed where it lies in the name. */
enum { HOST_CANDS = 2 + THRT_HOST_MAX / 2 };
typedef struct {
    uint64_t h[HOST_CANDS];
    size_t off[HOST_CANDS];
    size_t n;
} host_cands_t;

static void host_cands(const walk_t *w, const char *name, size_t hlen, host_cands_t *c) {
    uint32_t th = crc32c_platform(0xFFFFFFFFu, "h:", 2), td = crc32c_platform(0xFFFFFFFFu, "d:", 2);
    size_t off = 0, step;
    c->h[0] = (uint64_t)(crc32c_platform(th, name, hlen) ^ 0xFFFFFFFFu);
    c->h[1] = (uint64_t)(crc32c_platform(td, name, hlen) ^ 0xFFFFFFFFu);
    c->off[0] = c->off[1] = 0;
    c->n = 2;
    while (c->n < HOST_CANDS && thrt_parent_domain(name + off, hlen - off, &step)) {
        off += step;
        c->off[c->n] = off;
        c->h[c->n++] = (uint64_t)(crc32c_platform(td, name + off, hlen - off) ^ 0xFFFFFFFFu);
    }
    if (w->d != NULL) {
        prefetch_key(w, THRT_KEY_HOST, c->h[0]);
        for (size_t i = 1; i < c->n; i++) prefetch_key(w, THRT_KEY_DOMAIN, c->h[i]);
    }
}

static inline int host_wanted(const walk_t *w) {
    return ((w->thrt_types | w->ovl_types) & (thrt_key_bit(THRT_KEY_HOST) | thrt_key_bit(THRT_KEY_DOMAIN))) != 0;
}

/* Probe the candidates c of the name in buf, which holds two free bytes,
 * then the name, and is overwritten. via is ENRICH_M_VIA_* or 0. */
static int probe_host_c(walk_t *w, char *buf, size_t hlen, uint8_t via, const host_cands_t *c) {
    buf[0] = THRT_KEY_HOST;
    buf[1] = ':';
    if (probe_key_h(w, buf, hlen + 2, c->h[0], ENRICH_M_EXACT | via)) return 1;
    buf[0] = THRT_KEY_DOMAIN;
    if (probe_key_h(w, buf, hlen + 2, c->h[1], ENRICH_M_DOMAIN | via)) return 1;
    for (size_t i = 2; i < c->n; i++) {
        size_t off = c->off[i];
        buf[off] = THRT_KEY_DOMAIN;
        buf[off + 1] = ':';
        if (probe_key_h(w, buf + off, hlen - off + 2, c->h[i], ENRICH_M_PARENT | via)) return 1;
    }
    return 0;
}

static int probe_host(walk_t *w, char *buf, size_t hlen, uint8_t via) {
    host_cands_t c;
    if (!host_wanted(w)) return 0;
    host_cands(w, buf + 2, hlen, &c);
    return probe_host_c(w, buf, hlen, via, &c);
}

/* The shape of a file name ("invoice.pdf.exe") is the shape of a host.
 * A lookup that only guessed the type tries the value as an "o:" key
 * too. Apart from resolve() so its buffer is not in every lookup's
 * frame. */
static __attribute__((noinline)) void probe_other(walk_t *w, const char *v, size_t len) {
    char kbuf[KEY_CAP];
    size_t n;
    if (!((w->thrt_types | w->ovl_types) & thrt_key_bit(THRT_KEY_OTHER))) return;
    n = thrt_key_make(THRT_KEY_OTHER, v, len, 0, kbuf, sizeof kbuf, NULL, NULL);
    if (n > 0) probe_key(w, kbuf, n, ENRICH_M_EXACT);
}

/* The host inside a URL or an email key, as its own candidates. pre,
 * when not NULL, holds them already hashed. */
static int probe_host_of(walk_t *w, const char *host, size_t hlen, int host_ip, uint8_t via,
                         const host_cands_t *pre) {
    char buf[2 + THRT_HOST_MAX + 2];
    if (host_ip == 4 || host_ip == 6) {
        uint32_t v4 = 0;
        uint8_t v6[16];
        if (host_ip == 4 ? thrt_ipv4_strict(host, hlen, &v4) : thrt_ipv6_strict(host, hlen, v6))
            return probe_ip(w, host_ip, v4, v6, ENRICH_M_EXACT | via);
        return 0;
    }
    if (hlen > THRT_HOST_MAX) return 0;
    memcpy(buf + 2, host, hlen);
    if (pre != NULL) return probe_host_c(w, buf, hlen, via, pre);
    return probe_host(w, buf, hlen, via);
}

static int resolve(const enrich_snap_t *s, uint32_t opt_flags, const char *v, size_t len, int type, const query_t *q,
                   const char *key, size_t klen, enrich_result_t *out) {
    char hbuf[2 + THRT_HOST_MAX + 2];
    walk_t w;

    memset(out, 0, sizeof *out);
    out->kind = q->kind;
    out->key_type = q->ktype;
    if (q->ktype == 0) return 0;

    memset(&w, 0, sizeof w);
    w.s = s;
    w.d = s ? s->thrt : NULL;
    w.out = out;
    w.ovl_done = s == NULL || s->ovl == NULL;
    w.thrt_types = w.d != NULL ? w.d->hdr->key_types : 0;
    w.ovl_types = w.ovl_done ? 0 : s->ovl->key_types;

    switch (q->ktype) {
    case THRT_KEY_IP:
        probe_ip(&w, q->kind == ENRICH_KIND_IPV4 ? 4 : 6, q->v4, q->v6, ENRICH_M_EXACT);
        break;
    case THRT_KEY_HOST:
    case THRT_KEY_DOMAIN:
        /* A value read as a host or a domain is the same name. */
        if (klen - 2 > THRT_HOST_MAX) break;
        memcpy(hbuf + 2, key + 2, klen - 2);
        if (probe_host(&w, hbuf, klen - 2, 0) || type != 0) break;
        probe_other(&w, v, len);
        break;
    case THRT_KEY_URL: {
        host_cands_t c, *pre = NULL;
        uint64_t h = value_hash(key, klen);
        if (q->url.host_ip == 0 && q->url.host_len <= THRT_HOST_MAX && host_wanted(&w)) {
            host_cands(&w, key + q->url.host_off, q->url.host_len, &c);
            pre = &c;
        }
        if (w.d != NULL) prefetch_key(&w, THRT_KEY_URL, h);
        if ((w.thrt_types | w.ovl_types) & thrt_key_bit(THRT_KEY_URL))
            if (probe_key_h(&w, key, klen, h, ENRICH_M_EXACT)) break;
        if (q->url.host_ip == 0 && pre == NULL) break;
        probe_host_of(&w, key + q->url.host_off, q->url.host_len, q->url.host_ip, ENRICH_M_VIA_URL, pre);
        break;
    }
    case THRT_KEY_EMAIL: {
        const char *at;
        if (probe_key(&w, key, klen, ENRICH_M_EXACT)) break;
        at = memchr(key, '@', klen);
        if (at != NULL) probe_host_of(&w, at + 1, (size_t)(key + klen - at - 1), 0, ENRICH_M_VIA_EMAIL, NULL);
        break;
    }
    default:
        probe_key(&w, key, klen, ENRICH_M_EXACT);
        break;
    }

    if (w.suppressed) {
        uint8_t kt = out->key_type, ok = out->ovl_match_kind;
        memset(out, 0, sizeof *out);
        out->kind = q->kind;
        out->key_type = kt;
        out->ovl_match_kind = ok;
        out->flags = ENRICH_R_OVERLAY | ENRICH_R_SUPPRESSED;
        return 1;
    }
    if (w.priv) out->flags |= ENRICH_R_PRIVATE;

    if (w.m != NULL) {
        const thrt_metadata_t *m = w.m;
        const thrt_db_t *d = w.d;
        int skip = w.priv && (opt_flags & ENRICH_OPT_SKIP_PRIVATE);
        out->flags |= ENRICH_R_THRT;
        if (m->tags_length != 0) {
            out->tags = d->pool + m->tags_offset;
            out->tags_len = m->tags_length;
        }
        /* Labels belong to public CTI, which a skipped address drops. */
        if (m->labels_length != 0 && !skip) {
            out->labels = d->pool + m->labels_offset;
            out->labels_len = m->labels_length;
        }
        if (skip) {
            if (m->type_mask & (THRT_TYPE_CTI | THRT_TYPE_CTI_R)) out->flags |= ENRICH_R_PRIVATE_SKIP;
        } else {
            out->type_mask = m->type_mask;
            if (m->type_mask & THRT_TYPE_CTI) {
                out->flags |= ENRICH_R_MATCH;
                out->confidence = m->confidence;
                out->tlp_mask = m->tlp_mask;
                out->category_mask = m->category_mask;
                out->feed_mask = m->feed_mask & d->hdr->public_feed_mask;
            }
            if (m->type_mask & THRT_TYPE_CTI_R) {
                out->flags |= ENRICH_R_MATCH;
                out->confidence_r = m->confidence_r;
            }
        }
    }
    return has_report(out);
}

/* A value with a key, built in key (cap bytes). */
static inline int lookup_key(const enrich_snap_t *s, uint32_t opt_flags, int type, const char *value, size_t len,
                             enrich_result_t *out, char *key, size_t cap) {
    size_t klen;
    query_t q;
    int rc = classify(value, len, type, &q, key, cap, &klen);
    if (rc != ENRICH_OK) {
        memset(out, 0, sizeof *out);
        return rc;
    }
    return resolve(s, opt_flags, value, len, type, &q, key, klen, out);
}

/* Most values are short: their key fits a small buffer, and only a long
 * one pays for the frame of KEY_CAP bytes. */
#define SHORT_VALUE 256
static __attribute__((noinline)) int lookup_long(const enrich_snap_t *s, uint32_t opt_flags, int type,
                                                 const char *value, size_t len, enrich_result_t *out) {
    char key[KEY_CAP];
    return lookup_key(s, opt_flags, type, value, len, out, key, sizeof key);
}

static int lookup_typed(const enrich_snap_t *s, uint32_t opt_flags, int type, const char *value, size_t len,
                        enrich_result_t *out) {
    query_t q;
    if (out == NULL) return ENRICH_EINVAL;
    if ((type == 0 || type == THRT_KEY_IP) && classify_ip(value, len, &q))
        return resolve(s, opt_flags, value, len, type, &q, NULL, 0, out);
    if (len <= SHORT_VALUE) {
        char key[THRT_KEY_CAP(SHORT_VALUE)];
        return lookup_key(s, opt_flags, type, value, len, out, key, sizeof key);
    }
    return lookup_long(s, opt_flags, type, value, len, out);
}

int enrich_lookup(const enrich_snap_t *s, uint32_t opt_flags, const char *value, size_t len, enrich_result_t *out) {
    return lookup_typed(s, opt_flags, 0, value, len, out);
}

static inline int known_type(int type) {
    switch (type) {
    case 0:
    case ENRICH_TYPE_IP:
    case ENRICH_TYPE_HOST:
    case ENRICH_TYPE_DOMAIN:
    case ENRICH_TYPE_URL:
    case ENRICH_TYPE_DIGEST:
    case ENRICH_TYPE_EMAIL:
    case ENRICH_TYPE_OTHER:
        return 1;
    default:
        return 0;
    }
}

int enrich_lookup_as(const enrich_snap_t *s, uint32_t opt_flags, int type, const char *value, size_t len,
                     enrich_result_t *out) {
    if (known_type(type)) return lookup_typed(s, opt_flags, type, value, len, out);
    if (out) memset(out, 0, sizeof *out);
    return ENRICH_EINVAL;
}

/* resolve() for a batch value. The batch keeps only hashes, so a value
 * with a key has it built again in scratch (KEY_CAP bytes). */
static int resolve_batch(const enrich_snap_t *s, uint32_t opt_flags, const enrich_value_t *v, int type,
                         const query_t *q, char *scratch, enrich_result_t *out) {
    query_t again;
    size_t klen = 0;
    if (q->ktype == THRT_KEY_IP || q->ktype == 0)
        return resolve(s, opt_flags, v->value, v->len, type, q, NULL, 0, out);
    classify(v->value, v->len, type, &again, scratch, KEY_CAP, &klen);
    return resolve(s, opt_flags, v->value, v->len, type, &again, scratch, klen, out);
}

/* A string lookup is a chain of dependent reads: the bloom bits, the
 * home slot, the pool string, the metadata row. One value at a time
 * waits for each read in turn. The batch walks a chunk in stages so the
 * reads of every string in the chunk are in flight together. Most
 * values are misses and most misses fail the first bloom probe, so the
 * classify pass fetches only that probe's line. The pass below fetches
 * the other two probes and the home slot of each value that passes it,
 * and the next one the string and metadata row that slot names.
 * resolve() then reads from cache and gives the answer enrich_lookup()
 * gives. Every prefetched address is inside the mapping: the bounds
 * resolve() relies on are checked before the address is formed. */
static inline int batch_string(const query_t *q, int rc) {
    return rc == ENRICH_OK && q->has_hash;
}

static void batch_prefetch(const thrt_db_t *d, const enrich_value_t *v, const query_t *q, const int *qrc,
                           size_t m) {
    uint32_t slot_mask = d->hdr->hash_slots - 1, bm = d->bloom_mask;
    uint8_t want[BATCH_CHUNK];

    for (size_t i = 0; i < m; i++) {
        uint32_t h1, h2, b;
        want[i] = (uint8_t)batch_string(&q[i], qrc[i]);
        if (!want[i] || d->bloom == NULL) continue;
        h1 = (uint32_t)q[i].hash;
        b = h1 & bm;
        if (!(d->bloom[b >> 3] & (1u << (b & 7)))) {
            want[i] = 0;
            continue;
        }
        h2 = thrt_bloom_h2(h1);
        PREFETCH(&d->bloom[((h1 + h2) & bm) >> 3]);
        PREFETCH(&d->bloom[((h1 + (h2 << 1)) & bm) >> 3]);
        PREFETCH(&d->ht[h1 & slot_mask]);
    }
    for (size_t i = 0; i < m; i++) {
        const thrt_hash_entry_t *e;
        if (!want[i] || (d->bloom != NULL && !bloom_maybe(d, q[i].hash))) continue;
        e = &d->ht[(uint32_t)q[i].hash & slot_mask];
        if (e->meta_idx == 0xFFFFFFFFu || e->hash_key != q[i].hash) continue;
        if (e->string_offset < d->pool_size && v[i].len < d->pool_size - e->string_offset) {
            PREFETCH(d->pool + e->string_offset);
            PREFETCH(d->pool + e->string_offset + v[i].len);
        }
        if (e->meta_idx < d->hdr->metadata_count) PREFETCH(&d->meta[e->meta_idx]);
    }
}

/* Both batch entry points inline this, so the untyped one keeps no type
 * test: types is a constant NULL there. */
static inline __attribute__((always_inline)) size_t batch_lookup(const enrich_snap_t *s, uint32_t opt_flags,
                                                                 const enrich_value_t *v, const uint8_t *types,
                                                                 size_t n, enrich_result_t *out, int *status) {
    query_t q[BATCH_CHUNK];
    int qrc[BATCH_CHUNK];
    char kscratch[KEY_CAP];
    size_t hits = 0;
    const thrt_db_t *d = s ? s->thrt : NULL;

    if (v == NULL || out == NULL) return 0;
    for (size_t base = 0; base < n; base += BATCH_CHUNK) {
        size_t m = n - base < BATCH_CHUNK ? n - base : BATCH_CHUNK;
        for (size_t i = 0; i < m; i++) {
            size_t klen;
            int type = types ? types[base + i] : 0;
            if (!known_type(type)) {
                qrc[i] = ENRICH_EINVAL;
                q[i].has_hash = 0;
                continue;
            }
            qrc[i] = classify(v[base + i].value, v[base + i].len, type, &q[i], kscratch, KEY_CAP, &klen);
            if (d == NULL || !batch_string(&q[i], qrc[i])) continue;
            if (d->bloom != NULL)
                PREFETCH(&d->bloom[((uint32_t)q[i].hash & d->bloom_mask) >> 3]);
            else
                PREFETCH(&d->ht[(uint32_t)q[i].hash & (d->hdr->hash_slots - 1)]);
        }
        if (d != NULL) batch_prefetch(d, v + base, q, qrc, m);
        for (size_t i = 0; i < m; i++) {
            int rc = qrc[i];
            if (rc == ENRICH_OK)
                rc = resolve_batch(s, opt_flags, &v[base + i], types ? types[base + i] : 0, &q[i], kscratch,
                                   &out[base + i]);
            else
                memset(&out[base + i], 0, sizeof out[base + i]);
            if (status) status[base + i] = rc;
            if (rc == 1) hits++;
        }
    }
    return hits;
}

size_t enrich_lookup_batch(const enrich_snap_t *s, uint32_t opt_flags, const enrich_value_t *v, size_t n,
                           enrich_result_t *out, int *status) {
    return batch_lookup(s, opt_flags, v, NULL, n, out, status);
}

size_t enrich_lookup_batch_as(const enrich_snap_t *s, uint32_t opt_flags, const enrich_value_t *v,
                              const uint8_t *types, size_t n, enrich_result_t *out, int *status) {
    return batch_lookup(s, opt_flags, v, types, n, out, status);
}

void enrich_event_fold(enrich_event_t *ev, const enrich_result_t *r) {
    uint8_t c;
    if (ev == NULL || r == NULL) return;
    c = ev->confidence;
    if (r->flags & ENRICH_R_MATCH) ev->match = 1;
    if (r->flags & ENRICH_R_WHITELISTED) ev->whitelisted = 1;
    ev->type_mask |= r->type_mask | r->ovl_type_mask;
    if (r->type_mask & THRT_TYPE_CTI) {
        if (r->confidence > c) c = r->confidence;
        ev->tlp_mask |= r->tlp_mask;
        ev->category_mask |= r->category_mask;
        ev->feed_mask |= r->feed_mask;
    }
    if ((r->type_mask & THRT_TYPE_CTI_R) && r->confidence_r > c) c = r->confidence_r;
    if (r->ovl_confidence > c) c = r->ovl_confidence;
    ev->category_mask |= r->ovl_category_mask;
    ev->confidence = c;
}

int enrich_prevalence(const enrich_snap_t *s, const char *value, size_t len, enrich_prev_t *out) {
    int rc;
    if (out == NULL) return ENRICH_EINVAL;
    memset(out, 0, sizeof *out);
    rc = value_check(value, len);
    if (rc != ENRICH_OK) return rc;
    if (s == NULL || s->prev == NULL || s->prev->hdr->count_max == 0) return 0;
    out->count = prev_lookup_n(s->prev->hdr, s->prev->table, s->prev->slots, value, len, &out->edges, &out->sources);
    return 1;
}

uint32_t enrich_prev_reporting_edges(const enrich_snap_t *s) {
    return (s && s->prev && s->prev->hdr->count_max > 0) ? s->prev->hdr->reporting_edges : 0;
}

/* ------------------------------------------------------------------------
 * Names and facts.
 * ------------------------------------------------------------------------ */

const char *enrich_feed_name(const enrich_snap_t *s, unsigned idx) {
    if (s == NULL || s->thrt == NULL || idx >= s->thrt->hdr->feed_count) return NULL;
    return s->thrt->feeds[idx].name;
}

const char *enrich_category_name(uint16_t one_bit) {
    switch (one_bit) {
        case THRT_CAT_ATTACK:
            return "attack";
        case THRT_CAT_MALWARE:
            return "malware";
        case THRT_CAT_PHISHING:
            return "phishing";
        case THRT_CAT_BOTNET:
            return "botnet";
        case THRT_CAT_C2:
            return "c2";
        case THRT_CAT_EXPLOIT:
            return "exploit";
        case THRT_CAT_RANSOMWARE:
            return "ransomware";
        case THRT_CAT_SPAM:
            return "spam";
        case THRT_CAT_SCANNER:
            return "scanner";
        case THRT_CAT_TOR_EXIT:
            return "tor_exit";
        case THRT_CAT_PROXY:
            return "proxy";
        default:
            return NULL;
    }
}

const char *enrich_tlp_name(uint8_t one_bit) {
    switch (one_bit) {
        case THRT_TLP_CLEAR:
            return "clear";
        case THRT_TLP_GREEN:
            return "green";
        case THRT_TLP_AMBER:
            return "amber";
        case THRT_TLP_RED:
            return "red";
        default:
            return NULL;
    }
}

const char *enrich_tlp_strictest(uint8_t tlp_mask) {
    if (tlp_mask & THRT_TLP_RED) return "red";
    if (tlp_mask & THRT_TLP_AMBER) return "amber";
    if (tlp_mask & THRT_TLP_GREEN) return "green";
    if (tlp_mask & THRT_TLP_CLEAR) return "clear";
    return NULL;
}

void enrich_snap_info(const enrich_snap_t *s, enrich_info_t *out) {
    if (out == NULL) return;
    memset(out, 0, sizeof *out);
    if (s == NULL) return;
    out->generation = s->generation;
    if (s->thrt) {
        const thrt_header_t *h = s->thrt->hdr;
        out->components |= ENRICH_C_THRT;
        out->thrt_version = h->version;
        out->thrt_metadata = h->metadata_count;
        out->thrt_ipv4_ranges = h->ipv4_range_count;
        out->thrt_ipv6_ranges = h->ipv6_range_count;
        out->thrt_hash_slots = h->hash_slots;
        out->thrt_feeds = h->feed_count;
        out->thrt_checksum = h->checksum;
        out->thrt_mtime = s->thrt->id.mtime_s;
    }
    if (s->ovl) {
        out->components |= ENRICH_C_OVERLAY;
        out->overlay_entries = s->ovl->o->header->entry_count;
        out->overlay_tenant = s->ovl->o->header->tenant_id;
        out->overlay_built = s->ovl->o->header->timestamp;
        out->overlay_mtime = s->ovl->id.mtime_s;
    }
    if (s->prev) {
        out->components |= ENRICH_C_PREV;
        out->prev_entries = s->prev->hdr->entry_count;
        out->prev_epoch = s->prev->hdr->epoch;
        out->prev_count_max = s->prev->hdr->count_max;
        out->prev_reporting_edges = s->prev->hdr->reporting_edges;
        out->prev_mtime = s->prev->id.mtime_s;
    }
}
