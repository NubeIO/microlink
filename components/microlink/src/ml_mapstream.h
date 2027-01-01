/* Incremental splitter for the map stream: takes the length-prefixed
 * MapResponse bytes in chunks of any size and hands out one small JSON value
 * at a time (a peer, a DERP region, a filter set), so neither the whole
 * message nor its DOM is ever in memory. Values nobody reads (DNSConfig,
 * UserProfiles, ...) are skipped without buffering. */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    MAPS_ITEM,        /* json/len: one value. key = top-level field, sub = set name for PacketFilters */
    MAPS_BEGIN,       /* an array/object field of which the elements follow (key) */
    MAPS_TOO_BIG,     /* like MAPS_ITEM, but over the limit or out of memory: not delivered */
    MAPS_MSG_END,     /* end of one MapResponse */
} maps_event_t;

typedef void (*maps_cb_t)(void *ctx, maps_event_t ev, const char *key, const char *sub,
                          const char *json, size_t len);

typedef struct {
    maps_cb_t cb; void *ctx;
    size_t max_item;
    uint8_t pfx[4]; uint8_t npfx;
    uint32_t left;                 /* body bytes left in this message */
    uint8_t depth; uint32_t isobj; /* bit d = container at depth d is an object */
    bool in_str, esc, str_is_key, want_key, in_scalar, cap, over;
    uint8_t cap_depth;
    char key[3][64]; uint8_t klen;
    char *buf; size_t len, size;
} maps_t;

void maps_init(maps_t *m, size_t max_item, maps_cb_t cb, void *ctx);
void maps_reset(maps_t *m);
/* false: malformed stream (nesting/length); the connection must be dropped. */
bool maps_feed(maps_t *m, const uint8_t *data, size_t n);
