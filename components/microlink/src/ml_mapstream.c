#include "ml_mapstream.h"
#include <stdlib.h>
#include <string.h>

void maps_init(maps_t *m, size_t max_item, maps_cb_t cb, void *ctx) {
    memset(m, 0, sizeof(*m));
    m->max_item = max_item; m->cb = cb; m->ctx = ctx;
}

void maps_reset(maps_t *m) {
    free(m->buf);
    maps_init(m, m->max_item, m->cb, m->ctx);
}

static void put(maps_t *m, char c) {
    if (!m->cap || m->over) return;
    if (m->len + 2 > m->size) {
        size_t ns = m->size ? m->size + m->size / 2 : 512;
        if (ns > m->max_item) ns = m->max_item;
        char *nb = ns >= m->len + 2 ? realloc(m->buf, ns) : NULL;
        if (!nb) { m->over = true; free(m->buf); m->buf = NULL; m->size = m->len = 0; return; }
        m->buf = nb; m->size = ns;
    }
    m->buf[m->len++] = c;
}

static bool is(const char *a, const char *b) { return strcmp(a, b) == 0; }

static bool wanted(const maps_t *m) {
    const char *k = m->key[0];
    if (m->depth == 1) return is(k, "Node") || is(k, "Health") || is(k, "PacketFilter");
    if (m->depth == 2) return is(k, "Peers") || is(k, "PeersChanged") || is(k, "PeersChangedPatch") ||
                              is(k, "PeersRemoved") || is(k, "PacketFilters");
    return m->depth == 3 && is(k, "DERPMap") && is(m->key[1], "Regions");
}

static void emit(maps_t *m) {
    m->cap = false;
    const char *sub = m->cap_depth >= 2 ? m->key[1] : "";
    if (m->over) m->cb(m->ctx, MAPS_TOO_BIG, m->key[0], sub, NULL, 0);
    else { m->buf[m->len] = '\0'; m->cb(m->ctx, MAPS_ITEM, m->key[0], sub, m->buf, m->len); }
    m->len = 0;
}

static void value_start(maps_t *m, char c) {
    if (m->cap) return;
    if (wanted(m)) { m->cap = true; m->over = false; m->len = 0; m->cap_depth = m->depth; }
    else if (c == '[' || c == '{') {
        if (m->depth == 1) m->cb(m->ctx, MAPS_BEGIN, m->key[0], "", NULL, 0);
    }
}

static void value_end(maps_t *m) { if (m->cap && m->depth == m->cap_depth) emit(m); }

static bool step(maps_t *m, char c) {
    if (m->in_str) {
        put(m, c);
        if (m->esc) m->esc = false;
        else if (c == '\\') m->esc = true;
        else if (c == '"') {
            m->in_str = false;
            if (!m->str_is_key) value_end(m);
            return true;
        }
        if (m->str_is_key && !m->cap && m->depth >= 1 && m->depth <= 3 && m->klen < 63) {
            m->key[m->depth - 1][m->klen++] = c;
            m->key[m->depth - 1][m->klen] = '\0';
        }
        return true;
    }
    if (c == ' ' || c == '\n' || c == '\r' || c == '\t') return true;
    if (m->in_scalar && (c == ',' || c == '}' || c == ']')) { m->in_scalar = false; value_end(m); }
    switch (c) {
    case '"':
        m->in_str = true; m->str_is_key = m->want_key;
        if (m->str_is_key) {
            m->klen = 0;
            if (!m->cap && m->depth >= 1 && m->depth <= 3) m->key[m->depth - 1][0] = '\0';
        } else value_start(m, c);
        put(m, c);
        return true;
    case '{': case '[':
        value_start(m, c);
        put(m, c);
        if (++m->depth > 31) return false;
        if (c == '{') m->isobj |= 1u << m->depth; else m->isobj &= ~(1u << m->depth);
        m->want_key = c == '{';
        if (!m->cap && m->depth <= 3) m->key[m->depth - 1][0] = '\0';
        return true;
    case '}': case ']':
        if (m->depth == 0) return false;
        put(m, c);
        m->depth--; m->want_key = false;
        value_end(m);
        return true;
    case ':': put(m, c); m->want_key = false; return true;
    case ',': put(m, c); m->want_key = (m->isobj >> m->depth) & 1; return true;
    default:
        if (!m->in_scalar) { m->in_scalar = true; value_start(m, c); }
        put(m, c);
        return true;
    }
}

bool maps_feed(maps_t *m, const uint8_t *d, size_t n) {
    while (n) {
        if (m->npfx < 4) {
            m->pfx[m->npfx++] = *d++; n--;
            if (m->npfx == 4) {
                m->left = m->pfx[0] | m->pfx[1] << 8 | m->pfx[2] << 16 | (uint32_t)m->pfx[3] << 24;
                if (m->left == 0) m->npfx = 0;
                else if (m->left > 64u << 20) return false;
            }
            continue;
        }
        if (!step(m, (char)*d++)) return false;
        n--;
        if (--m->left == 0) {
            if (m->depth || m->in_str) return false;
            m->cb(m->ctx, MAPS_MSG_END, "", "", NULL, 0);
            maps_reset(m);
        }
    }
    return true;
}
