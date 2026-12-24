#include "profile.h"

#include "pic_alloc.h"

#include <string.h>

/*
 * Profile runtime support (see profile.h): static storage for the
 * generated header's tables, the component/tag dispatch and the
 * slot-value codec. Windows-free apart from the allocator, so the
 * native KAT rig (tools/profiletest.c) builds it with the host cc.
 */

/* The generated header's tables, given static storage. The macros are
 * always defined (profile.h falls back to the built-in defaults), so
 * these initialize even without a builder-produced header. */
static const profile_slot g_profile_slots[] = HALITE_PROFILE_SLOTS;
static const int g_profile_component_slot[] = HALITE_PROFILE_COMPONENT_SLOT;
static const uint8_t g_profile_crypt_key[] = HALITE_PROFILE_CRYPT_KEY;

int profile_mapping_present(void)
{
    return HALITE_PROFILE_MAPPING_PRESENT;
}

const profile_slot *profile_slots(size_t *count)
{
    if (count) {
        *count = HALITE_PROFILE_SLOT_COUNT;
    }
    return g_profile_slots;
}

int profile_component_slot(int component)
{
    if (component < 0 || component > 4) {
        return -1;
    }
    return g_profile_component_slot[component];
}

/* The five canonical check-in components, in pack order (identity,
 * os_info, results, uploads, relays) - the order a shared slot packs
 * them in, pinned by the server's mapped_slot_order. */
int profile_component_of_tag(uint8_t tag)
{
    switch (tag) {
    case WIRE_CI_AGENT_ID:
    case WIRE_CI_KEY:
    case WIRE_CI_PAYLOAD_ID:
        return 0; /* identity */
    case WIRE_CI_OS_INFO:
        return 1;
    case WIRE_CI_RESULT:
        return 2;
    case WIRE_CI_UPLOAD:
        return 3;
    case WIRE_CI_RELAY:
        return 4;
    default:
        return -1; /* a mapped profile drops unknown tags */
    }
}

int profile_crypt_present(void)
{
    return HALITE_PROFILE_CRYPT_PRESENT;
}

int profile_crypt_mode(void)
{
    return HALITE_PROFILE_CRYPT_MODE;
}

size_t profile_crypt_key(const uint8_t **out)
{
    if (out) {
        *out = g_profile_crypt_key;
    }
    return HALITE_PROFILE_CRYPT_PRESENT ? 32 : 0;
}

int profile_slot_crypt_mode(int slot_crypt)
{
    if (slot_crypt == 0) {
        return -1; /* plaintext */
    }
    if (slot_crypt == -1) {
        return HALITE_PROFILE_CRYPT_MODE; /* the global mode */
    }
    return slot_crypt - 1; /* 1..5 -> the 0..4 mode indices */
}

/* ---- slot-value codec ---- */

/* base32 mirrors dns.c's codec and profile.cr's (RFC 4648, lowercase,
 * unpadded, same alphabet); the decode is lenient exactly like the
 * server's (unknown chars decode as 'a', trailing partial group
 * dropped - the TLV walk catches anything glossed over). */
static const char B32_ALPHABET[] = "abcdefghijklmnopqrstuvwxyz234567";

static size_t b32_encode(const unsigned char *src, size_t len, char *dst)
{
    size_t o = 0;
    unsigned int bitbuf = 0;
    int bitcount = 0;
    for (size_t i = 0; i < len; i++) {
        bitbuf = (bitbuf << 8) | src[i];
        bitcount += 8;
        while (bitcount >= 5) {
            dst[o++] = B32_ALPHABET[(bitbuf >> (bitcount - 5)) & 0x1F];
            bitcount -= 5;
        }
    }
    if (bitcount > 0) {
        dst[o++] = B32_ALPHABET[(bitbuf << (5 - bitcount)) & 0x1F];
    }
    dst[o] = '\0';
    return o;
}

static int b32_val(char c)
{
    if (c >= 'a' && c <= 'z') {
        return c - 'a';
    }
    if (c >= 'A' && c <= 'Z') {
        return c - 'A';
    }
    if (c >= '2' && c <= '7') {
        return c - '2' + 26;
    }
    return 0; /* lenient, like the server: unknown chars decode as 'a' */
}

static size_t b32_decode(const char *src, size_t chars, unsigned char *dst)
{
    size_t o = 0;
    unsigned int bitbuf = 0;
    int bitcount = 0;
    for (size_t i = 0; i < chars; i++) {
        bitbuf = (bitbuf << 5) | (unsigned)b32_val(src[i]);
        bitcount += 5;
        if (bitcount >= 8) {
            dst[o++] = (unsigned char)((bitbuf >> (bitcount - 8)) & 0xFF);
            bitcount -= 8;
        }
    }
    return o;
}

/* Standard-alphabet base64 (self-contained: util.c's b64_encode pulls
 * in windows.h through implant.h). Encode appends NUL-free text. */
static const char B64_ALPHABET[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static size_t b64_encode(const unsigned char *src, size_t len, char *dst)
{
    size_t o = 0;
    size_t i = 0;
    while (i + 3 <= len) {
        uint32_t v = ((uint32_t)src[i] << 16) | ((uint32_t)src[i + 1] << 8) |
                     src[i + 2];
        dst[o++] = B64_ALPHABET[(v >> 18) & 0x3F];
        dst[o++] = B64_ALPHABET[(v >> 12) & 0x3F];
        dst[o++] = B64_ALPHABET[(v >> 6) & 0x3F];
        dst[o++] = B64_ALPHABET[v & 0x3F];
        i += 3;
    }
    size_t rem = len - i;
    if (rem == 1) {
        uint32_t v = (uint32_t)src[i] << 16;
        dst[o++] = B64_ALPHABET[(v >> 18) & 0x3F];
        dst[o++] = B64_ALPHABET[(v >> 12) & 0x3F];
        dst[o++] = '=';
        dst[o++] = '=';
    } else if (rem == 2) {
        uint32_t v = ((uint32_t)src[i] << 16) | ((uint32_t)src[i + 1] << 8);
        dst[o++] = B64_ALPHABET[(v >> 18) & 0x3F];
        dst[o++] = B64_ALPHABET[(v >> 12) & 0x3F];
        dst[o++] = B64_ALPHABET[(v >> 6) & 0x3F];
        dst[o++] = '=';
    }
    dst[o] = '\0';
    return o;
}

static int b64_val(char c)
{
    const char *p = strchr(B64_ALPHABET, c);
    /* '-'/'_' are not in the standard alphabet; the caller maps them
     * before decoding. NUL must not match the terminator. */
    if (!p || c == '\0') {
        return -1;
    }
    return (int)(p - B64_ALPHABET);
}

char *profile_encode(int encoding, const void *data, size_t len,
                     size_t *out_len)
{
    const unsigned char *src = (const unsigned char *)data;
    char *out;

    switch (encoding) {
    case PROFILE_ENC_RAW:
        out = (char *)xmalloc(len + 1);
        if (!out) {
            return NULL;
        }
        if (len) {
            memcpy(out, src, len);
        }
        out[len] = '\0';
        if (out_len) {
            *out_len = len;
        }
        return out;

    case PROFILE_ENC_BASE32: {
        /* ceil(len*8/5) chars + slack + NUL (the dns.c capacity rule). */
        size_t cap = len * 8 / 5 + 16;
        out = (char *)xmalloc(cap);
        if (!out) {
            return NULL;
        }
        size_t o = b32_encode(src, len, out);
        if (out_len) {
            *out_len = o;
        }
        return out;
    }

    case PROFILE_ENC_BASE64URL: {
        /* Standard base64, then '-'/'_' for '+'/'/' and the padding
         * stripped (unpadded URL-safe, like the server's encoder). */
        char *b64 = (char *)xmalloc(len / 3 * 4 + 5);
        if (!b64) {
            return NULL;
        }
        size_t n = b64_encode(src, len, b64);
        out = (char *)xmalloc(n + 1);
        if (!out) {
            xfree(b64);
            return NULL;
        }
        size_t o = 0;
        for (size_t i = 0; i < n; i++) {
            char c = b64[i];
            if (c == '=') {
                break; /* padding ends the value */
            }
            if (c == '+') {
                c = '-';
            } else if (c == '/') {
                c = '_';
            }
            out[o++] = c;
        }
        out[o] = '\0';
        xfree(b64);
        if (out_len) {
            *out_len = o;
        }
        return out;
    }

    case PROFILE_ENC_HEX:
    case PROFILE_ENC_NETBIOS:
    case PROFILE_ENC_NETBIOSU: {
        /* CS-style names: netbios = lowercase hex, netbiosu = uppercase
         * (the decoder accepts either case for all three). */
        static const char HEX_L[] = "0123456789abcdef";
        static const char HEX_U[] = "0123456789ABCDEF";
        const char *tbl = encoding == PROFILE_ENC_NETBIOSU ? HEX_U : HEX_L;
        out = (char *)xmalloc(len * 2 + 1);
        if (!out) {
            return NULL;
        }
        for (size_t i = 0; i < len; i++) {
            out[2 * i] = tbl[src[i] >> 4];
            out[2 * i + 1] = tbl[src[i] & 0xF];
        }
        out[len * 2] = '\0';
        if (out_len) {
            *out_len = len * 2;
        }
        return out;
    }

    default:
        return NULL;
    }
}

static int hex_val(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

unsigned char *profile_decode(int encoding, const char *text,
                              size_t text_len, size_t *out_len)
{
    unsigned char *out;

    switch (encoding) {
    case PROFILE_ENC_RAW:
        out = (unsigned char *)xmalloc(text_len + 1);
        if (!out) {
            return NULL;
        }
        if (text_len) {
            memcpy(out, text, text_len);
        }
        out[text_len] = '\0';
        if (out_len) {
            *out_len = text_len;
        }
        return out;

    case PROFILE_ENC_BASE32:
        /* Lenient: floor(chars*5/8) bytes out, never more. */
        out = (unsigned char *)xmalloc(text_len + 1);
        if (!out) {
            return NULL;
        }
        size_t o = b32_decode(text, text_len, out);
        out[o] = '\0';
        if (out_len) {
            *out_len = o;
        }
        return out;

    case PROFILE_ENC_BASE64URL: {
        /* Strict: map '-'/'_' back, stop at the first '=' (padding is
         * optional on the wire), reject any other non-alphabet char and
         * a trailing single char (12 bits - not a byte boundary). */
        size_t chars = text_len;
        while (chars && text[chars - 1] == '=') {
            chars--;
        }
        if (chars % 4 == 1) {
            return NULL;
        }
        out = (unsigned char *)xmalloc(chars / 4 * 3 + 3 + 1);
        if (!out) {
            return NULL;
        }
        size_t o = 0;
        size_t i = 0;
        /* Unsigned so the accumulator's overflow wraps (defined); only
         * the low `bits` bits are ever consumed. */
        unsigned int acc = 0;
        int bits = 0;
        while (i < chars) {
            char c = text[i];
            if (c == '-') {
                c = '+';
            } else if (c == '_') {
                c = '/';
            }
            int v = b64_val(c);
            if (v < 0) {
                xfree(out);
                return NULL;
            }
            acc = (acc << 6) | (unsigned)v;
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                out[o++] = (unsigned char)((acc >> bits) & 0xFF);
                acc &= (1u << bits) - 1u; /* keep the unconsumed bits */
            }
            i++;
        }
        out[o] = '\0';
        if (out_len) {
            *out_len = o;
        }
        return out;
    }

    case PROFILE_ENC_HEX:
    case PROFILE_ENC_NETBIOS:
    case PROFILE_ENC_NETBIOSU:
        /* All three decode case-insensitively (hex_val covers 0-9a-fA-F);
         * strict about length and alphabet. */
        if (text_len % 2 != 0) {
            return NULL;
        }
        out = (unsigned char *)xmalloc(text_len / 2 + 1);
        if (!out) {
            return NULL;
        }
        for (size_t i = 0; i < text_len; i += 2) {
            int hi = hex_val(text[i]);
            int lo = hex_val(text[i + 1]);
            if (hi < 0 || lo < 0) {
                xfree(out);
                return NULL;
            }
            out[i / 2] = (unsigned char)((hi << 4) | lo);
        }
        out[text_len / 2] = '\0';
        if (out_len) {
            *out_len = text_len / 2;
        }
        return out;

    default:
        return NULL;
    }
}

char *profile_percent_encode(const char *text)
{
    size_t len = strlen(text);
    static const char HEX[] = "0123456789ABCDEF";
    char *out = (char *)xmalloc(len * 3 + 1);
    if (!out) {
        return NULL;
    }
    size_t o = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)text[i];
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' ||
            c == '~') {
            out[o++] = (char)c;
        } else {
            out[o++] = '%';
            out[o++] = HEX[c >> 4];
            out[o++] = HEX[c & 0xF];
        }
    }
    out[o] = '\0';
    return out;
}

int profile_canonical_stream(const uint8_t *frame, size_t frame_len,
                             uint8_t **out, size_t *out_len)
{
    if (frame_len < WIRE_HEADER_LEN) {
        return -1;
    }
    uint8_t kind;
    const void *stream;
    size_t stream_len;
    if (wire_frame_parse(frame, frame_len, &kind, &stream, &stream_len) != 0) {
        return -1;
    }
    if (kind != WIRE_KIND_CHECKIN) {
        return -1;
    }

    /* Two-phase grouping: pass 1 sizes each component's run, then one
     * pass per component (in canonical order) emits its records with
     * arrival order preserved. Unknown tags have no component and are
     * dropped (a mapped profile has no slot for them - mirrors the
     * server's split_components). The stream is at most the request cap
     * (8 KiB), so the extra passes are free. */
    size_t comp_len[5] = {0, 0, 0, 0, 0};
    wire_reader r;
    wire_reader_init(&r, stream, stream_len);
    for (;;) {
        uint8_t tag;
        const void *val;
        size_t val_len;
        int st = wire_next(&r, &tag, &val, &val_len);
        if (st == 0) {
            break; /* clean end of stream */
        }
        if (st < 0) {
            return -1;
        }
        int comp = profile_component_of_tag(tag);
        if (comp >= 0) {
            comp_len[comp] += 5 + val_len; /* tag + u32 LE length + value */
        }
    }
    size_t total = 0;
    for (int i = 0; i < 5; i++) {
        total += comp_len[i];
    }
    uint8_t *buf = (uint8_t *)xmalloc(total + 1);
    if (!buf) {
        return -1;
    }
    size_t pos = 0;
    for (int comp = 0; comp < 5; comp++) {
        wire_reader_init(&r, stream, stream_len);
        for (;;) {
            uint8_t tag;
            const void *val;
            size_t val_len;
            int st = wire_next(&r, &tag, &val, &val_len);
            if (st == 0) {
                break;
            }
            if (st < 0) {
                xfree(buf);
                return -1;
            }
            if (profile_component_of_tag(tag) != comp) {
                continue;
            }
            /* Re-emit the record verbatim: tag + u32 LE length + value. */
            buf[pos++] = tag;
            buf[pos++] = (uint8_t)(val_len & 0xFF);
            buf[pos++] = (uint8_t)((val_len >> 8) & 0xFF);
            buf[pos++] = (uint8_t)((val_len >> 16) & 0xFF);
            buf[pos++] = (uint8_t)((val_len >> 24) & 0xFF);
            memcpy(buf + pos, val, val_len);
            pos += val_len;
        }
    }
    buf[total] = '\0';
    *out = buf;
    *out_len = total;
    return 0;
}
