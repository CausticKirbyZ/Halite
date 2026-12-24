#ifndef IMPLANT_PROFILE_H
#define IMPLANT_PROFILE_H

/*
 * Malleable profile runtime (docs/protocol.md "Malleable profiles").
 *
 * The payload builder writes $(GEN)/pic_profile.h per payload (the
 * listener's frozen profile, snapshotted onto the payload row); a plain
 * `make` has no builder, so the built-in defaults below stand in - they
 * are byte-identical to Profile.default.to_c_header() in
 * server/src/profile.cr (the default profile IS today's wire), and the
 * two are kept in step by server/spec/profile_spec.cr diffing the
 * generated default header against this block's macro values.
 *
 * Everything the transports need is a compile-time macro (PIC-safe
 * static data, no runtime parsing): verb/URIs/hosts/headers/params/
 * prepend-append, the response placement, the crypt mode+key and the
 * check-in component mapping. profile.c adds the accessors and the
 * slot-value codec (encodings, percent-encoding, tag dispatch).
 */

#include <stddef.h>
#include <stdint.h>

#include "wire.h" /* WIRE_CI_* tags (component dispatch) */

/* The generated header, when the builder produced one. */
#if defined(__has_include)
#if __has_include("pic_profile.h")
#include "pic_profile.h"
#endif
#endif

/* Built-in default == Profile.default.to_c_header() (all sections
 * absent == today's wire). Keep in step with server/src/profile.cr. */
#ifndef HALITE_PROFILE_PRESENT
#define HALITE_PROFILE_PRESENT 1

/* HTTP shaping. */
#define HALITE_PROFILE_VERB "POST"
#define HALITE_PROFILE_URI_COUNT 1
#define HALITE_PROFILE_URIS {"/api/v1/implant/checkin"}
#define HALITE_PROFILE_HOST_COUNT 0
#define HALITE_PROFILE_HOSTS {""}
#define HALITE_PROFILE_HOST_ROTATION 1
#define HALITE_PROFILE_HOST_HEADER ""
#define HALITE_PROFILE_USER_AGENT ""
#define HALITE_PROFILE_HEADER_COUNT 0
#define HALITE_PROFILE_HEADER_NAMES {""}
#define HALITE_PROFILE_HEADER_VALUES {""}
#define HALITE_PROFILE_HEADER_PROBABILITY {100}
#define HALITE_PROFILE_PARAM_COUNT 0
#define HALITE_PROFILE_PARAM_NAMES {""}
#define HALITE_PROFILE_PARAM_VALUES {""}
#define HALITE_PROFILE_PREPEND ""
#define HALITE_PROFILE_APPEND ""
#define HALITE_PROFILE_DATA_JITTER 0

/* Beacon timing. */
#define HALITE_PROFILE_CHECKIN_DELAY 0

/* Response placement: from 0 body, 1 header, 2 parameter; encoding
 * 0 raw, 1 base32, 2 base64url, 3 hex, 4 netbios, 5 netbiosu. */
#define HALITE_PROFILE_RESPONSE_FROM 0
#define HALITE_PROFILE_RESPONSE_HEADER ""
#define HALITE_PROFILE_RESPONSE_ENCODING 0

/* DNS shaping. */
#define HALITE_PROFILE_DNS_PRESENT 0
#define HALITE_PROFILE_DNS_QTYPE "TXT"
#define HALITE_PROFILE_DNS_RTYPE "same"
#define HALITE_PROFILE_DNS_ENCODING 1
#define HALITE_PROFILE_DNS_LABEL_MAX 63
#define HALITE_PROFILE_DNS_LABELS_PER_QUERY 3
#define HALITE_PROFILE_DNS_SID_CHARS 4
#define HALITE_PROFILE_DNS_PREFIX_COUNT 0
#define HALITE_PROFILE_DNS_PREFIXES {""}
#define HALITE_PROFILE_DNS_QTYPE_COUNT 0
#define HALITE_PROFILE_DNS_QTYPES {""}

/* Mutual crypt: mode 0 xor, 1 rc4, 2 aes, 3 chacha20, 4 salsa20. */
#define HALITE_PROFILE_CRYPT_PRESENT 0
#define HALITE_PROFILE_CRYPT_MODE 2
#define HALITE_PROFILE_CRYPT_KEY {0}

/* Check-in mapping (0 = absent: whole frame). */
#define HALITE_PROFILE_MAPPING_PRESENT 0
#define HALITE_PROFILE_SLOT_COUNT 0
#define HALITE_PROFILE_SLOTS {{0, "", 0, 0}, {0, "", 0, 0}, {0, "", 0, 0}, {0, "", 0, 0}, {0, "", 0, 0}}
#define HALITE_PROFILE_COMPONENT_SLOT {-1, -1, -1, -1, -1}
#endif /* HALITE_PROFILE_PRESENT */

/* ---- slot vocabulary (the generated header's encodings) ---- */

/* Slot location kinds (the SLOTS table's kind field). */
#define PROFILE_LOC_BODY   0
#define PROFILE_LOC_HEADER 1
#define PROFILE_LOC_PARAM  2
#define PROFILE_LOC_DATA   3 /* dns listeners: the one label stream */

/* Slot-value encodings. */
#define PROFILE_ENC_RAW       0
#define PROFILE_ENC_BASE32    1
#define PROFILE_ENC_BASE64URL 2
#define PROFILE_ENC_HEX       3
#define PROFILE_ENC_NETBIOS   4 /* CS-style names: hex, lower/uppercase */
#define PROFILE_ENC_NETBIOSU  5

/* One mapped slot exactly as the generated header emits it. */
typedef struct {
    int         kind;     /* PROFILE_LOC_* */
    const char *name;     /* header/parameter name ("" for body) */
    int         encoding; /* PROFILE_ENC_* */
    int         crypt;    /* 0 = plaintext, -1 = the profile's global
                           * mode, 1..5 = explicit mode index
                           * (xor..salsa20, +1 of WIRECRYPT_MODE_*) */
} profile_slot;

/* ---- accessors (profile.c) ---- */

/* True when the profile carries a check-in mapping. */
int profile_mapping_present(void);

/* The slot table and its count (empty when unmapped). */
const profile_slot *profile_slots(size_t *count);

/* Component -> slot index for the five canonical check-in components
 * (identity, os_info, results, uploads, relays); -1 when unmapped.
 * `component` is 0..4. */
int profile_component_slot(int component);

/* Maps a check-in TLV tag to its component (0..4), or -1 when the tag
 * has no component (a mapped profile drops unknown tags). */
int profile_component_of_tag(uint8_t tag);

/* Groups a complete check-in frame's TLV records by component and emits
 * the canonical concatenation (identity, os_info, results, uploads,
 * relays; records within a component in arrival order), WITHOUT the
 * 9-byte frame header - the DNS mapped-mode envelope stream (the server
 * re-wraps a fresh header at reassembly). Fresh allocation; 0 on a
 * clean walk, -1 on a malformed frame / OOM. */
int profile_canonical_stream(const uint8_t *frame, size_t frame_len,
                             uint8_t **out, size_t *out_len);

/* ---- crypt ---- */

int  profile_crypt_present(void);
/* The resolved global mode index (0..4); valid when present. */
int  profile_crypt_mode(void);
/* The 32-byte key; *out receives the pointer, the return is its length
 * (0 when crypt is absent). */
size_t profile_crypt_key(const uint8_t **out);

/* Resolves a slot's crypt field: the mode index (0..4), or -1 when the
 * slot rides plaintext. */
int profile_slot_crypt_mode(int slot_crypt);

/* ---- slot-value codec (profile.c) ---- */

/* Encodes *len* bytes per *encoding* into a fresh NUL-terminated
 * allocation; *out_len* receives the encoded length (raw copies
 * verbatim). NULL on OOM / unknown encoding. */
char *profile_encode(int encoding, const void *data, size_t len,
                     size_t *out_len);

/* Decodes a slot value of *text_len* bytes; fresh NUL-terminated
 * allocation, *out_len* set, NULL on invalid input for the encoding
 * (base32 is lenient - unknown chars decode as 'a', mirroring the
 * server; base64url and hex are strict). */
unsigned char *profile_decode(int encoding, const char *text,
                              size_t text_len, size_t *out_len);

/* Percent-encodes a query-parameter value (raw slot values and static
 * params ride the query string); fresh allocation. */
char *profile_percent_encode(const char *text);

#endif /* IMPLANT_PROFILE_H */
