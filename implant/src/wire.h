#ifndef IMPLANT_WIRE_H
#define IMPLANT_WIRE_H

/*
 * Halite binary wire protocol v1 (implant <-> server only; the REST/WS API
 * stays JSON). One frame per HTTP body / DNS query stream:
 *
 *   header (9 bytes, little-endian):
 *     magic  "HLT"      3 bytes
 *     version = 1       1 byte
 *     kind               1 byte  (1 = check-in, 2 = response)
 *     body length       u32 LE
 *   body: a stream of TLV records:
 *     tag                1 byte
 *     value length       u32 LE
 *     value              len bytes
 *
 * Nested records (os_info, task, result, upload, ack) are bare TLV streams
 * in the value — parse them with a fresh wire_reader. Unknown tags are
 * skipped by length on both sides. All integers are little-endian.
 */

#include <stddef.h>
#include <stdint.h>

/* ---- framing ---------------------------------------------------------- */

#define WIRE_MAGIC_0 'H'
#define WIRE_MAGIC_1 'L'
#define WIRE_MAGIC_2 'T'
#define WIRE_VERSION  1
#define WIRE_HEADER_LEN 9 /* magic(3) + version(1) + kind(1) + body len u32 */

enum {
    WIRE_KIND_CHECKIN  = 1,
    WIRE_KIND_RESPONSE = 2
};

/* ---- check-in body tags ------------------------------------------------ */

#define WIRE_CI_AGENT_ID   0x01 /* str: agent id (minted key rides with it) */
#define WIRE_CI_KEY        0x02 /* str: agent key */
#define WIRE_CI_PAYLOAD_ID 0x03 /* u64: baked-in payload build id (first hit) */
#define WIRE_CI_OS_INFO    0x04 /* nested os_info record, see WIRE_OS_* */
#define WIRE_CI_UPLOAD     0x10 /* nested upload record, see WIRE_UP_* */
#define WIRE_CI_RESULT     0x20 /* nested result record, see WIRE_RES_*;
                                 * repeatable (one per completed task) */
#define WIRE_CI_RELAY      0x40 /* nested relay record, see WIRE_REL_*;
                                 * repeatable (one per relayed child
                                 * check-in frame) - beacon->beacon pivot */

/* ---- response body tags ------------------------------------------------ */

#define WIRE_RS_SLEEP      0x01 /* u32: sleep seconds (server clamps) */
#define WIRE_RS_JITTER     0x02 /* u32: jitter percent */
#define WIRE_RS_AGENT_ID   0x03 /* str: issued on first check-in */
#define WIRE_RS_KEY        0x04 /* str: issued on first check-in */
#define WIRE_RS_TASK       0x10 /* nested task record, see WIRE_TK_*;
                                 * repeatable (one per dispatched task) */
#define WIRE_RS_ACK        0x20 /* nested upload ack, see WIRE_ACK_*;
                                 * repeatable */
#define WIRE_RS_ERROR      0x30 /* str: human-readable error */
#define WIRE_RS_RELAY      0x40 /* nested relay record, see WIRE_REL_*;
                                 * repeatable, pairs each CI_RELAY with the
                                 * child's complete response frame */

/* ---- relay nested sub-tags (pivot; shared by CI_RELAY / RS_RELAY) ------ */

#define WIRE_REL_ID    0x01 /* u64: relay slot id (parent-assigned) */
#define WIRE_REL_FRAME 0x02 /* raw: one COMPLETE nested Halite frame (the
                             * 9-byte header included), so either side can
                             * run its ordinary frame parser on it */

/* ---- os_info nested sub-tags (order pinned; mirrored in tasks.c) ------- */

#define WIRE_OS_HOSTNAME 0x01 /* str */
#define WIRE_OS_USERNAME 0x02 /* str */
#define WIRE_OS_NAME     0x03 /* str: compact OS description */
#define WIRE_OS_ARCH     0x04 /* str: "x64" / "x86" / "other" */
#define WIRE_OS_PID      0x05 /* u32 */
#define WIRE_OS_PPID     0x06 /* u32 */
#define WIRE_OS_EXE      0x07 /* str: full module path */
#define WIRE_OS_UPTIME   0x08 /* u64: seconds since boot */
#define WIRE_OS_INTEGRITY 0x09 /* str: token integrity level ("Untrusted"/
                                * "Low"/"Medium"/"Medium+"/"High"/"System"/
                                * "Protected"); appended last — older
                                * implants simply omit it */

/* ---- result nested sub-tags -------------------------------------------- */

#define WIRE_RES_TASK_ID 0x01 /* u64 */
#define WIRE_RES_STATUS  0x02 /* u8: WIRE_RESULT_* */
#define WIRE_RES_EXIT    0x03 /* i32; present only when exit code >= 0 */
#define WIRE_RES_STDOUT  0x04 /* str */
#define WIRE_RES_STDERR  0x05 /* str */
#define WIRE_RES_DATA    0x06 /* raw bytes (download payload) */
#define WIRE_RES_FILENAME 0x07 /* str: name for the RES_DATA payload when a
                                * BOF exfiltrated a file through the
                                * CALLBACK_FILE* shims (the download task's
                                * name comes from the task's path arg
                                * instead); older implants omit it */

#define WIRE_RESULT_DONE   1
#define WIRE_RESULT_FAILED 2

/* ---- upload nested record (check-in side) ------------------------------ */

#define WIRE_UP_TASK_ID 0x01 /* u64 */
#define WIRE_UP_OFFSET  0x02 /* u64: byte offset of this slice */
#define WIRE_UP_TOTAL   0x03 /* u64: total file size */
#define WIRE_UP_DATA    0x04 /* raw bytes: this slice */

/* ---- upload ack nested record (response side) -------------------------- */

#define WIRE_ACK_TASK_ID  0x01 /* u64 */
#define WIRE_ACK_STATUS   0x02 /* u8: WIRE_ACK_STATUS_* */
#define WIRE_ACK_RECEIVED 0x03 /* u64: bytes the server currently holds */

#define WIRE_ACK_STATUS_RECEIVED 1
#define WIRE_ACK_STATUS_COMPLETE 2

/* ---- task nested record (response side) -------------------------------- */

#define WIRE_TK_TASK_ID  0x01 /* u64 */
#define WIRE_TK_TYPE     0x02 /* u8: wire_task_type */
#define WIRE_TK_PATH     0x03 /* str: primary string (path / command) */
#define WIRE_TK_ARG      0x04 /* str, repeatable: extra arguments */
#define WIRE_TK_DATA     0x05 /* raw bytes: file content to write */
#define WIRE_TK_FLAGS    0x06 /* u32: WIRE_UPLOAD_OVERWRITE / *_JPEG bits */
#define WIRE_TK_PID      0x07 /* u32 */
#define WIRE_TK_SECONDS  0x08 /* u32 (sleep task) */
#define WIRE_TK_JITTER   0x09 /* u32 */
#define WIRE_TK_QUALITY  0x0a /* u32: screenshot quality 1-100 */

/* flags bits carried in WIRE_TK_FLAGS */
#define WIRE_UPLOAD_OVERWRITE 0x01 /* upload: clobber an existing file */
#define WIRE_UPLOAD_HIDDEN    0x02 /* upload: mark the file hidden */
#define WIRE_SCREENSHOT_JPEG  0x02 /* screenshot: JPEG (default PNG) */

/* Task type codes = 0-based index into the server's TASK_TYPES list
 * (server/src/models.cr). Must stay in sync — wire.cr mirrors this enum. */
typedef enum {
    WIRE_TASK_SYSINFO    = 0,
    WIRE_TASK_SHELL      = 1,
    WIRE_TASK_POWERSHELL = 2,
    WIRE_TASK_EXEC       = 3,
    WIRE_TASK_DIR        = 4,
    WIRE_TASK_ENUM_DIR   = 5,
    WIRE_TASK_TYPE       = 6,
    WIRE_TASK_DOWNLOAD   = 7,
    WIRE_TASK_UPLOAD     = 8,
    WIRE_TASK_PS         = 9,
    WIRE_TASK_PRIVS      = 10,
    WIRE_TASK_CD         = 11,
    WIRE_TASK_SCREENSHOT = 12,
    WIRE_TASK_SPAWN      = 13,
    WIRE_TASK_SPAWNAS    = 14,
    WIRE_TASK_SLEEP      = 15,
    WIRE_TASK_KILL       = 16,
    WIRE_TASK_INJECT     = 17, /* appended last: sleep/kill codes stay stable
                                * for older implants */
    WIRE_TASK_KILLPROC   = 18, /* appended last: force-terminate a pid
                                * (WinAPI OpenProcess + TerminateProcess) */
    WIRE_TASK_DEL        = 19, /* appended last: delete a file or empty dir
                                * (WinAPI DeleteFileA / RemoveDirectoryA) */
    WIRE_TASK_KEYLOG     = 20, /* appended last: keystroke capture
                                * (implant/src/keylog.c; action rides TK_PATH,
                                * interval reuses TK_SECONDS, the buffer cap
                                * reuses TK_QUALITY) */
    WIRE_TASK_PIVOT      = 21, /* appended last: beacon->beacon pivot relay
                                * (implant/src/pivot.c; the bind address rides
                                * TK_PATH and the port REUSES TK_PID - plain
                                * per-task-type slots, the keylog precedent) */
    WIRE_TASK_BOF        = 22, /* appended last: run a COFF object (implant/
                                * src/bof.c; the raw object rides TK_DATA and
                                * argv the repeated TK_ARG slots) */
    WIRE_TASK_DOTNET     = 23, /* appended last: run a .NET executable
                                * (implant/src/dotnet.c; the mode rides TK_PATH,
                                * the raw file TK_DATA and argv the repeated
                                * TK_ARG slots) */
    WIRE_TASK_TOKEN      = 24, /* appended last: token vault
                                * (implant/src/token.c; the subcommand rides
                                * TK_PATH, the slot/pid REUSES TK_PID and an
                                * optional label the first TK_ARG slot - the
                                * keylog/pivot precedent) */
    WIRE_TASK_COUNT      = 25
} wire_task_type;

#define WIRE_TASK_INVALID 0xff /* task->type sentinel: absent / out of range */

/* Returns the type name or NULL when out of range. */
const char *wire_task_type_name(int type);

/* ---- parsed task ------------------------------------------------------- */

typedef struct {
    const char *data; /* NUL-terminated; NULL when the field is absent */
    size_t      len;  /* strlen(data) */
} wire_str;

typedef struct {
    uint64_t  task_id;
    uint8_t   type;      /* wire_task_type; WIRE_TASK_INVALID when absent */
    wire_str  path;      /* {NULL, 0} when absent */
    wire_str *args;      /* NULL when none */
    size_t    count;     /* number of entries in args */
    void     *data;      /* raw payload; NULL when absent */
    size_t    data_len;
    uint32_t  flags;
    uint32_t  pid;
    uint32_t  seconds;
    uint32_t  jitter;
    uint32_t  quality;
} wire_task;

/* Parses one nested task record body (the value bytes of a WIRE_RS_TASK
 * TLV). Strings are copied into NUL-terminated allocations and raw data is
 * memcpy'd, so the result outlives the response buffer; release with
 * wire_task_free. Returns 0 on success, -1 on a malformed record or OOM
 * (out is zeroed on failure). */
int  wire_task_parse(const void *rec, size_t rec_len, wire_task *out);
void wire_task_free(wire_task *t);

/* Primary string ("path"/command) and the repeated WIRE_TK_ARG list.
 * count is the caller's task-count context; the fields consulted are the
 * parsed task's own. */
const char    *wire_arg_path(const wire_task *task, size_t count);
const wire_str *wire_args_list(const wire_task *task, size_t count);

/* ---- writer ------------------------------------------------------------ */

#define WIRE_MAX_DEPTH 8 /* nested-record mark stack depth */

typedef struct {
    uint8_t *buf;      /* flat growable buffer (all records, nested or not) */
    size_t   len;
    size_t   cap;
    int      depth;                     /* open nested records */
    size_t   len_field[WIRE_MAX_DEPTH]; /* buf offset of each len placeholder */
} wire_writer;

void wire_writer_init(wire_writer *w);

/* Append one flat TLV record. All return 0 on success, -1 on OOM. */
int wire_put_u8(wire_writer *w, uint8_t tag, uint8_t val);
int wire_put_u32(wire_writer *w, uint8_t tag, uint32_t val);
int wire_put_u64(wire_writer *w, uint8_t tag, uint64_t val);
int wire_put_i32(wire_writer *w, uint8_t tag, int32_t val);
int wire_put_bytes(wire_writer *w, uint8_t tag, const void *val, size_t len);
int wire_put_strn(wire_writer *w, uint8_t tag, const char *val, size_t len);
int wire_put_str(wire_writer *w, uint8_t tag, const char *val); /* strlen */
int wire_put_tlv(wire_writer *w, uint8_t tag, const void *val, size_t len);

/* Append bytes verbatim (no TLV header) — used to re-emit a stored, fully
 * serialized nested record (e.g. the pending os_info blob). */
int wire_put_raw(wire_writer *w, const void *buf, size_t len);

/* Open/close a nested record: begin writes tag + a zeroed u32 length
 * placeholder and pushes a mark; end patches the placeholder with the
 * number of bytes written since begin. Nesting up to WIRE_MAX_DEPTH. */
int wire_begin(wire_writer *w, uint8_t tag);
int wire_end(wire_writer *w);

/* Wraps a body in a 9-byte frame header; returns a NEW allocation the
 * caller frees with xfree. *out_len (may be NULL) receives the total size. */
uint8_t *wire_frame(uint8_t kind, const void *body, size_t body_len,
                    size_t *out_len);

/* ---- reader ------------------------------------------------------------ */

typedef struct {
    const uint8_t *buf;
    size_t         len;
    size_t         pos;
} wire_reader;

void wire_reader_init(wire_reader *r, const void *buf, size_t len);

/* Pulls the next record. Returns 1 (record fetched; *tag / *val / *val_len
 * point into the buffer, no copy), 0 (clean end of stream) or -1 (truncated
 * or malformed). */
int wire_next(wire_reader *r, uint8_t *tag, const void **val, size_t *val_len);

/* Strict frame validation: buf must be exactly a whole frame (header +
 * declared body length) with the right magic and version. *body / *body_len
 * point into buf. Returns 0 on success, -1 otherwise. */
int wire_frame_parse(const void *buf, size_t len, uint8_t *kind,
                     const void **body, size_t *body_len);

/* Strict-width value getters: the value length must match the integer
 * width exactly. Return 0 on success, -1 on width/pointer mismatch. */
int wire_get_u8(const void *val, size_t len, uint8_t *out);
int wire_get_u32(const void *val, size_t len, uint32_t *out);
int wire_get_u64(const void *val, size_t len, uint64_t *out);
int wire_get_i32(const void *val, size_t len, int32_t *out);

/* Copies len bytes into a fresh NUL-terminated allocation (may contain
 * embedded NULs before the terminator). NULL on OOM. */
char *wire_dup_str(const void *val, size_t len);

#endif /* IMPLANT_WIRE_H */
