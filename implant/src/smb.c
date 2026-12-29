/*
 * SMB named-pipe primitives shared by the child transport and the parent
 * pivot listener. These are byte streams, not SMB/CIFS file operations:
 * Windows carries the bytes in named-pipe/SMB transport for us. Every pipe
 * is opened with FILE_FLAG_OVERLAPPED; there are no socket timeout options
 * to rely on.
 */
#include "smb.h"

#include "pic_api.h"

#include <string.h>

#define SMB_IO_CHUNK (1024u * 1024u)
#define SMB_PIPE_BUFFER (64u * 1024u)

static int smb_ascii_equal(char a, char b)
{
    if (a >= 'A' && a <= 'Z') {
        a = (char)(a - 'A' + 'a');
    }
    if (b >= 'A' && b <= 'Z') {
        b = (char)(b - 'A' + 'a');
    }
    return a == b;
}

static int smb_word_equal(const char *s, size_t n, const char *word)
{
    size_t i = 0;
    while (i < n && word[i]) {
        if (!smb_ascii_equal(s[i], word[i])) {
            return 0;
        }
        i++;
    }
    return i == n && word[i] == '\0';
}

int smb_normalize_path(const char *input, int local_only, char *out,
                       size_t out_cap)
{
    char tmp[SMB_PIPE_PATH_MAX + 1];
    size_t n = 0;
    if (!input || !out || out_cap < SMB_PIPE_PATH_MAX) {
        return -1;
    }
    while (n < SMB_PIPE_PATH_MAX && input[n]) {
        char c = input[n];
        if ((unsigned char)c < 0x20 || c == '\x7f') {
            return -1;
        }
        tmp[n++] = c == '/' ? '\\' : c;
    }
    if (input[n]) {
        return -1; /* longer than the Windows pipe-path limit */
    }
    tmp[n] = '\0';
    if (!n) {
        return -1;
    }

    const char *name = tmp;
    int local = 1;
    if (tmp[0] == '\\' && tmp[1] == '\\') {
        const char *server = tmp + 2;
        const char *sep = server;
        while (*sep && *sep != '\\') {
            sep++;
        }
        if (sep == server || *sep != '\\') {
            return -1;
        }
        local = sep - server == 1 && server[0] == '.';
        const char *pipe = sep + 1;
        if (!smb_word_equal(pipe, 4, "pipe") || pipe[4] != '\\') {
            return -1;
        }
        name = pipe + 5;
    } else {
        /* A bare name is the local-pipe shorthand, never a host:port. */
        const char *p = tmp;
        while (*p) {
            if (*p == '\\') {
                return -1;
            }
            p++;
        }
    }
    if (!*name) {
        return -1;
    }
    const char *p = name;
    while (*p) {
        if (*p == '\\') {
            return -1; /* the pipe-name component is exactly one component */
        }
        p++;
    }

    if (local_only || local) {
        static const char prefix[] = "\\\\.\\pipe\\";
        size_t name_len = (size_t)(p - name);
        if (name_len == 0 || sizeof(prefix) - 1 + name_len >= sizeof(tmp)) {
            return -1;
        }
        /* Move the component first: for a bare name, *name* and *tmp* are
         * the same buffer and copying the prefix first would overwrite it. */
        memmove(tmp + sizeof(prefix) - 1, name, name_len);
        memcpy(tmp, prefix, sizeof(prefix) - 1);
        tmp[sizeof(prefix) - 1 + name_len] = '\0';
    }
    if (strlen(tmp) >= out_cap) {
        return -1;
    }
    memcpy(out, tmp, strlen(tmp) + 1);
    return 0;
}

static int smb_io_apis_ready(void)
{
    return api.ReadFile && api.WriteFile && api.CreateEventA &&
           api.CloseHandle && api.GetLastError && api.WaitForSingleObject &&
           api.WaitForMultipleObjects && api.CancelIoEx &&
           api.GetOverlappedResult;
}

static int smb_open_apis_ready(void)
{
    return smb_io_apis_ready() && api.CreateFileA &&
           api.SetHandleInformation && api.WaitNamedPipeA;
}

static int smb_server_apis_ready(void)
{
    return smb_io_apis_ready() && api.CreateNamedPipeA &&
           api.DisconnectNamedPipe && api.SetHandleInformation;
}

static int smb_connect_apis_ready(void)
{
    return smb_io_apis_ready() && api.ConnectNamedPipe;
}

int smb_apis_ready(void)
{
    return smb_server_apis_ready() && api.ConnectNamedPipe;
}

static DWORD smb_remaining(DWORD timeout, ULONGLONG start, int have_clock)
{
    if (timeout == INFINITE || !have_clock) {
        return timeout;
    }
    ULONGLONG elapsed = api.GetTickCount64() - start;
    if (elapsed >= timeout) {
        return 0;
    }
    return timeout - (DWORD)elapsed;
}

static void smb_drain(HANDLE pipe, OVERLAPPED *ov, HANDLE event,
                      DWORD *transferred)
{
    /* CancelIoEx does not make the OVERLAPPED storage immediately reusable.
     * Wait for the cancelled operation to finish before closing its event. */
    api.CancelIoEx(pipe, ov);
    api.GetOverlappedResult(pipe, ov, transferred, TRUE);
    api.CloseHandle(event);
}

/* Starts one overlapped read/write and waits for its event, cancellation,
 * or deadline. On cancellation the overlapped operation is drained before
 * the stack OVERLAPPED and event are released. */
static int smb_io(HANDLE pipe, int write, void *buffer, DWORD len,
                  DWORD timeout_ms, HANDLE cancel_event, DWORD *done)
{
    if (!smb_io_apis_ready() || !pipe || pipe == INVALID_HANDLE_VALUE ||
        !len || len > SMB_IO_CHUNK) {
        return -1;
    }
    HANDLE event = api.CreateEventA(NULL, TRUE, FALSE, NULL);
    if (!event) {
        return -1;
    }
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    ov.hEvent = event;

    BOOL immediate = write
        ? api.WriteFile(pipe, buffer, len, NULL, &ov)
        : api.ReadFile(pipe, buffer, len, NULL, &ov);
    DWORD transferred = 0;
    int pending = 0;
    if (!immediate) {
        DWORD err = api.GetLastError();
        if (err != ERROR_IO_PENDING) {
            api.CloseHandle(event);
            return -1;
        }
        pending = 1;
    }

    if (pending) {
        HANDLE waits[2];
        DWORD count = 1;
        waits[0] = event;
        if (cancel_event) {
            waits[1] = cancel_event;
            count = 2;
        }
        DWORD wait = cancel_event
            ? api.WaitForMultipleObjects(count, waits, FALSE, timeout_ms)
            : api.WaitForSingleObject(event, timeout_ms);
        if (wait != WAIT_OBJECT_0) {
            /* CancelIoEx is scoped to this OVERLAPPED, so other relay
             * operations on the same full-duplex pipe are unaffected. */
            smb_drain(pipe, &ov, event, &transferred);
            return -1;
        }
    }

    if (!api.GetOverlappedResult(pipe, &ov, &transferred, TRUE)) {
        smb_drain(pipe, &ov, event, &transferred);
        return -1;
    }
    api.CloseHandle(event);
    *done = transferred;
    return 0;
}

static int smb_read_write_exact(HANDLE pipe, void *buffer, size_t len,
                                DWORD timeout_ms, HANDLE cancel_event,
                                int write)
{
    if (!buffer && len) {
        return -1;
    }
    ULONGLONG start = api.GetTickCount64 ? api.GetTickCount64() : 0;
    int have_clock = start != 0;
    size_t offset = 0;
    while (offset < len) {
        DWORD remaining = smb_remaining(timeout_ms, start, have_clock);
        if (remaining == 0 && timeout_ms != INFINITE) {
            return -1;
        }
        size_t left = len - offset;
        DWORD take = left > SMB_IO_CHUNK ? SMB_IO_CHUNK : (DWORD)left;
        DWORD done = 0;
        if (smb_io(pipe, write, (char *)buffer + offset, take, remaining,
                   cancel_event, &done) != 0 || done == 0 || done > take) {
            return -1;
        }
        offset += done;
    }
    return 0;
}

int smb_read_exact(HANDLE pipe, void *out, size_t len, DWORD timeout_ms,
                   HANDLE cancel_event)
{
    return smb_read_write_exact(pipe, out, len, timeout_ms, cancel_event, 0);
}

int smb_write_all(HANDLE pipe, const void *data, size_t len, DWORD timeout_ms,
                  HANDLE cancel_event)
{
    return smb_read_write_exact(pipe, (void *)data, len, timeout_ms,
                                cancel_event, 1);
}

HANDLE smb_open_client(const char *path, DWORD timeout_ms)
{
    char normalized[SMB_PIPE_PATH_MAX + 1];
    if (smb_normalize_path(path, 0, normalized, sizeof(normalized)) != 0 ||
        !smb_open_apis_ready()) {
        return INVALID_HANDLE_VALUE;
    }
    ULONGLONG start = api.GetTickCount64 ? api.GetTickCount64() : 0;
    int have_clock = start != 0;
    for (;;) {
        DWORD remaining = smb_remaining(timeout_ms, start, have_clock);
        if (remaining == 0 && timeout_ms != INFINITE) {
            return INVALID_HANDLE_VALUE;
        }
        HANDLE h = api.CreateFileA(normalized, GENERIC_READ | GENERIC_WRITE,
                                   0, NULL, OPEN_EXISTING,
                                   FILE_FLAG_OVERLAPPED, NULL);
        if (h != INVALID_HANDLE_VALUE && h) {
            api.SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0);
            return h;
        }
        DWORD err = api.GetLastError();
        if (err != ERROR_PIPE_BUSY && err != ERROR_FILE_NOT_FOUND) {
            return INVALID_HANDLE_VALUE;
        }
        if (!api.WaitNamedPipeA(normalized, remaining)) {
            return INVALID_HANDLE_VALUE;
        }
        if (timeout_ms != INFINITE && remaining == 0) {
            return INVALID_HANDLE_VALUE;
        }
    }
}

HANDLE smb_create_server(const char *path, int allow_all)
{
    char normalized[SMB_PIPE_PATH_MAX + 1];
    if (smb_normalize_path(path, 1, normalized, sizeof(normalized)) != 0 ||
        !smb_server_apis_ready()) {
        return INVALID_HANDLE_VALUE;
    }

    SECURITY_ATTRIBUTES sa;
    memset(&sa, 0, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = FALSE;
    PSECURITY_DESCRIPTOR sd = NULL;
    if (allow_all) {
        if (!api.ConvertStringSecurityDescriptorToSecurityDescriptorA ||
            !api.LocalFree) {
            return INVALID_HANDLE_VALUE;
        }
        ULONG sd_size = 0;
        /* Everyone (WD) gets full control. This is deliberately opt-in:
         * remote/cross-user pipe access should not inherit a permissive ACL
         * accidentally. */
        if (!api.ConvertStringSecurityDescriptorToSecurityDescriptorA(
                "D:(A;;GA;;;WD)", 1, &sd, &sd_size)) {
            return INVALID_HANDLE_VALUE;
        }
        sa.lpSecurityDescriptor = sd;
    }
    HANDLE h = api.CreateNamedPipeA(
        normalized, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
        PIPE_UNLIMITED_INSTANCES, SMB_PIPE_BUFFER, SMB_PIPE_BUFFER, 0,
        allow_all ? &sa : NULL);
    if (allow_all && sd) {
        api.LocalFree(sd);
    }
    if (h != INVALID_HANDLE_VALUE && h) {
        api.SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0);
    } else {
        h = INVALID_HANDLE_VALUE;
    }
    return h;
}

int smb_connect_server(HANDLE pipe, HANDLE cancel_event, DWORD timeout_ms)
{
    if (!smb_connect_apis_ready() || !pipe || pipe == INVALID_HANDLE_VALUE) {
        return -1;
    }
    HANDLE event = api.CreateEventA(NULL, TRUE, FALSE, NULL);
    if (!event) {
        return -1;
    }
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    ov.hEvent = event;
    if (api.ConnectNamedPipe(pipe, &ov)) {
        api.CloseHandle(event);
        return 0;
    }
    DWORD err = api.GetLastError();
    if (err == ERROR_PIPE_CONNECTED) {
        api.CloseHandle(event);
        return 0;
    }
    if (err != ERROR_IO_PENDING) {
        api.CloseHandle(event);
        return -1;
    }

    HANDLE waits[2];
    waits[0] = event;
    waits[1] = cancel_event;
    DWORD wait = cancel_event
        ? api.WaitForMultipleObjects(2, waits, FALSE, timeout_ms)
        : api.WaitForSingleObject(event, timeout_ms);
    if (wait != WAIT_OBJECT_0) {
        DWORD ignored = 0;
        smb_drain(pipe, &ov, event, &ignored);
        return -1;
    }
    DWORD ignored = 0;
    if (!api.GetOverlappedResult(pipe, &ov, &ignored, TRUE)) {
        smb_drain(pipe, &ov, event, &ignored);
        return -1;
    }
    api.CloseHandle(event);
    return 0;
}

void smb_cancel_io(HANDLE pipe)
{
    if (pipe && pipe != INVALID_HANDLE_VALUE && api.CancelIoEx) {
        api.CancelIoEx(pipe, NULL);
    }
}

void smb_close_client(HANDLE pipe)
{
    if (pipe && pipe != INVALID_HANDLE_VALUE) {
        api.CloseHandle(pipe);
    }
}

void smb_close_server(HANDLE pipe)
{
    if (pipe && pipe != INVALID_HANDLE_VALUE) {
        if (api.DisconnectNamedPipe) {
            api.DisconnectNamedPipe(pipe);
        }
        api.CloseHandle(pipe);
    }
}
