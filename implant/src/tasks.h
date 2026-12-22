#ifndef IMPLANT_TASKS_H
#define IMPLANT_TASKS_H

#include "implant.h"

/*
 * Executes one parsed wire task record. Fills *out (caller frees with
 * task_result_free). Returns 0 on success (the result is populated regardless
 * of task outcome; status field distinguishes done/failed), -1 only on
 * internal allocation failure.
 */
int task_execute(const wire_task *task, size_t count, task_result *out);
void task_result_free(task_result *r);

/* ---- process-capture plumbing (shared with dotnet.c) ------------------
 *
 * run_captured spawns a process with stdout/stderr piped back into the
 * caller's strbufs (each capped at IMPLANT_MAX_OUTPUT, reader threads
 * append, "...[truncated]" marks a cap hit); dotnet.c's subproc mode runs
 * .NET exes through it verbatim. oem_decode converts the captured bytes
 * from the console OEM codepage to UTF-8 (cmd.exe / powershell / .NET
 * console output through a redirected pipe); pass 0 for streams that are
 * already UTF-8. */
typedef struct {
    int   exit_code;   /* -1 if never ran / killed */
    int   timed_out;
    int   spawn_error; /* GetLastError when CreateProcess failed */
} run_status;

int run_captured(const char *command_line, const char *app_name,
                 int oem_decode, strbuf *stdout_sb, strbuf *stderr_sb,
                 run_status *status);

/* Appends one properly quoted argument to a command line (Windows rules;
 * dotnet.c's subproc mode builds its CreateProcess command line with it). */
void append_quoted_arg(strbuf *cmdline, const char *arg);

/* Collects the agent's identity + process facts (hostname, username, os,
 * arch, pid, ppid, exe path, uptime) and appends the fully serialized
 * os_info wire record (tag 0x04 + u32 len + sub-TLVs) to *blob. The blob is
 * self-contained: main.c stores it and re-emits it verbatim on check-ins.
 * Returns 0 on success, -1 on allocation failure. */
int build_identity(strbuf *blob);

/* Builds the human-readable sysinfo summary into a strbuf; also appends the
 * os_info wire record to *blob when provided (may be NULL). */
int sysinfo_summary(strbuf *sb, strbuf *blob);

/* Takes ownership of the os_info record captured by the most recent sysinfo
 * dispatch (take-once: the buffer is reset). Returns an empty strbuf if no
 * sysinfo ran since the last take. Caller frees with sb_free. */
strbuf sysinfo_take_os_info(void);

/* ---- token identity plumbing (shared with token.c) --------------------
 *
 * Resolve a token's user SID to "DOMAIN\account" (token_user_name) and
 * its mandatory integrity label to the well-known name (token_integrity_
 * name). Both degrade to "-" when the APIs are missing or the lookup
 * fails; ps rows and the token vault's listings/reports use them. */
void token_user_name(HANDLE tok, char *out, size_t cap);
void token_integrity_name(HANDLE tok, char *out, size_t cap);

#endif /* IMPLANT_TASKS_H */
