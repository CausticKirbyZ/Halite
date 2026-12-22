#ifndef IMPLANT_DOTNET_H
#define IMPLANT_DOTNET_H

/*
 * .NET executable execution (wire task 23 "dotnet"; see
 * docs/protocol.md "Dotnet"). Two modes, always explicit (the server
 * pins one at task creation):
 *
 *   inline  - hosts the .NET Framework 4.x CLR in the implant process
 *             (mscoree: CorBindToRuntimeEx -> ICorRuntimeHost) and runs
 *             the assembly ENTIRELY from memory in pure C - no helper
 *             assembly, no C# anywhere, nothing ever written to disk:
 *             a FRESH AppDomain per task Load_3(byte[])-loads the target
 *             image and Invoke_3-runs its entry point (typed COM vtable
 *             calls, adapted Main()/Main(string)/Main(string[]), void or
 *             int), then UnloadDomains it. Console output is captured
 *             through process-lifetime pipes bound with SetStdHandle
 *             before the first run (Console caches that binding on
 *             first use). The runtime is loaded once per process and
 *             REUSED by later inline tasks (the Framework CLR is not
 *             unloadable outside process exit). The blob must be a
 *             managed PE (COM descriptor directory present); modern .NET
 *             and native exes belong in subproc.
 *
 *   subproc - writes the blob to %TEMP% and spawns it as a normal
 *             process (run_captured), so any launchable executable
 *             works: .NET Framework exes, single-file .NET exes, even
 *             native ones. CreateProcess takes a path, so this is the
 *             one mode that materializes the file (deleted afterwards).
 */

#include <stddef.h>

struct strbuf;

/*
 * Runs one .NET executable. inline_mode selects the executor (1 = inline
 * hosting, 0 = spawned process). The program's captured stdout/stderr
 * land in the caller sb_init'd strbufs (each capped at IMPLANT_MAX_OUTPUT
 * like every other task stream), *exit_out receives the program's exit
 * code (-1 when it was killed on timeout). Returns 0 on success; on
 * failure returns -1 and NUL-terminates a descriptive message into err
 * (errlen bytes) - partial output may remain in the strbufs.
 */
int dotnet_run(int inline_mode, const void *file, size_t file_len,
               int argc, char **argv, struct strbuf *stdout_sb,
               struct strbuf *stderr_sb, int *exit_out, char *err,
               size_t errlen);

#endif /* IMPLANT_DOTNET_H */
