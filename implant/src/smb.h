#ifndef IMPLANT_SMB_H
#define IMPLANT_SMB_H

#include <windows.h>
#include <stddef.h>

/* Windows limits a complete named-pipe path to 256 characters. */
#define SMB_PIPE_PATH_MAX 256

/* Normalizes a bare name, \\.\pipe\name, or \\host\pipe\name. When
 * local_only is set, a remote UNC path is reduced to its pipe component and
 * the result is always a local \\.\pipe\name path. */
int smb_normalize_path(const char *input, int local_only, char *out,
                       size_t out_cap);

int smb_apis_ready(void);
HANDLE smb_open_client(const char *path, DWORD timeout_ms);
HANDLE smb_create_server(const char *path, int allow_all);
int smb_connect_server(HANDLE pipe, HANDLE cancel_event, DWORD timeout_ms);
int smb_read_exact(HANDLE pipe, void *out, size_t len, DWORD timeout_ms,
                   HANDLE cancel_event);
int smb_write_all(HANDLE pipe, const void *data, size_t len, DWORD timeout_ms,
                  HANDLE cancel_event);
void smb_cancel_io(HANDLE pipe);
void smb_close_client(HANDLE pipe);
void smb_close_server(HANDLE pipe);

#endif /* IMPLANT_SMB_H */
