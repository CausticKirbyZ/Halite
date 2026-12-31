#ifndef IMPLANT_TRANSPORT_H
#define IMPLANT_TRANSPORT_H

#include "implant.h"

/*
 * Transport vtable: the beacon loop (main.c) is transport-agnostic — it
 * builds the wire-encoded check-in (see wire.h), hands it to the selected
 * transport, and parses the server's wire-encoded response. HTTP (the
 * default), raw TCP, DNS and DNS-over-HTTPS implement this interface;
 * transport_current() picks one
 * via the HALITE_TRANSPORT define baked in at build time (the server-side
 * payload builder sets it).
 */

/* One transport exchange's outcome. status is synthesized: 200 = the server
 * acknowledged the check-in, 0 = transport failure. body is the raw response
 * (may contain NULs; NUL-terminated for convenience, may be NULL); release
 * it with the transport's free_response. */
typedef struct {
    int   status;
    char *body;
    size_t body_len;
} transport_response;

typedef struct implant_transport {
    const char *name;
    /* One-time transport setup (the HTTP transport's WSAStartup lives
     * here); called once by the beacon loop before the first exchange.
     * May be NULL. 0 on success. */
    int    (*init)(void);
    /* One check-in exchange: send *body_len* bytes at *body* as *agent_key*,
     * fill *resp*. Returns 0 when a response came back (check resp->status),
     * -1 on transport error. */
    int    (*post)(const implant_config *cfg, const void *body,
                   size_t body_len, const char *agent_key,
                   transport_response *resp);
    void   (*free_response)(transport_response *resp);
    /* Maximum raw request body size this transport can carry in one
     * exchange, 0 = unlimited. main.c truncates result strings to fit
     * (see build_checkin_body). */
    size_t (*request_limit)(void);
} implant_transport;

/* The transport selected by HALITE_TRANSPORT ("http" default, "tcp",
 * "dns", "doh"). Never NULL. */
const implant_transport *transport_current(void);

/* One-time Winsock initialization shared by every transport (WSAStartup
 * only — no matching WSACleanup; see http.c for why). 0 on success. */
int net_wsa_init(void);

/*
 * Resolves host:port to one transport address: the inet_pton literal fast
 * path first, then getaddrinfo (the fallback http.c uses for profile
 * rotation hosts). *socktype picks the socket type the address is
 * resolved for (SOCK_STREAM / SOCK_DGRAM). *addr is a caller-owned
 * sockaddr_storage, *addrlen receives the address's real size. 0 on
 * success, -1 when neither path resolves (a hostname used to leave the
 * destination at 0.0.0.0 unchecked).
 */
int net_resolve(const char *host, int port, int socktype, void *addr,
                int *addrlen);

/* Clears a socket's inheritable flag: Winsock handles are inheritable by
 * default, so a spawned task child (CreateProcessA with handle
 * inheritance) would otherwise keep the listener/transport endpoint open
 * - or read and write through it. No-op when the slot is unresolved. */
void net_sock_no_inherit(UINT_PTR socket_handle);

/* True when every ws2_32 slot the transports call is resolved. A stripped
 * host can leave them NULL; the post functions bail out with this instead
 * of calling through a NULL slot. */
int net_ws_ok(void);

#endif /* IMPLANT_TRANSPORT_H */