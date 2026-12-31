/*
 * Transport selection for the implant's check-in loop. HALITE_TRANSPORT (a
 * build-time define set by the server-side payload builder, default "http")
 * picks the implementation. All transports are always compiled in, so the
 * selection is a pointer swap — nothing else in the beacon changes.
 */
#include <winsock2.h> /* must precede windows.h (pulled in via implant.h) */
#include <ws2tcpip.h>

#include "pic_api.h"
#include "transport.h"
#include "http.h"
#include "tcp.h"
#include "dns.h"
#include "doh.h"
#include "transport_smb.h"

#include <string.h>

const implant_transport *transport_current(void)
{
#ifndef HALITE_TRANSPORT
#define HALITE_TRANSPORT "http"
#endif
    if (strcmp(HALITE_TRANSPORT, "dns") == 0) {
        return &transport_dns;
    }
    if (strcmp(HALITE_TRANSPORT, "doh") == 0) {
        return &transport_doh;
    }
    if (strcmp(HALITE_TRANSPORT, "tcp") == 0) {
        return &transport_tcp;
    }
    if (strcmp(HALITE_TRANSPORT, "smb") == 0 ||
        strcmp(HALITE_TRANSPORT, "named_pipe") == 0 ||
        strcmp(HALITE_TRANSPORT, "pipe") == 0) {
        return &transport_smb;
    }
    /* Unknown values retain the historical HTTP default. SMB itself never
     * falls back here: a pipe error is returned to the beacon loop. */
    return &transport_http;
}

int net_ws_ok(void)
{
    /* The union of ws2_32 slots the three transports call. */
    return api.WSAStartup && api.WSAGetLastError && api.socket &&
           api.connect && api.send && api.recv && api.sendto &&
           api.recvfrom && api.setsockopt && api.closesocket &&
           api.inet_pton && api.htons;
}

int net_wsa_init(void)
{
    /* Winsock is initialized once per process; no matching WSACleanup — the
     * per-request teardown churned the winsock state and proved flaky on
     * some VMs' bridged NICs (see the http.c notes). */
    static int wsa_ready = 0;
    if (!wsa_ready) {
        WSADATA wsa;
        if (!net_ws_ok()) {
            return -1;
        }
        if (api.WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
            return -1;
        }
        wsa_ready = 1;
    }
    return 0;
}

int net_resolve(const char *host, int port, int socktype, void *addr,
                int *addrlen)
{
    struct sockaddr_storage out;
    memset(&out, 0, sizeof(out));

    /* IPv4-literal fast path (today's inet_pton behavior). */
    struct sockaddr_in v4;
    memset(&v4, 0, sizeof(v4));
    v4.sin_family = AF_INET;
    v4.sin_port = api.htons((unsigned short)port);
    if (api.inet_pton(AF_INET, host, &v4.sin_addr) == 1) {
        memcpy(&out, &v4, sizeof(v4));
        memcpy(addr, &out, sizeof(out));
        *addrlen = (int)sizeof(v4);
        return 0;
    }

    /* Anything else is a DNS name: getaddrinfo, first result (http.c
     * keeps its own connect-each-result variant for the same reason). */
    if (!api.getaddrinfo || !api.freeaddrinfo) {
        return -1;
    }
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = socktype;
    char portstr[8];
    {
        /* No snprintf dependency: the port is a bounded integer. */
        char tmp[8];
        int tl = 0;
        int p = port;
        do {
            tmp[tl++] = (char)('0' + p % 10);
            p /= 10;
        } while (p > 0 && tl < (int)sizeof(tmp));
        int pl = 0;
        while (tl > 0) {
            portstr[pl++] = tmp[--tl];
        }
        portstr[pl] = '\0';
    }
    struct addrinfo *res = NULL;
    if (api.getaddrinfo(host, portstr, (const void *)&hints, (void *)&res) !=
            0 ||
        !res) {
        if (res) {
            api.freeaddrinfo(res);
        }
        return -1;
    }
    int rc = -1;
    if ((int)res->ai_addrlen <= (int)sizeof(out)) {
        memcpy(&out, res->ai_addr, res->ai_addrlen);
        memcpy(addr, &out, sizeof(out));
        *addrlen = (int)res->ai_addrlen;
        rc = 0;
    }
    api.freeaddrinfo(res);
    return rc;
}

void net_sock_no_inherit(UINT_PTR s)
{
    if (api.SetHandleInformation) {
        api.SetHandleInformation((HANDLE)s, HANDLE_FLAG_INHERIT, 0);
    }
}