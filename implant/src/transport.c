/*
 * Transport selection for the implant's check-in loop. HALITE_TRANSPORT (a
 * build-time define set by the server-side payload builder, default "http")
 * picks the implementation. All transports are always compiled in, so the
 * selection is a pointer swap — nothing else in the beacon changes.
 */
#include <winsock2.h> /* must precede windows.h (pulled in via implant.h) */

#include "pic_api.h"
#include "transport.h"
#include "http.h"
#include "tcp.h"
#include "dns.h"

#include <string.h>

const implant_transport *transport_current(void)
{
#ifndef HALITE_TRANSPORT
#define HALITE_TRANSPORT "http"
#endif
    if (strcmp(HALITE_TRANSPORT, "dns") == 0) {
        return &transport_dns;
    }
    if (strcmp(HALITE_TRANSPORT, "tcp") == 0) {
        return &transport_tcp;
    }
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