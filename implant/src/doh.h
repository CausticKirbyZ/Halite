#ifndef IMPLANT_DOH_H
#define IMPLANT_DOH_H

#include "transport.h"

/*
 * DNS-over-HTTPS beacon transport (RFC 8484): the same DNS envelope
 * exchange as the UDP beacon - chunked tunnel queries under the baked-in
 * zone, profile-shaped - carried by WinHTTP POSTs to the payload's
 * HALITE_DOH_URL endpoint instead of raw UDP datagrams. Registered
 * through the transport vtable; main.c only ever calls it via
 * transport_current().
 */
extern const implant_transport transport_doh;

#endif /* IMPLANT_DOH_H */
