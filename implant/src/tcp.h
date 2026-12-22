#ifndef IMPLANT_TCP_H
#define IMPLANT_TCP_H

#include "transport.h"

/*
 * Raw-TCP transport: the Halite frame sent verbatim over a plain socket, no
 * HTTP framing (wire contract in docs/protocol.md, "Transports").
 * Registered through the transport vtable; main.c only ever calls it via
 * transport_current().
 */
extern const implant_transport transport_tcp;

#endif /* IMPLANT_TCP_H */
