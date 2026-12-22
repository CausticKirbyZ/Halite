#ifndef IMPLANT_DNS_H
#define IMPLANT_DNS_H

#include "transport.h"

/*
 * DNS beacon transport: check-ins ride TXT queries under a baked-in zone
 * (wire contract in docs/protocol.md, "Transports"). Registered through
 * the transport vtable; main.c only ever calls it via transport_current().
 */
extern const implant_transport transport_dns;

#endif /* IMPLANT_DNS_H */