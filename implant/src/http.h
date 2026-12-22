#ifndef IMPLANT_HTTP_H
#define IMPLANT_HTTP_H

#include "transport.h"

/*
 * The default transport: a minimal one-shot HTTP/1.1 client (see http.c).
 * Registered through the transport vtable; main.c only ever calls it via
 * transport_current().
 */
extern const implant_transport transport_http;

#endif /* IMPLANT_HTTP_H */