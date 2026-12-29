#ifndef IMPLANT_TRANSPORT_SMB_H
#define IMPLANT_TRANSPORT_SMB_H

#include "transport.h"

/* Named-pipe child transport. The pipe path is cfg->host (or the baked
 * HALITE_PIPE/HALITE_PIPE_PATH alias); no HTTP or socket setup is involved. */
extern const implant_transport transport_smb;

#endif /* IMPLANT_TRANSPORT_SMB_H */
