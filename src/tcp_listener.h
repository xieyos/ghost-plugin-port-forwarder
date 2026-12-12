// Opening a local TCP listener, the one way the plugin does it: a TCP rule's and a -L
// forward's are the same kind of socket.
#pragma once

#include "unique_socket.h"

#include <string>

namespace pf {

// A listening TCP socket on addr:port (a strict IPv4): overlapped and not inheritable,
// SO_EXCLUSIVEADDRUSE, listen with SOMAXCONN, non-blocking. 0 and the socket in `out`; or the
// WSA error (never 0).
int OpenTcpListener(const std::string& addr, int port, UniqueSocket* out);

}  // namespace pf
