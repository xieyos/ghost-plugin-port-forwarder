// Moving bytes between two connected TCP sockets: a rule's client and its remote, or frpc's
// connection to the hidden relay and the one to frps (frp_relay.h).
//
// Both sockets are made non-blocking; select() in slices of kPollSliceMs (the stop flag is
// checked after every slice), one 64 KB buffer per direction. Half-close is forwarded: when
// one side ends its sending (EOF) and everything it sent has been delivered, the other side
// gets shutdown(SD_SEND); the pump ends only when both directions have ended that way, on a
// stop, or on an error. shutdown(SD_SEND) is only ever the answer to a real EOF. On an error
// of one side (a reset, a failed send), what is buffered for the other (healthy) side is
// first handed to it, best effort within one slice (detail::FlushBuffered), and the healthy
// side's close is then made ABORTIVE (SO_LINGER {1, 0}): it sees a reset, not an EOF that
// would claim the stream was complete. Best effort means exactly that -- an abortive close
// discards whatever the healthy side's kernel had not yet transmitted.
//
// The sockets stay the caller's: closing them is what ends the connections.
#pragma once

#include <winsock2.h>
#include <windows.h>

#include <atomic>
#include <cstddef>
#include <cstdint>

namespace pf {

constexpr size_t kPumpBufferBytes = 64 * 1024;

// Until both directions ended, an error, or `stop`. Each counter receives the bytes delivered
// in its direction. False, having moved nothing, when a socket could not be made non-blocking.
bool PumpSockets(SOCKET a, SOCKET b, const std::atomic<bool>& stop, std::atomic<uint64_t>* aToB,
                 std::atomic<uint64_t>* bToA);

namespace detail {
// Sends data[0, len) to `dst` (non-blocking) within `budgetMs` or until `*stop`. `sent`
// receives the bytes handed to the kernel. True when all of it was. Never shuts anything
// down: the caller decides how the connection ends.
bool FlushBuffered(SOCKET dst, const char* data, size_t len, DWORD budgetMs, const std::atomic<bool>* stop,
                   size_t* sent);
}  // namespace detail

}  // namespace pf
