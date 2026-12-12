// The hidden way from frpc to frps: a listener on a loopback port that only frpc may use. Each
// connection it accepts is joined to a new one to the real server, opened with DialTcp over the
// tunnel's egress -- so frpc's traffic goes out exactly like everything else the plugin sends,
// and a node that is down never becomes a direct connection.
//
// Only frpc: the port is on loopback, where every process of this machine can connect, and what
// it reaches is the user's frps through the user's node. Each accepted connection is looked up
// in the TCP table (LoopbackConnectionPid); one that is not the allowed process's is closed
// before anything is dialed. AllowPid is called while frpc is still suspended, and its process
// handle is held, so the id cannot be another process's meanwhile.
//
// Threads: one accepts, one per connection dials and pumps. Both are detached and own what they
// use (as in forward_tcp.h); a node dial that no flag reaches may outlive the relay.
#pragma once

#include "rules.h"
#include "tunnel_source.h"

#include <windows.h>

#include <cstdint>
#include <memory>
#include <string>

namespace pf {

constexpr int kMaxFrpRelayLinks = 64;

struct FrpRelayOptions {
    EgressKind egress = EgressKind::Direct;
    std::string nodeId;
    std::string host;  // frps
    int port = 0;
    std::shared_ptr<TunnelSource> tunnel;  // null standalone
};

struct FrpRelayState {
    int liveLinks = 0;  // joined to frps now
    // The oldest live link that has received something from frps: a number that is the link's
    // own, never reused; 0 = there is none.
    uint64_t answeredLink = 0;
    // Why the last dial failed, "" after one that worked. A direct dial's resolve_failed and
    // connect_failed read frp_unreachable; a node's code is as it is.
    std::string lastDialError;
    uint64_t bytesUp = 0, bytesDown = 0;  // over the relay's life
    int refused = 0;                      // connections that were not the allowed process's
};

struct FrpRelayShared;  // frp_relay.cpp

class FrpRelay {
public:
    explicit FrpRelay(FrpRelayOptions o);
    ~FrpRelay();  // SignalStop
    FrpRelay(const FrpRelay&) = delete;
    FrpRelay& operator=(const FrpRelay&) = delete;

    bool Start();
    int port() const;  // 0 before Start
    // Whose connections are accepted from now on. 0, the start value: nobody's.
    void AllowPid(DWORD pid);
    FrpRelayState Get() const;

    // Ends the listener and every link. Returns at once.
    void SignalStop();
    // True when no thread is left before `deadlineTick` (GetTickCount64).
    bool WaitStopped(uint64_t deadlineTick);

private:
    std::shared_ptr<FrpRelayShared> s_;
};

}  // namespace pf
