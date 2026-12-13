// What the window's Tunnels tab shows, and the bodies it sends to api/ssh and api/frp. The same
// division as gui_view.h: plain C++, tested without a window, and no judgement of its own -- the
// plugin judges every write.
//
// A stored secret is never known here, only that there is one (secretSet, tokenSet): its field
// starts empty, and empty means "keep it".
#pragma once

#include "gui_view.h"

#include <cstdint>
#include <string>
#include <vector>

namespace pf {

// How a status is coloured.
enum GuiStatusKind { kGuiGood = 0, kGuiIdle = 1, kGuiProblem = 2, kGuiPending = 3 };

// A forward, a proxy or a visitor.
struct GuiTunnelItem {
    std::string text;  // "-L  127.0.0.1:8080  →  intranet.example:80"
    std::string status;
    std::string detail;
    int kind = kGuiIdle;
};

struct GuiTunnelRow {
    std::string id;
    bool ssh = true;  // else FRP
    bool enabled = false;
    std::string name;
    std::string server;   // "me@ssh.example.com:22"; FRP without the user
    std::string address;  // "ssh.example.com:22"
    std::string egress;
    std::string status;
    std::string detail;  // why, and when the next try is
    int kind = kGuiIdle;
    std::string up;
    std::string down;
    int hostKey = 0;  // 0 nothing to ask, 1 never confirmed, 2 not the confirmed one
    std::string fingerprint;  // the server's, with hostKey != 0
    std::vector<GuiTunnelItem> items;
};

// The tunnels of api/state, SSH first. Missing or mistyped fields read as empty.
std::vector<GuiTunnelRow> BuildGuiTunnels(const json& state, uint64_t nowUnixMs, GuiLang lang);
// What is wrong with tunnels.json, if anything.
std::vector<GuiBanner> GuiTunnelBanners(const json& state, GuiLang lang);

struct GuiForwardForm {
    std::string id;  // "" = a new forward
    bool remote = false;
    std::string addr = "127.0.0.1";  // listens here, or (remote) at the server
    std::string port;
    std::string targetHost;
    std::string targetPort;
    bool lanAck = false;
};

struct GuiSshForm {
    std::string name;
    std::string host;
    std::string port = "22";
    std::string user;
    bool key = false;  // signs in with a private key, not a password
    std::string secret;
    std::string passphrase;
    bool secretSet = false;
    bool passphraseSet = false;
    std::string egress = "direct";  // a GuiChoice value
    bool enabled = true;
    std::vector<GuiForwardForm> forwards;
};
GuiSshForm GuiSshFormFrom(const json* tunnel);  // null: a new tunnel
json GuiSshFormToBody(const GuiSshForm& f);

// FrpProxyType's order, which is the order of the type lists in the window.
struct GuiProxyForm {
    std::string name;
    int type = 0;
    std::string localHost = "127.0.0.1";
    std::string localPort;
    std::string remotePort;  // tcp, udp
    std::string domains;     // http, https: separated by commas or spaces
    std::string subdomain;   // http, https
    std::string secret;      // stcp, xtcp
    bool secretSet = false;
};

struct GuiVisitorForm {
    std::string name;
    int type = 0;  // 0 stcp, 1 xtcp
    std::string serverName;
    std::string secret;
    bool secretSet = false;
    std::string addr = "127.0.0.1";
    std::string port;
    bool lanAck = false;
};

struct GuiFrpForm {
    std::string name;
    std::string frpcPath;
    std::string host;
    std::string port = "7000";
    std::string token;
    bool tokenSet = false;
    bool clearToken = false;
    bool tls = true;
    std::string egress = "direct";
    bool enabled = true;
    std::vector<GuiProxyForm> proxies;
    std::vector<GuiVisitorForm> visitors;
};
GuiFrpForm GuiFrpFormFrom(const json* tunnel);
json GuiFrpFormToBody(const GuiFrpForm& f);

}  // namespace pf
