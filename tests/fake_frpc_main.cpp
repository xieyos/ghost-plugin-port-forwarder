// pf_fake_frpc.exe: plays frpc for the tests. It takes what the plugin gives the real one -- the
// command line, the environment, frpc.toml -- and answers like it: `-v`, the admin interface
// with Basic authentication, a login over the server connection, the log line and the exit
// code of a refused login (copied from a real frpc 0.72.0).
//
// What it speaks to its server is not frp but one line each way: "LOGIN <token, hex>\n", then
// "OK\n" or "BAD\n" (tests/support/fake_frps.h). The real protocol is test_real_frp's.
//
// Scripted through the environment (the plugin passes PF_FAKE_* on):
//   PF_FAKE_FRPC_VERSION        what -v prints (0.72.0); "hang": -v never answers
//   PF_FAKE_FRPC_EVENTS         a file that gets one JSON object per line
//   PF_FAKE_FRPC_EXIT_AFTER_MS  exit with code 3 that long after the first login
//   PF_FAKE_FRPC_RELOAD_FAILS   /api/reload answers 400
//   PF_FAKE_FRPC_NO_ADMIN       no admin interface: its port stays free
//   PF_FAKE_FRPC_LAUNCHER       run as a package manager's shim does: start the same program as a
//                               child, wait for it, exit with its code
//   PF_FAKE_FRPC_BIG_BODY       /api/status answers 2 MB
//   PF_FAKE_FRPC_PROBE_SOCKET   a handle value: is it a socket in this process?

#include "json_util.h"
#include "test_support.h"
#include "unique_socket.h"
#include "util_str.h"

#include <wincrypt.h>

#include <fstream>
#include <iterator>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace {

using pf::json;

std::string Env(const std::string& name) {
    const std::wstring w = pf::Utf8ToWide(name);
    const DWORD n = GetEnvironmentVariableW(w.c_str(), nullptr, 0);
    if (n == 0) return std::string();
    std::wstring v(n, L'\0');
    v.resize(GetEnvironmentVariableW(w.c_str(), v.data(), n));
    return pf::WideToUtf8(v);
}

std::mutex g_eventMu;
void Event(json e) {
    const std::string path = Env("PF_FAKE_FRPC_EVENTS");
    if (path.empty()) return;
    e["pid"] = GetCurrentProcessId();
    const std::string line = e.dump() + "\n";
    std::lock_guard<std::mutex> lock(g_eventMu);
    const HANDLE h = CreateFileW(pf::Utf8ToWide(path).c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 nullptr, OPEN_ALWAYS, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD n = 0;
    WriteFile(h, line.data(), static_cast<DWORD>(line.size()), &n, nullptr);
    CloseHandle(h);
}

[[noreturn]] void Exit(int code, const std::string& logLine) {
    if (!logLine.empty()) {
        std::ofstream log("frpc.log", std::ios::binary | std::ios::app);
        log << "2026-11-26 07:44:35.919 [W] [client/service.go:380] connect to server error: " << logLine << "\n";
    }
    Event({{"event", "exit"}, {"code", code}});
    ExitProcess(static_cast<UINT>(code));
}

// Renders {{ printf "%q" .Envs.NAME }}; any other template action is an error, as a typo would
// be for the real one.
std::string Render(const std::string& text) {
    const std::string open = "{{ printf \"%q\" .Envs.";
    std::string out;
    size_t i = 0;
    for (;;) {
        const size_t at = text.find("{{", i);
        if (at == std::string::npos) return out + text.substr(i);
        out += text.substr(i, at - i);
        const size_t end = text.find(" }}", at);
        if (text.compare(at, open.size(), open) != 0 || end == std::string::npos) Exit(4, "template error");
        std::string quoted = "\"";
        for (char c : Env(text.substr(at + open.size(), end - at - open.size()))) {
            if (c == '"' || c == '\\') quoted += '\\';
            quoted += c;
        }
        out += quoted + "\"";
        i = end + 3;
    }
}

// The subset of TOML the plugin writes: `key = value` lines and [[table]] headers.
json ParseToml(const std::string& text) {
    json doc = json::object();
    doc["proxies"] = json::array();
    doc["visitors"] = json::array();
    json* into = &doc;
    size_t start = 0;
    while (start < text.size()) {
        size_t nl = text.find('\n', start);
        if (nl == std::string::npos) nl = text.size();
        const std::string line = text.substr(start, nl - start);
        start = nl + 1;
        if (line.empty()) continue;
        if (line == "[[proxies]]" || line == "[[visitors]]") {
            json& list = doc[line.substr(2, line.size() - 4)];
            list.push_back(json::object());
            into = &list.back();
            continue;
        }
        const size_t eq = line.find(" = ");
        // Strings, numbers, booleans and arrays of strings are spelled the same in JSON.
        const json value = eq == std::string::npos ? json(json::value_t::discarded) : pf::ParseJsonNoThrow(line.substr(eq + 3));
        if (value.is_discarded()) Exit(5, "toml error");
        (*into)[line.substr(0, eq)] = value;
    }
    return doc;
}

json ReadConfig(const std::wstring& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) Exit(6, "no configuration file");
    const std::string text((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    return ParseToml(Render(text));
}

std::mutex g_mu;
json g_config;
bool g_loggedIn = false;

std::string StatusBody() {
    if (!Env("PF_FAKE_FRPC_BIG_BODY").empty()) return "{\"x\":\"" + std::string(2 * 1024 * 1024, 'x') + "\"}";
    std::lock_guard<std::mutex> lock(g_mu);
    json out = json::object();
    if (!g_loggedIn) return out.dump();
    for (const json& p : g_config["proxies"]) {
        const std::string name = p["name"].get<std::string>();
        const bool bad = name.compare(0, 3, "bad") == 0;
        out[p["type"].get<std::string>()].push_back({{"name", name},
                                                     {"type", p["type"]},
                                                     {"status", bad ? "start error" : "running"},
                                                     {"err", bad ? "port already used" : ""},
                                                     {"local_addr", ""},
                                                     {"plugin", ""},
                                                     {"remote_addr", ""}});
    }
    return out.dump();
}

std::string Base64(const std::string& s) {
    char buf[512] = {};
    DWORD n = sizeof(buf);
    CryptBinaryToStringA(reinterpret_cast<const BYTE*>(s.data()), static_cast<DWORD>(s.size()),
                         CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, buf, &n);
    return buf;
}

void ServeAdmin(const std::wstring& configPath, SOCKET listener, const std::string& auth) {
    for (;;) {
        pf::UniqueSocket c(accept(listener, nullptr, nullptr));
        if (!c) return;
        DWORD tmo = 2000;
        setsockopt(c.get(), SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tmo), sizeof(tmo));
        std::string req;
        char buf[2048];
        int n = 0;
        while (req.find("\r\n\r\n") == std::string::npos && (n = recv(c.get(), buf, sizeof(buf), 0)) > 0) {
            req.append(buf, static_cast<size_t>(n));
        }
        int status = 200;
        std::string body;
        if (req.find("\r\nAuthorization: Basic " + auth + "\r\n") == std::string::npos) {
            status = 401;
            Event({{"event", "admin_denied"}});
        } else if (req.compare(0, 16, "GET /api/status ") == 0) {
            body = StatusBody();
        } else if (req.compare(0, 16, "GET /api/reload ") == 0) {
            if (Env("PF_FAKE_FRPC_RELOAD_FAILS").empty()) {
                json next = ReadConfig(configPath);
                Event({{"event", "reload"}, {"config", next}});
                std::lock_guard<std::mutex> lock(g_mu);
                g_config = std::move(next);
            } else {
                status = 400;
            }
        } else {
            status = 404;
        }
        const std::string answer = "HTTP/1.1 " + std::to_string(status) + " X\r\nContent-Length: " +
                                   std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
        size_t off = 0;
        while (off < answer.size()) {
            n = send(c.get(), answer.data() + off, static_cast<int>(answer.size() - off), 0);
            if (n <= 0) break;
            off += static_cast<size_t>(n);
        }
        shutdown(c.get(), SD_SEND);
        while (recv(c.get(), buf, sizeof(buf), 0) > 0) {
        }
    }
}

pf::UniqueSocket Loopback(int port, bool listening) {
    pf::UniqueSocket s(WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_NO_HANDLE_INHERIT));
    sockaddr_in a = {};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(static_cast<u_short>(port));
    const auto* sa = reinterpret_cast<const sockaddr*>(&a);
    if (listening) {
        if (bind(s.get(), sa, sizeof(a)) != 0 || listen(s.get(), SOMAXCONN) != 0) return pf::UniqueSocket();
    } else if (connect(s.get(), sa, sizeof(a)) != 0) {
        return pf::UniqueSocket();
    }
    return s;
}

// What a logged-in frpc does for its visitors: bindPort, as far as it is free.
std::map<int, pf::UniqueSocket> g_visitors;
void ListenForVisitors() {
    std::lock_guard<std::mutex> lock(g_mu);
    for (const json& v : g_config["visitors"]) {
        pf::UniqueSocket& s = g_visitors[v["bindPort"].get<int>()];
        if (!s) s = Loopback(v["bindPort"].get<int>(), true);
    }
}

// One connection to the server. "OK", "BAD", or "" when it ended without an answer.
std::string Login(SOCKET s, const std::string& token) {
    static const char kHex[] = "0123456789abcdef";
    std::string line = "LOGIN ";
    for (unsigned char c : token) {
        line += kHex[c >> 4];
        line += kHex[c & 15];
    }
    line += "\n";
    if (send(s, line.data(), static_cast<int>(line.size()), 0) != static_cast<int>(line.size())) return std::string();
    std::string got;
    char c = 0;
    while (got.size() < 16 && recv(s, &c, 1, 0) == 1) {
        if (c == '\n') return got;
        got += c;
    }
    return std::string();
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    if (!Env("PF_FAKE_FRPC_LAUNCHER").empty()) {
        SetEnvironmentVariableW(L"PF_FAKE_FRPC_LAUNCHER", nullptr);
        wchar_t self[MAX_PATH] = {};
        GetModuleFileNameW(nullptr, self, MAX_PATH);
        std::wstring cmd = GetCommandLineW();
        STARTUPINFOW si = {};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi = {};
        if (!CreateProcessW(self, cmd.data(), nullptr, nullptr, TRUE, 0, nullptr, nullptr, &si, &pi)) return 9;
        WaitForSingleObject(pi.hProcess, INFINITE);
        DWORD code = 0;
        GetExitCodeProcess(pi.hProcess, &code);
        return static_cast<int>(code);
    }
    if (argc == 2 && std::wstring(argv[1]) == L"-v") {
        const std::string v = Env("PF_FAKE_FRPC_VERSION");
        if (v == "hang") Sleep(60000);
        std::printf("%s\n", v.empty() ? "0.72.0" : v.c_str());
        return 0;
    }
    if (argc != 3 || std::wstring(argv[1]) != L"-c") return 2;
    pf_test::WinsockScope ws;

    json start = {{"event", "start"}};
    start["env"] = json::array();
    wchar_t* block = GetEnvironmentStringsW();
    for (const wchar_t* p = block; p && *p; p += wcslen(p) + 1) {
        const std::string e = pf::WideToUtf8(p);
        const std::string name = e.substr(0, e.find('=', 1));
        std::string lower;
        for (char c : name) lower += static_cast<char>(c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c);
        if (lower.find("proxy") != std::string::npos || lower.rfind("ghost_", 0) == 0 || lower.rfind("pf_frp_", 0) == 0) {
            start["env"].push_back(name);
        }
    }
    FreeEnvironmentStringsW(block);
    const std::string probe = Env("PF_FAKE_FRPC_PROBE_SOCKET");
    if (!probe.empty()) {
        int type = 0;
        int len = sizeof(type);
        start["probe"] = getsockopt(static_cast<SOCKET>(std::stoull(probe)), SOL_SOCKET, SO_TYPE,
                                    reinterpret_cast<char*>(&type), &len) == 0;
    }
    const std::wstring configPath = argv[2];
    g_config = ReadConfig(configPath);
    start["config"] = g_config;
    Event(start);

    const std::string user = g_config.value("webServer.user", ""), pass = g_config.value("webServer.password", "");
    const std::string auth = Base64(user + ":" + pass);
    pf::UniqueSocket admin;
    if (Env("PF_FAKE_FRPC_NO_ADMIN").empty()) {
        admin = Loopback(g_config.value("webServer.port", 0), true);
        if (!admin) Exit(1, std::string());
        std::thread([&] { ServeAdmin(configPath, admin.get(), auth); }).detach();
    }

    bool first = true;
    for (;;) {
        pf::UniqueSocket s = Loopback(g_config.value("serverPort", 0), false);
        const std::string answer = s ? Login(s.get(), g_config.value("auth.token", "")) : std::string();
        if (first && answer == "BAD") Exit(1, "token in login doesn't match token from configuration");
        if (first && answer != "OK") Exit(1, "EOF");
        if (answer == "OK") {
            Event({{"event", "login"}});
            {
                std::lock_guard<std::mutex> lock(g_mu);
                g_loggedIn = true;
            }
            ListenForVisitors();
            const std::string after = Env("PF_FAKE_FRPC_EXIT_AFTER_MS");
            if (first && !after.empty()) {
                Sleep(static_cast<DWORD>(std::stoul(after)));
                Exit(3, std::string());
            }
            first = false;
            char buf[256];
            while (recv(s.get(), buf, sizeof(buf), 0) > 0) {
            }
        }
        Sleep(200);  // the real one backs off longer
    }
}
