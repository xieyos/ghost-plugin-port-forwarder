// Integration: frpc as a child process (src/frpc_process.h), played by pf_fake_frpc.exe from a
// directory whose name has a space and CJK characters in it.

#include "fake_frps.h"
#include "frpc_config.h"
#include "frpc_process.h"
#include "test_support.h"
#include "util_str.h"

#include <cstdio>
#include <exception>
#include <filesystem>
#include <fstream>
#include <map>
#include <string>
#include <vector>

using namespace pf;

namespace {

std::wstring g_frpc;  // the copy

std::vector<std::wstring> OurEnvironment() {
    std::vector<std::wstring> out;
    wchar_t* block = GetEnvironmentStringsW();
    for (const wchar_t* p = block; p && *p; p += wcslen(p) + 1) out.push_back(p);
    FreeEnvironmentStringsW(block);
    return out;
}

std::vector<wchar_t> Env(const std::map<std::wstring, std::wstring>& add = {}) {
    return FrpcEnvironment(OurEnvironment(), add);
}

int FreePort() {
    pf_test::LoopbackListener l;
    CHECK(pf_test::ListenLoopback(&l));
    return l.port;
}

void Versions() {
    pf_test::ScopedTempDir dir;
    int v[3] = {};
    DWORD e = 0;
    CHECK_EQ(ReadFrpcVersion(g_frpc, dir.path(), Env(), 5000, nullptr, v, &e), std::string());
    CHECK(v[0] == 0 && v[1] == 72 && v[2] == 0);
    {
        pf_test::ScopedEnv old(L"PF_FAKE_FRPC_VERSION", L"0.71.0");
        CHECK_EQ(ReadFrpcVersion(g_frpc, dir.path(), Env(), 5000, nullptr, v, &e), std::string(frp_run_err::kTooOld));
    }
    {
        pf_test::ScopedEnv odd(L"PF_FAKE_FRPC_VERSION", L"usage: something");
        CHECK_EQ(ReadFrpcVersion(g_frpc, dir.path(), Env(), 5000, nullptr, v, &e), std::string(frp_run_err::kTooOld));
    }
    {
        pf_test::ScopedEnv hang(L"PF_FAKE_FRPC_VERSION", L"hang");
        const uint64_t t0 = GetTickCount64();
        CHECK_EQ(ReadFrpcVersion(g_frpc, dir.path(), Env(), 500, nullptr, v, &e), std::string(frp_run_err::kStartFailed));
        CHECK_EQ(e, static_cast<DWORD>(ERROR_TIMEOUT));
        CHECK_MSG(GetTickCount64() - t0 < 3000, "bounded by the timeout");
    }
}

void NotAProgram() {
    pf_test::ScopedTempDir dir;
    int v[3] = {};
    DWORD e = 0;
    CHECK_EQ(ReadFrpcVersion(dir.path() + L"\\frpc.exe", dir.path(), Env(), 5000, nullptr, v, &e),
             std::string(frp_run_err::kMissing));
    CHECK_EQ(ReadFrpcVersion(dir.path() + L"\\no\\frpc.exe", dir.path(), Env(), 5000, nullptr, v, &e),
             std::string(frp_run_err::kMissing));
    { std::ofstream(std::filesystem::path(dir.path() + L"\\frpc.exe")) << "not a program"; }
    CHECK_EQ(ReadFrpcVersion(dir.path() + L"\\frpc.exe", dir.path(), Env(), 5000, nullptr, v, &e),
             std::string(frp_run_err::kStartFailed));
    CHECK(e != 0);
}

// A running fake with the admin interface up, logged in to `frps`.
struct Running {
    pf_test::ScopedTempDir dir;
    pf_test::FrpcEvents events{dir.path()};
    JobProcess p;
    int adminPort = FreePort();

    std::string Start(int serverPort, const std::map<std::wstring, std::wstring>& add = {}) {
        FrpTunnel t;
        t.tokenRef = "k_0000000000000001";
        {
            std::ofstream f(std::filesystem::path(dir.path() + L"\\frpc.toml"), std::ios::binary);
            f << FrpcToml(t, serverPort, adminPort);
        }
        std::map<std::wstring, std::wstring> env = {
            {L"PF_FRP_TOKEN", L"tok"}, {L"PF_FRP_ADMIN_USER", L"u"}, {L"PF_FRP_ADMIN_PASS", L"p"}};
        env.insert(add.begin(), add.end());
        DWORD e = 0;
        const std::string code = p.Start(g_frpc, L"-c frpc.toml", dir.path(), Env(env), nullptr, &e);
        if (code.empty()) CHECK(p.Resume());
        return code;
    }
};

void RunsAndEndsWithItsObject() {
    pf_test::FakeFrps frps("tok");
    CHECK(frps.Start());
    DWORD pid = 0;
    {
        Running r;
        CHECK_EQ(r.Start(frps.port()), std::string());
        pid = r.p.pid();
        CHECK(pid != 0);
        CHECK_UNTIL(r.events.Count("login") == 1, 5000, "logged in");
        CHECK(r.p.Running());
        CHECK_EQ(r.events.Of("start").at(0).value("pid", 0), static_cast<int>(pid));
        CHECK_MSG(!pf_test::ProcessGone(pid), "alive");
    }
    CHECK_MSG(pf_test::ProcessGone(pid), "gone with the JobProcess");
}

// This process ends without running any destructor (the host kills it, it crashes): the job's
// only handle goes with it, and frpc with the job. Played by a copy of this test that starts
// frpc and is then terminated.
void EndsWithAKilledPlugin() {
    pf_test::FakeFrps frps("tok");
    CHECK(frps.Start());
    pf_test::ScopedTempDir dir;
    pf_test::FrpcEvents events(dir.path());
    wchar_t self[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    std::wstring cmd = L"\"" + std::wstring(self) + L"\" --hold \"" + g_frpc + L"\" \"" + dir.path() + L"\" " +
                       std::to_wstring(frps.port());
    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi = {};
    CHECK(CreateProcessW(self, cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi));
    if (!pi.hProcess) return;
    CHECK_UNTIL(events.Count("login") == 1, 10000, "frpc logged in");
    const std::vector<json> starts = events.Of("start");
    const DWORD pid = starts.empty() ? 0 : starts[0].value("pid", static_cast<DWORD>(0));
    CHECK(pid != 0 && !pf_test::ProcessGone(pid));
    TerminateProcess(pi.hProcess, 1);
    CHECK_UNTIL(pf_test::ProcessGone(pid), 5000, "frpc ended with the process that started it");
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

int Hold(const std::wstring& exe, const std::wstring& dir, int serverPort) {
    FrpTunnel t;
    t.tokenRef = "k_0000000000000001";
    {
        std::ofstream f(std::filesystem::path(dir + L"\\frpc.toml"), std::ios::binary);
        f << FrpcToml(t, serverPort, FreePort());
    }
    JobProcess p;
    DWORD e = 0;
    if (!p.Start(exe, L"-c frpc.toml", dir, Env({{L"PF_FRP_TOKEN", L"tok"}}), nullptr, &e).empty()) return 1;
    p.Resume();
    Sleep(60000);
    return 0;
}

void ReportsTheExitCode() {
    pf_test::FakeFrps frps("another token");
    CHECK(frps.Start());
    Running r;
    CHECK_EQ(r.Start(frps.port()), std::string());
    DWORD code = 99;
    CHECK_UNTIL(!r.p.Running(&code), 5000, "a refused login ends it");
    CHECK_EQ(code, static_cast<DWORD>(1));
}

// The socket is inheritable, as one Ghost hands over is. Neither start may pass it on: not the
// plain one, and not the one of -v, which does inherit a pipe.
void InheritsNothing() {
    const SOCKET s = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED);
    CHECK(s != INVALID_SOCKET);
    DWORD flags = 0;
    CHECK(GetHandleInformation(reinterpret_cast<HANDLE>(s), &flags) && (flags & HANDLE_FLAG_INHERIT));
    pf_test::ScopedEnv probe(L"PF_FAKE_FRPC_PROBE_SOCKET", std::to_wstring(static_cast<unsigned long long>(s)));
    pf_test::FakeFrps frps("tok");
    CHECK(frps.Start());
    {
        Running r;
        CHECK_EQ(r.Start(frps.port()), std::string());
        CHECK_UNTIL(r.events.Count("start") == 1, 5000, "started");
        CHECK_MSG(!r.events.Of("start").at(0).value("probe", true), "the socket is not the child's");
    }
    {
        // The redirected start, with the child run in full.
        pf_test::ScopedTempDir dir;
        pf_test::FrpcEvents events(dir.path());
        {
            std::ofstream f(std::filesystem::path(dir.path() + L"\\frpc.toml"), std::ios::binary);
            f << FrpcToml(FrpTunnel(), frps.port(), FreePort());
        }
        SECURITY_ATTRIBUTES inherit = {sizeof(inherit), nullptr, TRUE};
        HANDLE rd = nullptr, wr = nullptr;
        CHECK(CreatePipe(&rd, &wr, &inherit, 0));
        JobProcess p;
        DWORD e = 0;
        CHECK_EQ(p.Start(g_frpc, L"-c frpc.toml", dir.path(), Env(), wr, &e), std::string());
        CHECK(p.Resume());
        CHECK_UNTIL(events.Count("start") == 1, 5000, "started");
        CHECK_MSG(!events.Of("start").at(0).value("probe", true), "only the pipe is");
        p.Kill();
        CloseHandle(rd);
        CloseHandle(wr);
    }
    closesocket(s);
}

void Admin() {
    pf_test::FakeFrps frps("tok");
    CHECK(frps.Start());
    Running r;
    CHECK_EQ(r.Start(frps.port()), std::string());
    CHECK_UNTIL(ListenerPid(kLoopbackAddr, r.adminPort) != 0, 5000, "the admin interface is up");
    CHECK_EQ(ListenerPid(kLoopbackAddr, r.adminPort), r.p.pid());
    const AdminAnswer ok = FrpcAdminGet(r.adminPort, "/api/status", "u", "p", 1000);
    CHECK_EQ(ok.status, 200);
    CHECK_EQ(ok.body, std::string("{}"));
    CHECK_EQ(FrpcAdminGet(r.adminPort, "/api/status", "u", "wrong", 1000).status, 401);
    CHECK_EQ(FrpcAdminGet(r.adminPort, "/api/reload", "u", "p", 1000).status, 200);
    CHECK_EQ(r.events.Count("reload"), 1);
    r.p.Kill();
    CHECK_EQ(FrpcAdminGet(r.adminPort, "/api/status", "u", "p", 1000).status, 0);
    CHECK_EQ(ListenerPid(kLoopbackAddr, r.adminPort), static_cast<DWORD>(0));
}

void AdminAnswerIsBounded() {
    pf_test::ScopedEnv big(L"PF_FAKE_FRPC_BIG_BODY", L"1");
    pf_test::FakeFrps frps("tok");
    CHECK(frps.Start());
    Running r;
    CHECK_EQ(r.Start(frps.port()), std::string());
    CHECK_UNTIL(ListenerPid(kLoopbackAddr, r.adminPort) != 0, 5000, "the admin interface is up");
    const AdminAnswer a = FrpcAdminGet(r.adminPort, "/api/status", "u", "p", 1000);
    CHECK(a.status == 0 && a.body.empty());
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    setvbuf(stdout, nullptr, _IONBF, 0);
    if (argc == 5 && std::wstring(argv[1]) == L"--hold") {
        pf_test::WinsockScope ws;
        return Hold(argv[2], argv[3], std::stoi(argv[4]));
    }
    CHECK_MSG(argc == 2, "usage: test_frpc_process <pf_fake_frpc.exe>");
    if (argc != 2) return pf_test::TestExitCode();
    pf_test::WinsockScope ws;
    CHECK(ws.ok());
    pf_test::ScopedTempDir home;
    const std::wstring dir = home.path() + L"\\frp c \x6D4B\x8BD5";
    std::filesystem::create_directory(dir);
    g_frpc = dir + L"\\frpc.exe";
    std::filesystem::copy_file(argv[1], g_frpc);
    CHECK(IsFrpcPath(WideToUtf8(g_frpc)));
    const auto run = [](const char* name, void (*fn)()) {
        std::printf("== %s\n", name);
        try {
            fn();
        } catch (const std::exception& e) {
            CHECK_MSG(false, e.what());  // an event that never came: the next rows still run
        }
    };
    run("versions", Versions);
    run("not a program", NotAProgram);
    run("runs and ends with its object", RunsAndEndsWithItsObject);
    run("ends with a killed plugin", EndsWithAKilledPlugin);
    run("reports the exit code", ReportsTheExitCode);
    run("inherits nothing", InheritsNothing);
    run("admin", Admin);
    run("admin answer is bounded", AdminAnswerIsBounded);
    return pf_test::TestExitCode();
}
