#include "frpc_process.h"

#include "frpc_config.h"
#include "util_str.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <wincrypt.h>
#include <winhttp.h>

#include <memory>

namespace pf {

namespace {

constexpr size_t kMaxVersionBytes = 4096;
constexpr size_t kMaxAdminBytes = 1024 * 1024;

void CloseIf(HANDLE* h) {
    if (*h) CloseHandle(*h);
    *h = nullptr;
}

// A PROC_THREAD_ATTRIBUTE_LIST that names the one handle a child may inherit.
class OneHandleList {
public:
    explicit OneHandleList(HANDLE h) : handle_(h) {
        SIZE_T size = 0;
        InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
        buf_.reset(new char[size]);
        auto* list = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(buf_.get());
        if (!InitializeProcThreadAttributeList(list, 1, 0, &size)) return;
        list_ = list;
        ok_ = UpdateProcThreadAttribute(list_, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &handle_, sizeof(handle_), nullptr,
                                        nullptr) != FALSE;
    }
    ~OneHandleList() {
        if (list_) DeleteProcThreadAttributeList(list_);
    }
    OneHandleList(const OneHandleList&) = delete;
    OneHandleList& operator=(const OneHandleList&) = delete;
    LPPROC_THREAD_ATTRIBUTE_LIST get() const { return ok_ ? list_ : nullptr; }

private:
    HANDLE handle_;
    std::unique_ptr<char[]> buf_;
    LPPROC_THREAD_ATTRIBUTE_LIST list_ = nullptr;
    bool ok_ = false;
};

std::string Base64(const std::string& s) {
    DWORD n = 0;
    const auto* data = reinterpret_cast<const BYTE*>(s.data());
    const DWORD len = static_cast<DWORD>(s.size());
    if (!CryptBinaryToStringA(data, len, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr, &n)) return std::string();
    std::string out(n, '\0');
    if (!CryptBinaryToStringA(data, len, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, out.data(), &n)) return std::string();
    out.resize(n);
    return out;
}

// The first row of the IPv4 TCP table that `match` accepts; its owner, or 0.
template <typename Match>
DWORD OwnerOf(TCP_TABLE_CLASS cls, Match match) {
    std::vector<char> buf(32 * 1024);
    // The table grows between the two calls; a few rounds are enough, more would be a loop.
    for (int round = 0; round < 5; ++round) {
        DWORD size = static_cast<DWORD>(buf.size());
        const DWORD rc = GetExtendedTcpTable(buf.data(), &size, FALSE, AF_INET, cls, 0);
        if (rc == ERROR_INSUFFICIENT_BUFFER) {
            buf.resize(size + 4096);
            continue;
        }
        if (rc != NO_ERROR) return 0;
        const auto* t = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(buf.data());
        for (DWORD i = 0; i < t->dwNumEntries; ++i) {
            if (match(t->table[i])) return t->table[i].dwOwningPid;
        }
        return 0;
    }
    return 0;
}

int HostPort(DWORD netOrder) { return ntohs(static_cast<u_short>(netOrder)); }

struct HttpHandle {
    HINTERNET h = nullptr;
    explicit HttpHandle(HINTERNET handle) : h(handle) {}
    ~HttpHandle() {
        if (h) WinHttpCloseHandle(h);
    }
    HttpHandle(const HttpHandle&) = delete;
    HttpHandle& operator=(const HttpHandle&) = delete;
};

}  // namespace

std::string JobProcess::Start(const std::wstring& exe, const std::wstring& args, const std::wstring& cwd,
                              const std::vector<wchar_t>& env, HANDLE stdoutWrite, DWORD* win32) {
    Kill();
    *win32 = 0;
    const auto fail = [&](const char* code) {
        *win32 = GetLastError();
        Kill();
        return std::string(code);
    };
    job_ = CreateJobObjectW(nullptr, nullptr);
    if (!job_) return fail(frp_run_err::kStartFailed);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits = {};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!SetInformationJobObject(job_, JobObjectExtendedLimitInformation, &limits, sizeof(limits))) {
        return fail(frp_run_err::kStartFailed);
    }

    STARTUPINFOEXW si = {};
    si.StartupInfo.cb = sizeof(si.StartupInfo);
    DWORD flags = CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT;
    std::unique_ptr<OneHandleList> inherit;
    if (stdoutWrite) {
        inherit = std::make_unique<OneHandleList>(stdoutWrite);
        if (!inherit->get()) return fail(frp_run_err::kStartFailed);
        si.StartupInfo.cb = sizeof(si);
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.StartupInfo.hStdOutput = stdoutWrite;
        si.StartupInfo.hStdError = stdoutWrite;
        si.lpAttributeList = inherit->get();
        flags |= EXTENDED_STARTUPINFO_PRESENT;
    }
    // A path has no quote in it (IsFrpcPath), so quoting it is enough.
    std::wstring cmd = L"\"" + exe + L"\" " + args;
    PROCESS_INFORMATION pi = {};
    if (!CreateProcessW(exe.c_str(), cmd.data(), nullptr, nullptr, stdoutWrite != nullptr, flags,
                        const_cast<wchar_t*>(env.data()),
                        cwd.c_str(), &si.StartupInfo, &pi)) {
        const DWORD e = GetLastError();
        return fail(e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND ? frp_run_err::kMissing
                                                                           : frp_run_err::kStartFailed);
    }
    process_ = pi.hProcess;
    thread_ = pi.hThread;
    pid_ = pi.dwProcessId;
    if (!AssignProcessToJobObject(job_, process_)) {
        const DWORD e = GetLastError();
        TerminateProcess(process_, 1);  // not in the job: closing it would leave the process
        SetLastError(e);
        return fail(frp_run_err::kStartFailed);
    }
    return std::string();
}

bool JobProcess::Resume() {
    if (!thread_) return false;
    const bool ok = ResumeThread(thread_) != static_cast<DWORD>(-1);
    CloseIf(&thread_);
    return ok;
}

OwnsPid JobProcess::Membership() const {
    HANDLE copy = nullptr;
    // Query access only. It keeps the job object open, not its processes: Kill() ends those.
    if (!job_ || !DuplicateHandle(GetCurrentProcess(), job_, GetCurrentProcess(), &copy, JOB_OBJECT_QUERY, FALSE, 0)) {
        return [](DWORD) { return false; };
    }
    const std::shared_ptr<void> job(copy, CloseHandle);
    return [job](DWORD pid) {
        const HANDLE p = pid ? OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) : nullptr;
        if (!p) return false;
        BOOL in = FALSE;
        const bool ok = IsProcessInJob(p, job.get(), &in) != FALSE;
        CloseHandle(p);
        return ok && in != FALSE;
    };
}

bool JobProcess::Running(DWORD* exitCode) const {
    if (!process_) return false;
    if (WaitForSingleObject(process_, 0) == WAIT_TIMEOUT) return true;
    DWORD code = 0;
    GetExitCodeProcess(process_, &code);
    if (exitCode) *exitCode = code;
    return false;
}

void JobProcess::Kill() {
    if (job_) TerminateJobObject(job_, 1);
    if (process_) WaitForSingleObject(process_, 1000);
    CloseIf(&thread_);
    CloseIf(&process_);
    CloseIf(&job_);
    pid_ = 0;
}

std::string ReadFrpcVersion(const std::wstring& exe, const std::wstring& cwd, const std::vector<wchar_t>& env,
                            DWORD timeoutMs, HANDLE stopEvent, int v[3], DWORD* win32) {
    *win32 = 0;
    SECURITY_ATTRIBUTES sa = {sizeof(sa), nullptr, TRUE};
    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) {
        *win32 = GetLastError();
        return frp_run_err::kStartFailed;
    }
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    JobProcess p;
    std::string code = p.Start(exe, L"-v", cwd, env, wr, win32);
    CloseIf(&wr);  // ours: the pipe ends when the child's copy closes
    if (code.empty() && !p.Resume()) {
        *win32 = GetLastError();
        code = frp_run_err::kStartFailed;
    }
    std::string out;
    if (code.empty()) {
        const uint64_t deadline = GetTickCount64() + timeoutMs;
        for (;;) {
            DWORD avail = 0;
            if (!PeekNamedPipe(rd, nullptr, 0, nullptr, &avail, nullptr)) break;  // the child is done
            if (avail > 0) {
                char buf[512];
                DWORD n = 0;
                if (!ReadFile(rd, buf, avail < sizeof(buf) ? avail : sizeof(buf), &n, nullptr) || n == 0) break;
                out.append(buf, n);
                if (out.size() > kMaxVersionBytes) break;
                continue;
            }
            if (GetTickCount64() >= deadline || (stopEvent && WaitForSingleObject(stopEvent, 0) == WAIT_OBJECT_0)) {
                code = frp_run_err::kStartFailed;
                *win32 = ERROR_TIMEOUT;
                break;
            }
            Sleep(10);
        }
    }
    CloseIf(&rd);
    if (!code.empty()) return code;
    return ParseFrpcVersion(out, v) && FrpcVersionOk(v) ? std::string() : std::string(frp_run_err::kTooOld);
}

AdminAnswer FrpcAdminGet(int port, const std::string& path, const std::string& user, const std::string& pass,
                         DWORD timeoutMs) {
    AdminAnswer a;
    HttpHandle session(WinHttpOpen(L"port-forwarder", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME,
                                   WINHTTP_NO_PROXY_BYPASS, 0));
    if (!session.h) return a;
    const int t = static_cast<int>(timeoutMs);
    if (!WinHttpSetTimeouts(session.h, t, t, t, t)) return a;
    HttpHandle conn(WinHttpConnect(session.h, L"127.0.0.1", static_cast<INTERNET_PORT>(port), 0));
    if (!conn.h) return a;
    HttpHandle req(WinHttpOpenRequest(conn.h, L"GET", Utf8ToWide(path).c_str(), nullptr, WINHTTP_NO_REFERER,
                                      WINHTTP_DEFAULT_ACCEPT_TYPES, 0));
    if (!req.h) return a;
    DWORD rr = timeoutMs;
    DWORD off = WINHTTP_DISABLE_KEEP_ALIVE | WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES |
                WINHTTP_DISABLE_AUTHENTICATION;
    if (!WinHttpSetOption(req.h, WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT, &rr, sizeof(rr)) ||
        !WinHttpSetOption(req.h, WINHTTP_OPTION_DISABLE_FEATURE, &off, sizeof(off))) {
        return a;
    }
    const std::wstring headers = L"Authorization: Basic " + Utf8ToWide(Base64(user + ":" + pass)) + L"\r\n";
    if (!WinHttpSendRequest(req.h, headers.c_str(), static_cast<DWORD>(-1L), WINHTTP_NO_REQUEST_DATA, 0, 0, 0) ||
        !WinHttpReceiveResponse(req.h, nullptr)) {
        return a;
    }
    DWORD status = 0, size = sizeof(status);
    if (!WinHttpQueryHeaders(req.h, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX,
                             &status, &size, WINHTTP_NO_HEADER_INDEX)) {
        return a;
    }
    std::vector<char> buf(16 * 1024);
    std::string body;
    for (;;) {
        DWORD got = 0;
        if (!WinHttpReadData(req.h, buf.data(), static_cast<DWORD>(buf.size()), &got)) return a;
        if (got == 0) break;
        if (body.size() + got > kMaxAdminBytes) return a;
        body.append(buf.data(), got);
    }
    a.status = static_cast<int>(status);
    a.body = std::move(body);
    return a;
}

DWORD ListenerPid(const std::string& addr, int port) {
    IN_ADDR a = {};
    if (InetPtonA(AF_INET, addr.c_str(), &a) != 1) return 0;
    return OwnerOf(TCP_TABLE_OWNER_PID_LISTENER, [&](const MIB_TCPROW_OWNER_PID& r) {
        return r.dwLocalAddr == a.s_addr && HostPort(r.dwLocalPort) == port;
    });
}

DWORD LoopbackConnectionPid(int localPort, int remotePort) {
    const DWORD lo = htonl(INADDR_LOOPBACK);
    return OwnerOf(TCP_TABLE_OWNER_PID_CONNECTIONS, [&](const MIB_TCPROW_OWNER_PID& r) {
        return r.dwLocalAddr == lo && HostPort(r.dwLocalPort) == localPort && r.dwRemoteAddr == lo &&
               HostPort(r.dwRemotePort) == remotePort;
    });
}

}  // namespace pf
