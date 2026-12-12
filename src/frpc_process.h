// frpc as a child process: starting it so that it cannot outlive us, asking its version, and
// talking to its admin interface.
//
// The order is CreateProcessW(CREATE_SUSPENDED) -> a job with KILL_ON_JOB_CLOSE -> resume: a
// child that ran before it was in the job could start something that is not. The job's only
// handle is ours, so frpc ends with the JobProcess object, and with this process however that
// ends. (Hosted, the plugin itself is in the host's job; jobs nest.)
//
// Nothing is inherited. The sockets Ghost hands over are inheritable from birth
// (tunnel_client.h clears that, a moment later), and a copy in frpc would keep a closed
// connection open. The one exception is the stdout pipe of `frpc -v`, named in an explicit
// handle list -- with bInheritHandles alone every inheritable handle of the process would go.
#pragma once

#include <windows.h>

#include <functional>
#include <string>
#include <utility>
#include <vector>

namespace pf {

// Whether a process id is one of a frpc's own.
using OwnsPid = std::function<bool(DWORD pid)>;

class JobProcess {
public:
    JobProcess() = default;
    ~JobProcess() { Kill(); }
    JobProcess(const JobProcess&) = delete;
    JobProcess& operator=(const JobProcess&) = delete;

    // Starts `exe` (a full path; nothing is searched) suspended, in its job, without a window.
    // `args` is appended to the quoted exe as it is. `env` is an environment block
    // (frpc_config.h), `cwd` its directory. `stdoutWrite` null = no redirection; otherwise an
    // inheritable handle that becomes the child's stdout and stderr. "" ; or frpc_missing,
    // frpc_start_failed, with the Win32 error in *win32.
    std::string Start(const std::wstring& exe, const std::wstring& args, const std::wstring& cwd,
                      const std::vector<wchar_t>& env, HANDLE stdoutWrite, DWORD* win32);
    bool Resume();
    // 0 when nothing was started. The process handle is held, so the id is not reused meanwhile.
    DWORD pid() const { return pid_; }
    HANDLE process() const { return process_; }
    // Says whether a process is in the job: the one started here, or one it started -- frpc.exe
    // may be a launcher (a package manager's shim) with the real frpc as its child. Usable from
    // any thread and after this object is gone (then nobody is).
    OwnsPid Membership() const;
    // False once it has exited (or none was started); *exitCode is then set.
    bool Running(DWORD* exitCode = nullptr) const;
    // Ends the whole job and waits for frpc itself, at most 1 s. Nothing to do twice.
    void Kill();

private:
    HANDLE job_ = nullptr;
    HANDLE process_ = nullptr;
    HANDLE thread_ = nullptr;
    DWORD pid_ = 0;
};

// Runs `exe -v` and judges what it prints (frpc_config.h). "" and the version; or
// frpc_missing, frpc_start_failed (also: no answer within timeoutMs, or the stop event),
// frpc_too_old (also: an answer that is no version).
std::string ReadFrpcVersion(const std::wstring& exe, const std::wstring& cwd, const std::vector<wchar_t>& env,
                            DWORD timeoutMs, HANDLE stopEvent, int v[3], DWORD* win32);

struct AdminAnswer {
    int status = 0;  // 0 = no answer, or one over 1 MB
    std::string body;
};
// GET http://127.0.0.1:<port><path> with Basic authentication. No proxy, no redirect.
// `timeoutMs` bounds each step (connect, send, receive).
AdminAnswer FrpcAdminGet(int port, const std::string& path, const std::string& user, const std::string& pass,
                         DWORD timeoutMs);

// The process that listens on exactly addr:port (a strict IPv4; TCP), 0 when none does.
DWORD ListenerPid(const std::string& addr, int port);
// The process whose socket is 127.0.0.1:<localPort> connected to 127.0.0.1:<remotePort>, 0 when
// there is none.
DWORD LoopbackConnectionPid(int localPort, int remotePort);

}  // namespace pf
