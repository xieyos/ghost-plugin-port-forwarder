// Runs pf_ssh_testserver.exe (rust/pf_ssh_testserver) and reads what it reports: its first
// line (port, host fingerprint, client keys) and then one JSON event per line. The server
// exits when its stdin closes; Stop() closes it and waits, Kill() terminates it at once (a
// server that vanished, as far as the client can tell).
#pragma once

#include "json_util.h"
#include "test_support.h"

#include <windows.h>

#include <condition_variable>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace pf_test {

class SshTestServer {
public:
    SshTestServer() = default;
    ~SshTestServer() { Stop(); }
    SshTestServer(const SshTestServer&) = delete;
    SshTestServer& operator=(const SshTestServer&) = delete;

    int port = 0;
    std::string fingerprint;
    std::string clientKey;
    std::string clientKeyEncrypted;
    std::string passphrase;

    // Starts the server and waits up to 10 s for its first line.
    bool Start(const std::wstring& exe, const std::wstring& args) {
        SECURITY_ATTRIBUTES sa = {sizeof(sa), nullptr, TRUE};
        HANDLE outRead = nullptr, outWrite = nullptr, inRead = nullptr, inWrite = nullptr;
        if (!CreatePipe(&outRead, &outWrite, &sa, 0)) return false;
        if (!CreatePipe(&inRead, &inWrite, &sa, 0)) {
            CloseHandle(outRead);
            CloseHandle(outWrite);
            return false;
        }
        SetHandleInformation(outRead, HANDLE_FLAG_INHERIT, 0);
        SetHandleInformation(inWrite, HANDLE_FLAG_INHERIT, 0);
        STARTUPINFOW si = {};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = inRead;
        si.hStdOutput = outWrite;
        si.hStdError = outWrite;
        PROCESS_INFORMATION pi = {};
        std::wstring cmd = L"\"" + exe + L"\" " + args;
        const BOOL ok = CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr,
                                       &si, &pi);
        CloseHandle(inRead);
        CloseHandle(outWrite);
        if (!ok) {
            CloseHandle(outRead);
            CloseHandle(inWrite);
            return false;
        }
        CloseHandle(pi.hThread);
        process_ = pi.hProcess;
        stdin_ = inWrite;
        stdout_ = outRead;
        reader_ = std::thread([this] { ReadLoop(); });
        std::unique_lock<std::mutex> lock(mu_);
        cv_.wait_for(lock, std::chrono::seconds(10), [this] { return gotFirst_ || ended_; });
        return gotFirst_;
    }

    std::vector<pf::json> Events(const std::string& name) {
        std::lock_guard<std::mutex> lock(mu_);
        std::vector<pf::json> out;
        for (const auto& e : events_) {
            if (e.is_object() && e.contains("event") && e["event"] == name) out.push_back(e);
        }
        return out;
    }
    int Count(const std::string& name) { return static_cast<int>(Events(name).size()); }

    void Kill() {
        if (process_) {
            TerminateProcess(process_, 1);
            WaitForSingleObject(process_, 5000);
        }
    }

    void Stop() {
        if (stdin_) {
            CloseHandle(stdin_);
            stdin_ = nullptr;
        }
        if (process_) {
            if (WaitForSingleObject(process_, 3000) != WAIT_OBJECT_0) TerminateProcess(process_, 1);
            WaitForSingleObject(process_, 5000);
        }
        if (reader_.joinable()) reader_.join();  // ReadFile fails once the process is gone
        if (stdout_) {
            CloseHandle(stdout_);
            stdout_ = nullptr;
        }
        if (process_) {
            CloseHandle(process_);
            process_ = nullptr;
        }
    }

private:
    void ReadLoop() {
        std::string buf;
        char chunk[4096];
        DWORD n = 0;
        while (ReadFile(stdout_, chunk, sizeof(chunk), &n, nullptr) && n > 0) {
            buf.append(chunk, n);
            size_t nl;
            while ((nl = buf.find('\n')) != std::string::npos) {
                std::string line = buf.substr(0, nl);
                buf.erase(0, nl + 1);
                if (!line.empty() && line.back() == '\r') line.pop_back();
                Line(line);
            }
        }
        std::lock_guard<std::mutex> lock(mu_);
        ended_ = true;
        cv_.notify_all();
    }

    void Line(const std::string& line) {
        pf::json j = pf::json::parse(line, nullptr, false);
        std::lock_guard<std::mutex> lock(mu_);
        if (!gotFirst_) {
            if (j.is_object() && j.contains("port")) {
                port = j["port"].get<int>();
                fingerprint = j["fingerprint"].get<std::string>();
                clientKey = j["clientKey"].get<std::string>();
                clientKeyEncrypted = j["clientKeyEncrypted"].get<std::string>();
                passphrase = j["passphrase"].get<std::string>();
                gotFirst_ = true;
                cv_.notify_all();
            }
            return;
        }
        events_.push_back(std::move(j));
    }

    HANDLE process_ = nullptr;
    HANDLE stdin_ = nullptr;
    HANDLE stdout_ = nullptr;
    std::thread reader_;
    std::mutex mu_;
    std::condition_variable cv_;
    bool gotFirst_ = false;
    bool ended_ = false;
    std::vector<pf::json> events_;
};

}  // namespace pf_test
