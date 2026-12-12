// What pf_fake_frpc.exe logs in to: accepts connections on loopback, reads one line
// "LOGIN <token, hex>\n" and answers "OK\n" or "BAD\n". It counts connections and keeps every
// token as it arrived, so a test can say that a secret reached the server byte for byte -- and
// that after a refusal nobody came back.
//
// And FrpcEvents: the file pf_fake_frpc.exe writes its events to.
#pragma once

#include "json_util.h"
#include "test_support.h"

#include <atomic>
#include <fstream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace pf_test {

class FakeFrps {
public:
    explicit FakeFrps(std::string token) : token_(std::move(token)) {}
    ~FakeFrps() { Stop(); }
    FakeFrps(const FakeFrps&) = delete;
    FakeFrps& operator=(const FakeFrps&) = delete;

    bool Start() {
        if (!ListenLoopback(&listener_)) return false;
        port_ = listener_.port;
        thread_ = std::thread([this] { Accept(); });
        return true;
    }
    void Stop() {
        stop_ = true;
        if (thread_.joinable()) thread_.join();
        listener_.Close();
        for (auto& t : clients_) t.join();
        clients_.clear();
    }
    // Ends every open connection; new ones are still accepted.
    void DropAll() { ++epoch_; }

    int port() const { return port_; }
    int Connections() const { return connections_; }
    std::vector<std::string> Tokens() {
        std::lock_guard<std::mutex> lock(mu_);
        return tokens_;
    }

private:
    void Accept() {
        while (WaitReadable(listener_.sock, stop_)) {
            const SOCKET s = accept(listener_.sock, nullptr, nullptr);
            if (s == INVALID_SOCKET) continue;
            ++connections_;
            clients_.emplace_back([this, s, epoch = epoch_.load()] {
                Serve(s, epoch);
                closesocket(s);
            });
        }
    }
    void Serve(SOCKET s, int epoch) {
        std::string line;
        char c = 0;
        for (;;) {
            if (!WaitReadable(s, stop_) || recv(s, &c, 1, 0) != 1) return;
            if (c == '\n') break;
            line += c;
            if (line.size() > 8192) return;
        }
        if (line.compare(0, 6, "LOGIN ") != 0) return;
        std::string token;
        for (size_t i = 6; i + 1 < line.size(); i += 2) {
            token += static_cast<char>(std::stoi(line.substr(i, 2), nullptr, 16));
        }
        {
            std::lock_guard<std::mutex> lock(mu_);
            tokens_.push_back(token);
        }
        const bool ok = token == token_;
        send(s, ok ? "OK\n" : "BAD\n", ok ? 3 : 4, 0);
        while (ok && !stop_ && epoch == epoch_) {
            WSAPOLLFD p = {};
            p.fd = s;
            p.events = POLLRDNORM;
            if (WSAPoll(&p, 1, 50) > 0 && recv(s, &c, 1, 0) <= 0) return;
        }
    }

    const std::string token_;
    LoopbackListener listener_;
    int port_ = 0;
    std::atomic<bool> stop_{false};
    std::atomic<int> connections_{0};
    std::atomic<int> epoch_{0};
    std::thread thread_;
    std::vector<std::thread> clients_;  // the accept thread's, then Stop()'s
    std::mutex mu_;
    std::vector<std::string> tokens_;
};

// Sets PF_FAKE_FRPC_EVENTS to <dir>\events.jsonl for its lifetime and reads it.
class FrpcEvents {
public:
    explicit FrpcEvents(const std::wstring& dir) : path_(dir + L"\\events.jsonl") {
        SetEnvironmentVariableW(L"PF_FAKE_FRPC_EVENTS", path_.c_str());
    }
    ~FrpcEvents() { SetEnvironmentVariableW(L"PF_FAKE_FRPC_EVENTS", nullptr); }
    FrpcEvents(const FrpcEvents&) = delete;
    FrpcEvents& operator=(const FrpcEvents&) = delete;

    std::vector<pf::json> Of(const std::string& name) const {
        std::vector<pf::json> out;
        std::ifstream f(path_, std::ios::binary);
        std::string line;
        while (std::getline(f, line)) {
            const pf::json j = pf::ParseJsonNoThrow(line);
            if (j.is_object() && j.value("event", "") == name) out.push_back(j);
        }
        return out;
    }
    int Count(const std::string& name) const { return static_cast<int>(Of(name).size()); }

private:
    std::wstring path_;
};

// An environment variable of this process for the lifetime of the object (a child inherits it).
class ScopedEnv {
public:
    ScopedEnv(const wchar_t* name, const std::wstring& value) : name_(name) {
        SetEnvironmentVariableW(name_, value.c_str());
    }
    ~ScopedEnv() { SetEnvironmentVariableW(name_, nullptr); }
    ScopedEnv(const ScopedEnv&) = delete;
    ScopedEnv& operator=(const ScopedEnv&) = delete;

private:
    const wchar_t* name_;
};

// No process with this id runs (or it has ended and only a handle keeps the id).
inline bool ProcessGone(DWORD pid) {
    const HANDLE h = OpenProcess(SYNCHRONIZE, FALSE, pid);
    if (!h) return true;
    const bool gone = WaitForSingleObject(h, 0) == WAIT_OBJECT_0;
    CloseHandle(h);
    return gone;
}

}  // namespace pf_test
