#include "host_key_store.h"

#include <ctime>

namespace pf {

namespace {

bool ParseHosts(const json& doc, std::map<std::string, std::string>* out) {
    if (!doc.is_object()) return false;
    long long v = 0;
    if (!JsonGetInt64(doc, "v", &v) || v != 1) return false;
    const auto hosts = doc.find("hosts");
    if (hosts == doc.end() || !hosts->is_object() || hosts->size() > kMaxKnownHosts) return false;
    std::map<std::string, std::string> m;
    for (auto it = hosts->begin(); it != hosts->end(); ++it) {
        if (!it.value().is_string()) return false;
        const std::string fp = it.value().get<std::string>();
        if (!IsFingerprintShaped(fp)) return false;
        m[it.key()] = fp;
    }
    *out = std::move(m);
    return true;
}

std::string ValidateHostsDoc(const json& doc) {
    std::map<std::string, std::string> m;
    return ParseHosts(doc, &m) ? std::string() : std::string("bad_document");
}

json HostsToJson(const std::map<std::string, std::string>& m) {
    json hosts = json::object();
    for (const auto& kv : m) hosts[kv.first] = kv.second;
    return json{{"v", 1}, {"hosts", hosts}};
}

}  // namespace

std::string HostKeyName(const std::string& host, int port) {
    std::string h = host;
    for (char& c : h) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return h + ":" + std::to_string(port);
}

bool IsFingerprintShaped(const std::string& fp) {
    const std::string prefix = "SHA256:";
    if (fp.size() != prefix.size() + 43 || fp.compare(0, prefix.size(), prefix) != 0) return false;
    for (size_t i = prefix.size(); i < fp.size(); ++i) {
        const char c = fp[i];
        const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/';
        if (!ok) return false;
    }
    return true;
}

HostKeyStore::HostKeyStore(std::wstring dataDir) : file_(std::move(dataDir), L"known_hosts.json", ValidateHostsDoc) {}

LoadStatus HostKeyStore::Load() { return Load(static_cast<long long>(std::time(nullptr))); }

LoadStatus HostKeyStore::Load(long long nowUnixSec) {
    DocLoadResult d = file_.Load(nowUnixSec);
    std::lock_guard<std::mutex> lock(mu_);
    hosts_.clear();
    if (d.status == LoadStatus::Ok) ParseHosts(d.doc, &hosts_);
    return d.status;
}

std::string HostKeyStore::Get(const std::string& host, int port) const {
    std::lock_guard<std::mutex> lock(mu_);
    const auto it = hosts_.find(HostKeyName(host, port));
    return it == hosts_.end() ? std::string() : it->second;
}

std::string HostKeyStore::SaveLocked(const std::map<std::string, std::string>& next) {
    std::string code;
    if (!file_.Save(HostsToJson(next), &code)) return code;
    hosts_ = next;
    return std::string();
}

std::string HostKeyStore::Put(const std::string& host, int port, const std::string& fingerprint) {
    if (!IsFingerprintShaped(fingerprint)) return hostkey_err::kBadFingerprint;
    std::lock_guard<std::mutex> lock(mu_);
    std::map<std::string, std::string> next = hosts_;
    next[HostKeyName(host, port)] = fingerprint;
    if (next.size() > kMaxKnownHosts) return hostkey_err::kTooManyHosts;
    return SaveLocked(next);
}

std::string HostKeyStore::Forget(const std::string& host, int port) {
    std::lock_guard<std::mutex> lock(mu_);
    std::map<std::string, std::string> next = hosts_;
    if (next.erase(HostKeyName(host, port)) == 0) return std::string();
    return SaveLocked(next);
}

}  // namespace pf
