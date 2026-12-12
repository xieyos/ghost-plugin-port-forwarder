// tunnels.json in the plugin's data directory, on JsonFileStore (json_file_store.h): the same
// rules as rules.json -- a bad file is renamed aside, an unreadable one locks every save, saves
// are atomic and validated by the check the next load applies (ParseTunnelDocument).
#pragma once

#include "json_file_store.h"
#include "ssh_tunnels.h"

#include <string>
#include <vector>

namespace pf {

struct TunnelLoadResult {
    LoadStatus status = LoadStatus::Missing;
    std::vector<SshTunnel> ssh;  // empty unless Ok
    bool corrupt = false;
    std::wstring corruptPath;
    bool mayOverwrite = false;
    std::string code;
    std::string detail;
};

class TunnelStore {
public:
    explicit TunnelStore(std::wstring dataDir);
    TunnelStore(const TunnelStore&) = delete;
    TunnelStore& operator=(const TunnelStore&) = delete;

    TunnelLoadResult Load(long long nowUnixSec);
    TunnelLoadResult Load();
    bool Save(const std::vector<SshTunnel>& ssh, std::string* code, std::string* detail = nullptr);
    bool MayOverwrite() const;
    // A tunnels.json.corrupt-* exists: a file renamed aside, now or at an earlier start.
    bool HasCorruptCopy() const;

private:
    JsonFileStore file_;
};

}  // namespace pf
