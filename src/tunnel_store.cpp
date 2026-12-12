#include "tunnel_store.h"

#include <windows.h>

#include <ctime>

namespace pf {

namespace {
std::string ValidateTunnelDoc(const json& doc) {
    std::vector<SshTunnel> t;
    return ParseTunnelDocument(doc, &t);
}
}  // namespace

TunnelStore::TunnelStore(std::wstring dataDir) : file_(std::move(dataDir), L"tunnels.json", ValidateTunnelDoc) {}

bool TunnelStore::MayOverwrite() const { return file_.MayOverwrite(); }

bool TunnelStore::HasCorruptCopy() const {
    if (file_.FilePath().empty()) return false;
    WIN32_FIND_DATAW fd;
    const HANDLE h = FindFirstFileW((file_.FilePath() + L".corrupt-*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return GetLastError() != ERROR_FILE_NOT_FOUND;  // unsure = there may be one
    FindClose(h);
    return true;
}

TunnelLoadResult TunnelStore::Load() { return Load(static_cast<long long>(std::time(nullptr))); }

TunnelLoadResult TunnelStore::Load(long long nowUnixSec) {
    DocLoadResult d = file_.Load(nowUnixSec);
    TunnelLoadResult r;
    r.status = d.status;
    r.corrupt = d.corrupt;
    r.corruptPath = d.corruptPath;
    r.mayOverwrite = d.mayOverwrite;
    r.code = d.code;
    r.detail = d.detail;
    if (d.status == LoadStatus::Ok) ParseTunnelDocument(d.doc, &r.ssh);  // accepted by the validator
    return r;
}

bool TunnelStore::Save(const std::vector<SshTunnel>& ssh, std::string* code, std::string* detail) {
    return file_.Save(TunnelDocumentToJson(ssh), code, detail);
}

}  // namespace pf
