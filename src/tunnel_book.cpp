#include "tunnel_book.h"

#include "paths.h"  // FileNameOf

namespace pf {

TunnelBook::TunnelBook(const std::wstring& dataDir)
    : store_(dataDir), secrets_(std::make_shared<SecretStore>(dataDir)) {}

TunnelLoadResult TunnelBook::Load() {
    TunnelLoadResult r = store_.Load();
    if ((r.status == LoadStatus::Ok || r.status == LoadStatus::Missing) && !store_.HasCorruptCopy()) {
        secrets_->Prune(SecretRefsOf(r.set));
    }
    std::lock_guard<std::mutex> lock(mu_);
    set_ = r.set;
    load_ = r;
    load_.set = TunnelSet();
    return r;
}

TunnelSet TunnelBook::Get() const {
    std::lock_guard<std::mutex> lock(mu_);
    return set_;
}

bool TunnelBook::Save(const TunnelSet& next, std::string* code, std::string* detail) {
    if (!store_.Save(next, code, detail)) return false;
    std::lock_guard<std::mutex> lock(mu_);
    set_ = next;
    return true;
}

json TunnelBook::StoreJson() const {
    std::lock_guard<std::mutex> lock(mu_);
    json store = json::object();
    store["status"] = LoadStatusName(load_.status);
    store["code"] = load_.code;
    store["corrupt"] = load_.corrupt;
    store["corruptFile"] = FileNameOf(load_.corruptPath);
    store["locked"] = !store_.MayOverwrite();
    return store;
}

}  // namespace pf
