// The answers api/ssh and api/frp share (ssh_api.cpp, frp_api.cpp).
#pragma once

#include "json_file_store.h"
#include "json_util.h"
#include "ui_server.h"

#include <string>

namespace pf {
namespace api_answer {

inline UiResponse JsonAnswer(int status, const json& body) {
    UiResponse r;
    r.status = status;
    r.body = DumpSafe(body);
    return r;
}

inline UiResponse Err(int status, const std::string& code, const std::string& tunnelId = std::string()) {
    json j = json::object();
    j["error"] = code;
    if (!tunnelId.empty()) j["tunnelId"] = tunnelId;
    return JsonAnswer(status, j);
}

inline UiResponse Ok(const std::string& id) { return JsonAnswer(200, json{{"ok", true}, {"id", id}}); }

// A code a store answered with: its own are 409 and 500, a validation code is 400.
inline int StatusForCode(const std::string& code) {
    if (code == store_err::kStoreLocked) return 409;
    if (code == store_err::kIoError || code == store_err::kRngFailed || code == store_err::kBadDataDir) return 500;
    return 400;
}

}  // namespace api_answer
}  // namespace pf
