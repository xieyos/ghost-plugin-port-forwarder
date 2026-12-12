#include "rule_store.h"

#include "random_hex.h"

#include <ctime>

namespace pf {

namespace {

std::string ValidateRuleDoc(const json& doc) {
    std::vector<Rule> rules;
    return ParseRuleDocument(doc, &rules);
}

}  // namespace

std::wstring RulesFilePath(const std::wstring& dataDir) { return DataFilePath(dataDir, L"rules.json"); }

RuleStore::RuleStore(std::wstring dataDir) : file_(dataDir, L"rules.json", ValidateRuleDoc) {
    if (!dataDir.empty()) path_ = RulesFilePath(dataDir);
}

bool RuleStore::MayOverwrite() const { return file_.MayOverwrite(); }

LoadResult RuleStore::Load() { return Load(static_cast<long long>(std::time(nullptr))); }

LoadResult RuleStore::Load(long long nowUnixSec) {
    DocLoadResult d = file_.Load(nowUnixSec);
    LoadResult r;
    r.status = d.status;
    r.corrupt = d.corrupt;
    r.corruptPath = d.corruptPath;
    r.mayOverwrite = d.mayOverwrite;
    r.code = d.code;
    r.detail = d.detail;
    r.staleTempsRemoved = d.staleTempsRemoved;
    // The validator accepted this exact document, so parsing it again cannot fail.
    if (d.status == LoadStatus::Ok) ParseRuleDocument(d.doc, &r.rules);
    return r;
}

bool RuleStore::Save(const std::vector<Rule>& rules, std::string* code, std::string* detail) {
    return file_.Save(RuleDocumentToJson(rules), code, detail);
}

std::string NewRuleId() {
    const std::string hex = RandomHex(8);
    return hex.empty() ? std::string() : "r_" + hex;
}

}  // namespace pf
