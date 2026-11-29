// rules.json in the plugin's data directory: a JsonFileStore (json_file_store.h) whose
// validator is the rules document check.
//
// Loading never "repairs": a file that cannot be parsed, fails validation or is larger
// than 256 KB is renamed aside to rules.json.corrupt-<unix seconds> -- kept, so nothing
// the user typed is destroyed -- and the plugin starts with no rules and tells the page
// (LoadResult::corrupt).
//
// Nothing is ever overwritten silently. A file the store could not read (Unreadable), or
// a corrupt one it could not move aside, stays where it is, and the store refuses every
// save (store_locked) until a later Load succeeds -- the page shows the problem instead
// of the user's rules being replaced by an empty list. A save before any Load is refused
// the same way: the store does not know what it would overwrite.
//
// Saving is atomic; json_file_store.h describes how, and how paths are handled.
#pragma once

#include "json_file_store.h"
#include "rules.h"

#include <string>
#include <vector>

namespace pf {

constexpr size_t kMaxRulesFileBytes = kMaxJsonFileBytes;

struct LoadResult {
    LoadStatus status = LoadStatus::Missing;
    std::vector<Rule> rules;  // empty unless Ok
    // True exactly when status == Corrupt; the flag the page shows.
    bool corrupt = false;
    // Where the bad file went; empty if it could not be renamed.
    std::wstring corruptPath;
    // Whether the next Save may replace rules.json: true for Ok, Missing and a Corrupt
    // file that was moved aside; false for Unreadable and for a Corrupt file still in place.
    bool mayOverwrite = false;
    // Corrupt: too_large, bad_json or a rule_err code. Unreadable: io_error or bad_data_dir.
    std::string code;
    // For logs only, never shown as the reason: the failing step and Win32 error.
    std::string detail;
    // How many stale rules.json.tmp-<16 hex> files (from a save interrupted by a crash or
    // power loss) this load removed.
    int staleTempsRemoved = 0;
};

// <dataDir>\rules.json
std::wstring RulesFilePath(const std::wstring& dataDir);

// One per data directory. Load and Save are serialized by the file store's mutex, so the
// UI server's request threads may call them concurrently.
class RuleStore {
public:
    explicit RuleStore(std::wstring dataDir);
    RuleStore(const RuleStore&) = delete;
    RuleStore& operator=(const RuleStore&) = delete;

    // `nowUnixSec` names the corrupt copy; when that name is taken, -1, -2, ... are tried.
    // Also removes stale temporaries of the exact shape rules.json.tmp-<16 lower hex>.
    LoadResult Load(long long nowUnixSec);
    LoadResult Load();  // the current time

    // Refuses, with nothing written:
    //   bad_data_dir, store_locked (see the top of this file),
    //   any code LoadRules would reject the set with -- every rule ValidateStoredRule, then
    //   ValidateSet -- so the plugin never writes a file it would rename aside next start;
    //   rng_failed, io_error (`detail` names the step and the Win32 error).
    // The directory must already exist.
    bool Save(const std::vector<Rule>& rules, std::string* code, std::string* detail = nullptr);

    bool MayOverwrite() const;
    const std::wstring& FilePath() const { return path_; }

private:
    JsonFileStore file_;
    std::wstring path_;
};

// "r_" + 16 lower-case hex digits from BCryptGenRandom; "" if the RNG failed.
std::string NewRuleId();

}  // namespace pf
