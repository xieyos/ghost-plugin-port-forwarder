// Functional: JsonFileStore (src/json_file_store.h) on a real directory. The rules store's own
// rows live in test_rule_store.cpp; these are about what the extraction made general: two
// stores in one directory never touch each other's files, and each validates with its own check.

#include "json_file_store.h"
#include "test_support.h"

#include <windows.h>

#include <cstdio>
#include <fstream>
#include <string>

using pf::DocLoadResult;
using pf::JsonFileStore;
using pf::LoadStatus;
using pf::json;

namespace {

pf::DocValidator NeedsKey(const char* key) {
    return [key](const json& doc) -> std::string {
        if (!doc.is_object() || !doc.contains(key)) return "bad_document";
        return std::string();
    };
}

void WriteFile(const std::wstring& path, const std::string& bytes) {
    std::ofstream f(path, std::ios::binary);
    f << bytes;
}

bool Exists(const std::wstring& path) { return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES; }

void TestTwoStoresKeepToTheirOwnFiles() {
    pf_test::ScopedTempDir dir;
    const std::wstring d = dir.path();
    // A stale temporary of each store.
    WriteFile(d + L"\\a.json.tmp-0123456789abcdef", "x");
    WriteFile(d + L"\\b.json.tmp-0123456789abcdef", "x");
    JsonFileStore a(d, L"a.json", NeedsKey("a"));
    JsonFileStore b(d, L"b.json", NeedsKey("b"));

    DocLoadResult ra = a.Load(1000);
    CHECK(ra.status == LoadStatus::Missing);
    CHECK_EQ(ra.staleTempsRemoved, 1);
    CHECK_MSG(Exists(d + L"\\b.json.tmp-0123456789abcdef"), "a's load leaves b's temporary alone");

    std::string code;
    CHECK(a.Save(json{{"a", 1}}, &code));
    CHECK(Exists(d + L"\\a.json"));
    CHECK_MSG(!Exists(d + L"\\b.json"), "a's save writes a.json only");

    // b's file is corrupt for b's validator; renaming it aside leaves a.json alone.
    WriteFile(d + L"\\b.json", "{\"a\":1}");
    DocLoadResult rb = b.Load(2000);
    CHECK(rb.status == LoadStatus::Corrupt);
    CHECK_EQ(rb.code, std::string("bad_document"));
    CHECK(Exists(d + L"\\b.json.corrupt-2000"));
    CHECK(rb.mayOverwrite);
    CHECK(Exists(d + L"\\a.json"));
    CHECK_EQ(rb.staleTempsRemoved, 1);
}

void TestSaveIsValidatedByTheStoresOwnCheck() {
    pf_test::ScopedTempDir dir;
    JsonFileStore a(dir.path(), L"a.json", NeedsKey("a"));
    CHECK(a.Load(1).status == LoadStatus::Missing);
    std::string code;
    CHECK(!a.Save(json{{"b", 1}}, &code));
    CHECK_EQ(code, std::string("bad_document"));
    CHECK_MSG(!Exists(dir.path() + L"\\a.json"), "a refused save writes nothing");
}

void TestLoadedDocumentIsReturned() {
    pf_test::ScopedTempDir dir;
    WriteFile(dir.path() + L"\\a.json", "{\"a\":[1,2]}");
    JsonFileStore a(dir.path(), L"a.json", NeedsKey("a"));
    DocLoadResult r = a.Load(1);
    CHECK(r.status == LoadStatus::Ok);
    CHECK(r.doc == json({{"a", {1, 2}}}));
}

}  // namespace

int main() {
    setvbuf(stdout, nullptr, _IONBF, 0);
    const auto run = [](const char* name, void (*fn)()) {
        std::printf("== %s\n", name);
        fn();
    };
    run("two stores keep to their own files", TestTwoStoresKeepToTheirOwnFiles);
    run("save is validated by the store's own check", TestSaveIsValidatedByTheStoresOwnCheck);
    run("loaded document is returned", TestLoadedDocumentIsReturned);
    return pf_test::TestExitCode();
}
