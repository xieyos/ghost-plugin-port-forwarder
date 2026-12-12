#include "secret_store.h"

#include "json_file_store.h"  // store_err
#include "random_hex.h"
#include "ssh_tunnels.h"      // IsSecretRefShaped, NewSecretRef
#include "util_str.h"

#include <windows.h>
#include <dpapi.h>

#include <cstring>
#include <vector>

namespace pf {

namespace {

const char kEntropyPrefix[] = "pf-secret:";

std::string Entropy(const std::string& ref) { return std::string(kEntropyPrefix) + ref; }

bool IsTmpOfRef(const std::wstring& name) {
    // k_<16 hex>.bin.tmp-<16 hex>
    const std::wstring mid = L".bin.tmp-";
    if (name.size() != 18 + mid.size() + 16) return false;
    if (!IsSecretRefShaped(WideToUtf8(name.substr(0, 18)))) return false;
    if (name.compare(18, mid.size(), mid) != 0) return false;
    for (size_t i = 18 + mid.size(); i < name.size(); ++i) {
        const wchar_t c = name[i];
        if (!((c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f'))) return false;
    }
    return true;
}

}  // namespace

void SecureWipe(std::string* s) {
    if (!s) return;
    if (!s->empty()) SecureZeroMemory(&(*s)[0], s->size());
    s->clear();
}

SecretStore::SecretStore(std::wstring dataDir) {
    if (dataDir.empty()) return;
    if (dataDir.back() != L'\\' && dataDir.back() != L'/') dataDir.push_back(L'\\');
    dir_ = dataDir + L"secrets\\";
}

std::string SecretStore::Put(const std::string& value, std::string* code) {
    auto fail = [&](const char* c) {
        if (code) *code = c;
        return std::string();
    };
    if (dir_.empty()) return fail(store_err::kIoError);
    if (value.size() > kMaxSecretBytes) return fail(store_err::kTooLarge);
    const std::string ref = NewSecretRef();
    const std::string suffix = RandomHex(8);
    if (ref.empty() || suffix.empty()) return fail(store_err::kRngFailed);
    if (!CreateDirectoryW(dir_.c_str(), nullptr) && GetLastError() != ERROR_ALREADY_EXISTS) {
        return fail(store_err::kIoError);
    }
    std::string entropy = Entropy(ref);
    DATA_BLOB in = {static_cast<DWORD>(value.size()), reinterpret_cast<BYTE*>(const_cast<char*>(value.data()))};
    DATA_BLOB ent = {static_cast<DWORD>(entropy.size()), reinterpret_cast<BYTE*>(entropy.data())};
    DATA_BLOB out = {};
    if (!CryptProtectData(&in, L"pf", &ent, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) {
        return fail(store_err::kIoError);
    }
    const std::wstring finalPath = dir_ + Utf8ToWide(ref) + L".bin";
    const std::wstring tmp = finalPath + L".tmp-" + Utf8ToWide(suffix);
    HANDLE h = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    const bool created = h != INVALID_HANDLE_VALUE;
    bool ok = created;
    if (ok) {
        DWORD n = 0;
        ok = WriteFile(h, out.pbData, out.cbData, &n, nullptr) && n == out.cbData && FlushFileBuffers(h);
        CloseHandle(h);
    }
    LocalFree(out.pbData);
    // No replace: the ref is fresh, so a file already there is a collision, not ours to overwrite.
    if (ok) ok = MoveFileExW(tmp.c_str(), finalPath.c_str(), MOVEFILE_WRITE_THROUGH) != 0;
    if (!ok) {
        // Only a temporary this call created is ours to remove.
        if (created) DeleteFileW(tmp.c_str());
        return fail(store_err::kIoError);
    }
    return ref;
}

std::string SecretStore::Get(const std::string& ref, std::string* value) const {
    SecureWipe(value);
    if (!IsSecretRefShaped(ref)) return secret_err::kBadRef;
    if (dir_.empty()) return secret_err::kMissing;
    const std::wstring path = dir_ + Utf8ToWide(ref) + L".bin";
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        const DWORD e = GetLastError();
        return (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND) ? secret_err::kMissing : secret_err::kUnreadable;
    }
    // A DPAPI blob is a few hundred bytes larger than its plaintext.
    std::vector<BYTE> blob(kMaxSecretBytes + 4096 + 1);
    DWORD got = 0;
    const BOOL read = ReadFile(h, blob.data(), static_cast<DWORD>(blob.size()), &got, nullptr);
    CloseHandle(h);
    if (!read || got == 0 || got == blob.size()) return secret_err::kUnreadable;
    std::string entropy = Entropy(ref);
    DATA_BLOB in = {got, blob.data()};
    DATA_BLOB ent = {static_cast<DWORD>(entropy.size()), reinterpret_cast<BYTE*>(entropy.data())};
    DATA_BLOB out = {};
    if (!CryptUnprotectData(&in, nullptr, &ent, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) {
        return secret_err::kUnreadable;
    }
    if (value) value->assign(reinterpret_cast<const char*>(out.pbData), out.cbData);
    SecureZeroMemory(out.pbData, out.cbData);
    LocalFree(out.pbData);
    return std::string();
}

bool SecretStore::Delete(const std::string& ref) {
    if (!IsSecretRefShaped(ref) || dir_.empty()) return false;
    const std::wstring path = dir_ + Utf8ToWide(ref) + L".bin";
    if (DeleteFileW(path.c_str())) return true;
    const DWORD e = GetLastError();
    return e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND;
}

int SecretStore::Prune(const std::set<std::string>& keep) {
    if (dir_.empty()) return 0;
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileExW((dir_ + L"k_*").c_str(), FindExInfoBasic, &fd, FindExSearchNameMatch, nullptr, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    int removed = 0;
    do {
        if (fd.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) continue;
        const std::wstring name = fd.cFileName;
        bool drop = false;
        if (name.size() == 22 && name.compare(18, 4, L".bin") == 0) {
            const std::string ref = WideToUtf8(name.substr(0, 18));
            drop = IsSecretRefShaped(ref) && keep.count(ref) == 0;
        } else {
            drop = IsTmpOfRef(name);
        }
        if (drop && DeleteFileW((dir_ + name).c_str())) ++removed;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return removed;
}

}  // namespace pf
