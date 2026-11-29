// Functional: SecretStore (src/secret_store.h) on a real directory with real DPAPI.

#include "secret_store.h"
#include "ssh_tunnels.h"
#include "test_support.h"
#include "util_str.h"

#include <windows.h>
#include <winioctl.h>

#include <cstdio>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

using pf::SecretStore;
namespace secret_err = pf::secret_err;

namespace {

std::string ReadAll(const std::wstring& path) {
    std::ifstream f(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
}

bool Exists(const std::wstring& p) { return GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES; }

void WriteBytes(const std::wstring& path, const std::string& bytes) {
    std::ofstream f(path, std::ios::binary);
    f << bytes;
}

bool IsReparse(const std::wstring& p) {
    const DWORD a = GetFileAttributesW(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

// Makes `link` (created here, empty) a junction to `target`. No privilege needed.
bool MakeJunction(const std::wstring& link, const std::wstring& target) {
    if (!CreateDirectoryW(link.c_str(), nullptr)) return false;
    HANDLE h = CreateFileW(link.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    const std::wstring sub = L"\\??\\" + target;
    const USHORT subBytes = static_cast<USHORT>(sub.size() * sizeof(wchar_t));
    // ReparseTag, ReparseDataLength, Reserved, then the mount point buffer: SubstituteNameOffset,
    // SubstituteNameLength, PrintNameOffset, PrintNameLength, PathBuffer (substitute name + NUL,
    // empty print name + NUL).
    std::vector<BYTE> buf(8 + 8 + subBytes + 2 + 2, 0);
    const auto put16 = [&](size_t at, USHORT v) { memcpy(&buf[at], &v, 2); };
    const DWORD tag = IO_REPARSE_TAG_MOUNT_POINT;
    memcpy(&buf[0], &tag, 4);
    put16(4, static_cast<USHORT>(buf.size() - 8));
    put16(8, 0);
    put16(10, subBytes);
    put16(12, static_cast<USHORT>(subBytes + 2));
    put16(14, 0);
    memcpy(&buf[16], sub.data(), subBytes);
    DWORD n = 0;
    const BOOL ok = DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, buf.data(), static_cast<DWORD>(buf.size()), nullptr, 0,
                                    &n, nullptr);
    CloseHandle(h);
    return ok != FALSE;
}

// Gives `path` (an existing file) a third-party reparse tag. Unlike a symbolic link this needs
// no privilege, and DeleteFileW would remove such a file, so it is how Prune's reparse-point
// skip can be seen from a test without SeCreateSymbolicLinkPrivilege.
bool MakeFileReparsePoint(const std::wstring& path) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT,
                           nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    REPARSE_GUID_DATA_BUFFER rb = {};
    rb.ReparseTag = 0x00000ABC;  // bit 31 clear: a non-Microsoft tag, which carries a GUID
    rb.ReparseDataLength = 0;
    rb.ReparseGuid = {0x5d1a6f3e, 0x2b4c, 0x4d7e, {0x9a, 0x1f, 0x33, 0x0c, 0x6e, 0x52, 0x84, 0x17}};
    DWORD n = 0;
    const BOOL ok = DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, &rb, REPARSE_GUID_DATA_BUFFER_HEADER_SIZE, nullptr, 0,
                                    &n, nullptr);
    CloseHandle(h);
    return ok != FALSE;
}

void RoundTripAnyBytes() {
    pf_test::ScopedTempDir dir;
    SecretStore s(dir.path());
    const std::string value = std::string("pässwörd \xF0\x9F\x94\x91") + std::string(1, '\0') + "tail";
    std::string code;
    const std::string ref = s.Put(value, &code);
    CHECK(pf::IsSecretRefShaped(ref));
    std::string back;
    CHECK_EQ(s.Get(ref, &back), std::string());
    CHECK_MSG(back == value, "every byte back, NUL included");
}

void PlaintextNeverOnDisk() {
    pf_test::ScopedTempDir dir;
    SecretStore s(dir.path());
    const std::string value = "correct-horse-battery-staple-7f3a";
    std::string code;
    const std::string ref = s.Put(value, &code);
    const std::string bytes = ReadAll(dir.path() + L"\\secrets\\" + pf::Utf8ToWide(ref) + L".bin");
    CHECK(!bytes.empty());
    CHECK_MSG(bytes.find(value) == std::string::npos, "the file is not the plaintext");
}

// The entropy binds a blob to its name: copied under another ref, it does not decrypt.
void BlobIsBoundToItsRef() {
    pf_test::ScopedTempDir dir;
    SecretStore s(dir.path());
    std::string code;
    const std::string ref = s.Put("bound", &code);
    const std::string other = "k_00000000000000aa";
    const std::wstring sec = dir.path() + L"\\secrets\\";
    CHECK(CopyFileW((sec + pf::Utf8ToWide(ref) + L".bin").c_str(), (sec + pf::Utf8ToWide(other) + L".bin").c_str(), TRUE));
    std::string back = "stale";
    CHECK_EQ(s.Get(other, &back), std::string(secret_err::kUnreadable));
    CHECK_MSG(back.empty(), "the value is wiped on failure");
}

void MalformedRefsTouchNothing() {
    pf_test::ScopedTempDir dir;
    SecretStore s(dir.path());
    std::string back;
    for (const char* bad : {"", "k_", "k_0123456789ABCDEF", "..\\..\\x", "k_0123456789abcdef\\..\\y", "s_0123456789abcdef"}) {
        CHECK_MSG(s.Get(bad, &back) == secret_err::kBadRef, bad);
        CHECK_MSG(!s.Delete(bad), bad);
    }
    CHECK_EQ(s.Get("k_0123456789abcdef", &back), std::string(secret_err::kMissing));
}

void DeleteAndPrune() {
    pf_test::ScopedTempDir dir;
    SecretStore s(dir.path());
    std::string code;
    const std::string a = s.Put("a", &code), b = s.Put("b", &code), c = s.Put("c", &code);
    const std::wstring sec = dir.path() + L"\\secrets\\";
    { std::ofstream(sec + L"notes.txt") << "keep me"; }
    { std::ofstream(sec + L"k_0123456789abcdef.bin.tmp-0123456789abcdef") << "stale"; }
    CHECK(s.Delete(a));
    CHECK(!Exists(sec + pf::Utf8ToWide(a) + L".bin"));
    CHECK(s.Delete(a));  // already gone: still "not there afterwards"
    CHECK_EQ(s.Prune({b}), 2);  // c and the stale temporary
    std::string v;
    CHECK_EQ(s.Get(b, &v), std::string());
    CHECK_EQ(s.Get(c, &v), std::string(secret_err::kMissing));
    CHECK_MSG(Exists(sec + L"notes.txt"), "another name is never touched");
}

// Names that match the k_* enumeration but are no ref's blob or temporary: Prune must leave
// every one of them. (notes.txt above never even reaches the name filter.)
void PruneLeavesLookalikes() {
    pf_test::ScopedTempDir dir;
    SecretStore s(dir.path());
    std::string code;
    const std::string kept = s.Put("kept", &code);
    CHECK(pf::IsSecretRefShaped(kept));
    const std::wstring sec = dir.path() + L"\\secrets\\";
    const wchar_t* files[] = {
        L"k_notes.txt",
        L"k_0123456789abcdef.bin.tmp-zz23456789abcdef",   // suffix not hex
        L"k_0123456789abcdef.bin.tmp-0123",               // suffix too short
        L"k_0123456789abcdef.bin.tmp-0123456789abcdef0",  // suffix too long
        L"k_0123456789ABCDEF.bin",                        // upper-case hex
        L"k_0123456789abcdef.binx",
        L"k_0123456789abcdef.bin.bak",
    };
    for (const wchar_t* f : files) WriteBytes(sec + f, "keep me");
    // A directory and a junction named like a ref's blob: never deleted, never descended into.
    const std::wstring dirName = sec + L"k_00000000000000d1.bin";
    CHECK(CreateDirectoryW(dirName.c_str(), nullptr));
    pf_test::ScopedTempDir outside;
    const std::wstring behind = outside.path() + L"\\k_00000000000000d3.bin";
    WriteBytes(behind, "outside");
    const std::wstring junction = sec + L"k_00000000000000d2.bin";
    CHECK_MSG(MakeJunction(junction, outside.path()), "junction created");
    CHECK(IsReparse(junction));
    // A file reparse point named like a ref's blob, not in keep.
    const std::wstring reparseFile = sec + L"k_00000000000000d4.bin";
    WriteBytes(reparseFile, "");
    CHECK_MSG(MakeFileReparsePoint(reparseFile), "file reparse point created");
    CHECK(IsReparse(reparseFile));

    CHECK_EQ(s.Prune({kept}), 0);
    for (const wchar_t* f : files) CHECK_MSG(Exists(sec + f), pf::WideToUtf8(f).c_str());
    CHECK_MSG(Exists(dirName), "a directory named like a blob survives");
    CHECK_MSG(Exists(junction), "a junction named like a blob survives");
    CHECK_MSG(Exists(behind), "nothing behind the junction is touched");
    CHECK_MSG(Exists(reparseFile), "a file reparse point named like a blob survives");
    std::string v;
    CHECK_EQ(s.Get(kept, &v), std::string());
    pf::SecureWipe(&v);
    RemoveDirectoryW(junction.c_str());  // the junction itself, before the temp dirs are removed
}

void TooLarge() {
    pf_test::ScopedTempDir dir;
    SecretStore s(dir.path());
    std::string code;
    CHECK_EQ(s.Put(std::string(pf::kMaxSecretBytes + 1, 'x'), &code), std::string());
    CHECK_EQ(code, std::string("too_large"));
    const std::string max(pf::kMaxSecretBytes, 'x');
    const std::string ref = s.Put(max, &code);
    CHECK(pf::IsSecretRefShaped(ref));
    std::string back;
    CHECK_EQ(s.Get(ref, &back), std::string());
    CHECK_MSG(back == max, "a kMaxSecretBytes secret round-trips");
}

// A blob file larger than any blob Put can write is not read at all.
void OversizedFileUnreadable() {
    pf_test::ScopedTempDir dir;
    SecretStore s(dir.path());
    std::string code;
    CHECK(!s.Put("x", &code).empty());  // creates the secrets directory
    const std::string ref = "k_00000000000000e1";
    WriteBytes(dir.path() + L"\\secrets\\" + pf::Utf8ToWide(ref) + L".bin",
               std::string(pf::kMaxSecretBytes + 4096 + 1, 'z'));
    std::string back = "stale";
    CHECK_EQ(s.Get(ref, &back), std::string(secret_err::kUnreadable));
    CHECK_MSG(back.empty(), "the value is wiped on failure");
}

}  // namespace

int main() {
    setvbuf(stdout, nullptr, _IONBF, 0);
    const auto run = [](const char* name, void (*fn)()) {
        std::printf("== %s\n", name);
        fn();
    };
    run("round trip any bytes", RoundTripAnyBytes);
    run("plaintext never on disk", PlaintextNeverOnDisk);
    run("blob is bound to its ref", BlobIsBoundToItsRef);
    run("malformed refs touch nothing", MalformedRefsTouchNothing);
    run("delete and prune", DeleteAndPrune);
    run("prune leaves lookalikes", PruneLeavesLookalikes);
    run("too large", TooLarge);
    run("oversized file unreadable", OversizedFileUnreadable);
    return pf_test::TestExitCode();
}
