#include "usermode.h"
#include <shlobj.h>
#include <vector>
#include <string>
#include <iterator>

#pragma comment(lib, "advapi32.lib")

/* Journals are the restore path for every vector that touches a real value.
 * Each file is a raw blob under %ProgramData%\FavSpoofer\journal; registry
 * trees are serialised into the same blob before a key is deleted, so a
 * restore puts back the exact values, not an approximation of them. */

namespace {

constexpr uint32_t kRegMagic   = 0x4A474552; // 'REGJ'
constexpr uint32_t kRegVersion = 1;
constexpr int      kMaxDepth   = 12;
constexpr DWORD    kMaxValue   = 4u << 20;

void PushU32(std::vector<BYTE> &b, uint32_t v)
{
    for (int i = 0; i < 4; i++)
        b.push_back(static_cast<BYTE>(v >> (8 * i)));
}

void PushStr(std::vector<BYTE> &b, const std::wstring &s)
{
    PushU32(b, static_cast<uint32_t>(s.size()));
    b.insert(b.end(), reinterpret_cast<const BYTE *>(s.data()),
             reinterpret_cast<const BYTE *>(s.data() + s.size()));
}

void PushBlob(std::vector<BYTE> &b, const BYTE *data, size_t len)
{
    PushU32(b, static_cast<uint32_t>(len));
    if (len)
        b.insert(b.end(), data, data + len);
}

struct Reader {
    const BYTE *p;
    size_t      n;
    size_t      o = 0;
    bool        ok = true;

    bool U32(uint32_t &v)
    {
        if (!ok || o + 4 > n) { ok = false; return false; }
        v = static_cast<uint32_t>(p[o]) | (static_cast<uint32_t>(p[o + 1]) << 8) |
            (static_cast<uint32_t>(p[o + 2]) << 16) | (static_cast<uint32_t>(p[o + 3]) << 24);
        o += 4;
        return true;
    }

    bool Str(std::wstring &s)
    {
        uint32_t len = 0;
        if (!U32(len)) return false;
        if (len > (n - o) / sizeof(wchar_t)) { ok = false; return false; }
        s.assign(reinterpret_cast<const wchar_t *>(p + o), len);
        o += static_cast<size_t>(len) * sizeof(wchar_t);
        return true;
    }

    bool Blob(std::vector<BYTE> &v)
    {
        uint32_t len = 0;
        if (!U32(len)) return false;
        if (len > n - o) { ok = false; return false; }
        v.assign(p + o, p + o + len);
        o += len;
        return true;
    }
};

bool ExportKey(HKEY key, std::vector<BYTE> &out, int depth)
{
    if (depth > kMaxDepth)
        return true;

    DWORD values = 0, subkeys = 0;
    RegQueryInfoKeyW(key, nullptr, nullptr, nullptr, &subkeys, nullptr, nullptr,
                     &values, nullptr, nullptr, nullptr, nullptr);

    PushU32(out, values);
    for (DWORD i = 0; i < values; i++) {
        wchar_t name[512];
        DWORD cch = static_cast<DWORD>(std::size(name));
        DWORD type = 0;
        DWORD cb = 0;

        LSTATUS st = RegEnumValueW(key, i, name, &cch, nullptr, &type, nullptr, &cb);
        if (st != ERROR_SUCCESS)
            break;
        if (cb > kMaxValue)
            continue;

        std::vector<BYTE> data(cb);
        // cch was consumed by the probe call; the second call needs the full
        // buffer size back or it fails with ERROR_MORE_DATA on every value and
        // the journal ends up holding the key's shape with none of its data.
        cch = static_cast<DWORD>(std::size(name));
        st = RegEnumValueW(key, i, name, &cch, nullptr, &type,
                           data.empty() ? nullptr : data.data(), &cb);
        if (st != ERROR_SUCCESS)
            continue;

        PushStr(out, std::wstring(name, cch));
        PushU32(out, type);
        PushBlob(out, data.empty() ? nullptr : data.data(), data.size());
    }

    PushU32(out, subkeys);
    for (DWORD i = 0; i < subkeys; i++) {
        wchar_t name[256];
        DWORD cch = static_cast<DWORD>(std::size(name));
        if (RegEnumKeyExW(key, i, name, &cch, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
            break;

        HKEY sub = nullptr;
        if (RegOpenKeyExW(key, name, 0, KEY_READ | KEY_WOW64_64KEY, &sub) != ERROR_SUCCESS)
            continue;

        std::vector<BYTE> child;
        ExportKey(sub, child, depth + 1);
        RegCloseKey(sub);

        PushStr(out, std::wstring(name, cch));
        PushBlob(out, child.empty() ? nullptr : child.data(), child.size());
    }
    return true;
}

bool ImportKey(HKEY parent, const std::vector<BYTE> &blob)
{
    Reader r{blob.data(), blob.size()};

    uint32_t values = 0;
    if (!r.U32(values))
        return false;
    if (values > 4096)
        return false;

    bool all_ok = true;
    for (uint32_t i = 0; i < values; i++) {
        std::wstring name;
        uint32_t type = 0;
        std::vector<BYTE> data;
        if (!r.Str(name) || !r.U32(type) || !r.Blob(data))
            return false;
        if (data.size() > kMaxValue)
            return false;

        LSTATUS st = RegSetValueExW(parent, name.c_str(), 0, type,
                                    data.empty() ? nullptr : data.data(),
                                    static_cast<DWORD>(data.size()));
        if (st != ERROR_SUCCESS)
            all_ok = false;
    }

    uint32_t subs = 0;
    if (!r.U32(subs) || subs > 4096)
        return false;

    for (uint32_t i = 0; i < subs; i++) {
        std::wstring name;
        std::vector<BYTE> child;
        if (!r.Str(name) || !r.Blob(child))
            return false;

        HKEY key = nullptr;
        if (RegCreateKeyExW(parent, name.c_str(), 0, nullptr, 0,
                            KEY_WRITE | KEY_CREATE_SUB_KEY | KEY_WOW64_64KEY, nullptr, &key, nullptr) != ERROR_SUCCESS) {
            all_ok = false;
            continue;
        }
        bool ok = ImportKey(key, child);
        RegCloseKey(key);
        if (!ok)
            all_ok = false;
    }
    return r.ok && all_ok;
}

} // namespace

std::wstring JournalRoot(void)
{
    wchar_t *programData = nullptr;
    std::wstring root;

    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramData, 0, nullptr, &programData))) {
        root = programData;
        CoTaskMemFree(programData);
    }
    if (root.empty()) {
        wchar_t buf[MAX_PATH]{};
        GetEnvironmentVariableW(L"ProgramData", buf, MAX_PATH);
        root = buf;
    }
    if (root.empty())
        return std::wstring();

    std::wstring dir = root + L"\\FavSpoofer";
    CreateDirectoryW(dir.c_str(), nullptr);
    dir += L"\\journal";
    CreateDirectoryW(dir.c_str(), nullptr);
    return dir;
}

bool JournalWrite(const wchar_t *name, const void *data, size_t len)
{
    std::wstring root = JournalRoot();
    if (root.empty())
        return false;

    std::wstring path = root + L"\\" + name;
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE)
        return false;

    DWORD wrote = 0;
    BOOL ok = WriteFile(h, data, static_cast<DWORD>(len), &wrote, nullptr);
    CloseHandle(h);
    return ok && wrote == len;
}

bool JournalRead(const wchar_t *name, std::vector<BYTE> &out)
{
    std::wstring root = JournalRoot();
    if (root.empty())
        return false;

    std::wstring path = root + L"\\" + name;
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE)
        return false;

    DWORD size = GetFileSize(h, nullptr);
    if (size == INVALID_FILE_SIZE || size > (16u << 20)) {
        CloseHandle(h);
        return false;
    }

    out.assign(size, 0);
    DWORD got = 0;
    BOOL ok = ReadFile(h, out.data(), size, &got, nullptr);
    CloseHandle(h);
    if (!ok || got != size) {
        out.clear();
        return false;
    }
    return true;
}

bool JournalExists(const wchar_t *name)
{
    std::wstring root = JournalRoot();
    if (root.empty())
        return false;
    return GetFileAttributesW((root + L"\\" + name).c_str()) != INVALID_FILE_ATTRIBUTES;
}

bool JournalRemove(const wchar_t *name)
{
    std::wstring root = JournalRoot();
    if (root.empty())
        return false;
    return DeleteFileW((root + L"\\" + name).c_str()) != FALSE;
}

bool JournalSaveRegistry(HKEY root, const wchar_t *sub, const wchar_t *name, std::wstring &err)
{
    /* First write wins, always. If the journal for this tree is already on
     * disk it was captured before the first spoof; capturing again now would
     * store the spoofed tree and Restore would put the spoof back. The caller
     * gets success because from its point of view the original is safe. */
    if (JournalExists(name))
        return true;

    HKEY key = nullptr;
    if (RegOpenKeyExW(root, sub, 0, KEY_READ | KEY_WOW64_64KEY, &key) != ERROR_SUCCESS) {
        err = L"registry key not readable";
        return false;
    }

    std::vector<BYTE> blob;
    PushU32(blob, kRegMagic);
    PushU32(blob, kRegVersion);
    PushStr(blob, sub);
    ExportKey(key, blob, 0);
    RegCloseKey(key);

    if (!JournalWrite(name, blob.data(), blob.size())) {
        err = L"journal write failed";
        return false;
    }
    return true;
}

bool JournalRestoreRegistry(HKEY root, const wchar_t *name, std::wstring &err)
{
    std::vector<BYTE> blob;
    if (!JournalRead(name, blob)) {
        err = L"no journal for that vector";
        return false;
    }

    Reader r{blob.data(), blob.size()};
    uint32_t magic = 0, version = 0;
    std::wstring sub;
    if (!r.U32(magic) || magic != kRegMagic || !r.U32(version) || version != kRegVersion ||
        !r.Str(sub)) {
        err = L"journal is corrupt or from an older build";
        return false;
    }

    // Recreate from scratch so a key that gained values after the spoof does
    // not survive next to the restored originals.
    RegDeleteTreeW(root, sub.c_str());

    HKEY key = nullptr;
    if (RegCreateKeyExW(root, sub.c_str(), 0, nullptr, 0,
                        KEY_ALL_ACCESS | KEY_WOW64_64KEY, nullptr, &key, nullptr) != ERROR_SUCCESS) {
        err = L"could not recreate the registry key";
        return false;
    }

    bool ok = ImportKey(key, std::vector<BYTE>(blob.begin() + r.o, blob.end()));
    RegCloseKey(key);

    if (!ok) {
        err = L"restore was rejected part way through";
        return false;
    }
    JournalRemove(name);
    return true;
}
