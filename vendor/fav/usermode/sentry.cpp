#include "usermode.h"
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

/* Seeded analytics identity.
 *
 * Sentry's native SDK writes a UUID per installation and Unity's Sentry package
 * writes another one per DSN. Both survive a trace clean because the cleaner
 * removes the directories and the SDK mints a fresh random one on the next
 * launch - which means the new id is random, not controlled, and it changes
 * again the next time the tree is cleaned.
 *
 * This writes the id from the machine seed instead, so the id after a clean is
 * a value the operator holds rather than a coin flip, and it stays the same
 * until the identity is regenerated. All three storage shapes the SDKs use are
 * covered:
 *
 *   %LOCALAPPDATA%\Sentry\.installation       UTF-16, uppercase
 *   %APPDATA%\Sentry\.installation            UTF-16, uppercase
 *   LocalLow\<game>\.installation             ASCII, lowercase
 *   LocalLow\<game>\.sentry-native\installation_id   uuid + 32 hex, newline
 *   LocalLow\<game>\.sentry-native\settings.dat      GUID at offset 24
 *   LocalLow\<game>\Sentry\<dsn>\.installation       ASCII, lowercase
 *
 * The game tree is only touched when it exists, so the tool stays honest on a
 * machine that has never run the game. */

namespace {

constexpr wchar_t kGameTree[] = L"\\AppData\\LocalLow\\Kefir\\Rob Run";

std::wstring Env(const wchar_t *name)
{
    wchar_t buf[MAX_PATH]{};
    if (!GetEnvironmentVariableW(name, buf, MAX_PATH))
        return std::wstring();
    return buf;
}

bool EnsureDir(const std::wstring &path)
{
    DWORD attr = GetFileAttributesW(path.c_str());
    if (attr != INVALID_FILE_ATTRIBUTES)
        return (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;

    size_t cut = path.find_last_of(L'\\');
    if (cut != std::wstring::npos && cut > 2)
        EnsureDir(path.substr(0, cut));

    return CreateDirectoryW(path.c_str(), nullptr) != FALSE;
}

bool WriteBytes(const std::wstring &path, const void *data, size_t len)
{
    size_t cut = path.find_last_of(L'\\');
    if (cut == std::wstring::npos)
        return false;
    if (!EnsureDir(path.substr(0, cut)))
        return false;

    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE)
        return false;

    DWORD wrote = 0;
    BOOL ok = WriteFile(h, data, static_cast<DWORD>(len), &wrote, nullptr);
    CloseHandle(h);
    return ok && wrote == len;
}

bool WriteAscii(const std::wstring &path, const std::string &text)
{
    return WriteBytes(path, text.data(), text.size());
}

bool WriteUtf16(const std::wstring &path, const std::wstring &text)
{
    return WriteBytes(path, text.data(), text.size() * sizeof(wchar_t));
}

std::wstring Widen(const std::string &text)
{
    std::wstring out;
    out.reserve(text.size());
    for (char c : text)
        out.push_back(static_cast<wchar_t>(static_cast<unsigned char>(c)));
    return out;
}

std::string ToLowerAscii(const std::wstring &text)
{
    std::string out;
    out.reserve(text.size());
    for (wchar_t c : text) {
        char ch = static_cast<char>(c);
        if (ch >= 'A' && ch <= 'F')
            ch = static_cast<char>(ch - 'A' + 'a');
        out.push_back(ch);
    }
    return out;
}

std::wstring ToUpperWide(const std::wstring &text)
{
    std::wstring out = text;
    for (wchar_t &c : out) {
        if (c >= L'a' && c <= L'f')
            c = static_cast<wchar_t>(c - L'a' + L'A');
    }
    return out;
}

std::string Hex32(const std::wstring &seed, const wchar_t *tag)
{
    static const char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(32);
    for (int block = 0; block < 2; block++) {
        const uint64_t v = IdentityMix(std::wstring(tag) + L"|" + seed,
                                       0x5E47A11ULL + static_cast<uint64_t>(block));
        for (int i = 0; i < 16; i++)
            out.push_back(kHex[(v >> ((i % 16) * 4)) & 0xF]);
    }
    return out;
}

/* sentry-native's settings.dat is a flat binary record: magic "sdPC", a
 * version, then the SDK's GUID at offset 24. Rewriting only those 16 bytes
 * keeps the file readable by the SDK version that created it. */
bool PatchSettingsDat(const std::wstring &path, const BYTE guid[16])
{
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE)
        return false;

    BYTE buf[64]{};
    DWORD got = 0;
    BOOL ok = ReadFile(h, buf, sizeof(buf), &got, nullptr);
    if (!ok || got < 40 || memcmp(buf, "sdPC", 4) != 0) {
        CloseHandle(h);
        return false;
    }

    SetFilePointer(h, 24, nullptr, FILE_BEGIN);
    DWORD wrote = 0;
    ok = WriteFile(h, guid, 16, &wrote, nullptr);
    CloseHandle(h);
    return ok && wrote == 16;
}

// Same record, written from scratch when the cleaner removed the tree. The
// header is the one sentry-native itself wrote on this machine (version 1,
// one settings record); the GUID is ours.
bool WriteSettingsDat(const std::wstring &path, const BYTE guid[16])
{
    BYTE buf[40] = { 's', 'd', 'P', 'C', 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0,
                     0, 0, 0, 0, 0, 0, 0, 0 };
    memcpy(buf + 24, guid, 16);
    return WriteBytes(path, buf, sizeof(buf));
}

void SeedSentryRoot(const std::wstring &root, const std::wstring &guidUpper, int &files)
{
    if (root.empty())
        return;
    // Only the storage the SDK already created - a machine with no Sentry
    // history should not sprout one.
    if (GetFileAttributesW(root.c_str()) == INVALID_FILE_ATTRIBUTES)
        return;
    if (WriteUtf16(root + L"\\.installation", guidUpper))
        files++;
}

void SeedGameTree(const std::wstring &profile, const std::wstring &gameInstall,
                  const std::string &guidLower, const std::string &hex,
                  const BYTE guidBytes[16], int &files)
{
    if (profile.empty() || gameInstall.empty())
        return;

    // The cleaner removes this tree, so seeding has to be able to recreate it.
    // It is only recreated when the game itself is installed: a machine that
    // never ran Rob Run does not get a Kefir profile invented for it.
    const std::wstring tree = profile + kGameTree;
    if (!EnsureDir(tree))
        return;

    if (WriteAscii(tree + L"\\.installation", guidLower))
        files++;

    const std::wstring native = tree + L"\\.sentry-native";
    EnsureDir(native);

    const std::string id = guidLower + "\n" + hex + "\n";
    if (WriteAscii(native + L"\\installation_id", id))
        files++;

    if (!PatchSettingsDat(native + L"\\settings.dat", guidBytes) &&
        WriteSettingsDat(native + L"\\settings.dat", guidBytes))
        files++;

    // One .installation per DSN directory the Unity package created.
    const std::wstring dsnRoot = tree + L"\\Sentry";
    WIN32_FIND_DATAW fd{};
    HANDLE find = FindFirstFileW((dsnRoot + L"\\*").c_str(), &fd);
    if (find == INVALID_HANDLE_VALUE)
        return;

    do {
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
            continue;
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
            continue;

        if (WriteAscii(dsnRoot + L"\\" + fd.cFileName + L"\\.installation", guidLower))
            files++;
    } while (FindNextFileW(find, &fd) != FALSE);

    FindClose(find);
}

} // namespace

bool SentrySeedIdentity(const SPOOF_PROFILE &p, const std::wstring &gameInstall,
                       std::wstring &detail)
{
    const std::wstring seed = p.MachineGuid[0] ? p.MachineGuid : L"unseeded";

    const std::wstring globalUpper =
        ToUpperWide(IdentityGuid(L"sentry-global", seed));
    const std::string localLower =
        ToLowerAscii(IdentityGuid(L"sentry-game", seed));

    BYTE settingsGuid[16];
    IdentityGuidBytes(L"sentry-settings", seed, settingsGuid);

    int files = 0;
    SeedSentryRoot(Env(L"LOCALAPPDATA") + L"\\Sentry", globalUpper, files);
    SeedSentryRoot(Env(L"APPDATA") + L"\\Sentry", globalUpper, files);
    SeedGameTree(Env(L"USERPROFILE"), gameInstall, localLower,
                 Hex32(seed, L"sentry-run"), settingsGuid, files);

    if (!files) {
        detail = L"no Sentry storage to seed - the game is not installed yet";
        return false;
    }

    detail = L"installation id seeded - " + std::to_wstring(files) +
             L" files, game id " + Widen(localLower.substr(0, 8)) + L"...";
    return true;
}

bool SentryRestoreIdentity(std::wstring &detail)
{
    std::vector<std::wstring> paths;
    const std::wstring local = Env(L"LOCALAPPDATA");
    const std::wstring roam  = Env(L"APPDATA");
    const std::wstring prof  = Env(L"USERPROFILE");

    if (!local.empty())
        paths.push_back(local + L"\\Sentry\\.installation");
    if (!roam.empty())
        paths.push_back(roam + L"\\Sentry\\.installation");
    if (!prof.empty()) {
        const std::wstring tree = prof + kGameTree;
        paths.push_back(tree + L"\\.installation");
        paths.push_back(tree + L"\\.sentry-native\\installation_id");
    }

    int removed = 0;
    for (const std::wstring &path : paths) {
        if (DeleteFileW(path.c_str()))
            removed++;
    }

    detail = removed ? L"seeded Sentry ids removed - the SDK mints fresh ones"
                     : L"no seeded Sentry ids on disk";
    return removed > 0;
}
