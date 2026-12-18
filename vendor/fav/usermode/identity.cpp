#include "usermode.h"
#include "hwid_corpus.hpp"
#include <bcrypt.h>
#include <array>
#include <random>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <vector>

namespace {

const char kUpper[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const char kHex[]   = "0123456789ABCDEF";

void FillAscii(char *dst, size_t cap, const char *alphabet, size_t alphaLen,
               std::mt19937_64 &rng, size_t count)
{
    if (count >= cap)
        count = cap - 1;
    for (size_t i = 0; i < count; i++)
        dst[i] = alphabet[rng() % alphaLen];
    dst[count] = 0;
}

void MakeDiskSerial(char *dst, size_t cap, std::mt19937_64 &rng)
{
    static const char *prefixes[] = {
        "WD-WCC", "WD-WMC", "S3Z", "Z1D", "2FGH", "50026B72", "ST", "CT"
    };
    const size_t prefixCount = sizeof(prefixes) / sizeof(prefixes[0]);
    const char *prefix = prefixes[rng() % prefixCount];
    size_t prefixLen = strlen(prefix);
    size_t total = prefixLen + 8 + (rng() % 5);

    if (total >= cap)
        total = cap - 1;

    memcpy(dst, prefix, prefixLen);
    FillAscii(dst + prefixLen, cap - prefixLen, kUpper, sizeof(kUpper) - 1,
              rng, total - prefixLen);
}

void MakeSmbiosSerial(char *dst, size_t cap, std::mt19937_64 &rng)
{
    FillAscii(dst, cap, kUpper, sizeof(kUpper) - 1, rng, 10 + (rng() % 4));
}

bool ReadBiosRegAscii(const wchar_t *valueName, char *out, size_t cap)
{
    if (!out || cap < 2)
        return false;
    out[0] = 0;

    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS",
                      0, KEY_READ, &key) != ERROR_SUCCESS)
        return false;

    wchar_t wbuf[128]{};
    DWORD cb = sizeof(wbuf);
    DWORD type = 0;
    LSTATUS st = RegQueryValueExW(key, valueName, nullptr, &type,
                                  reinterpret_cast<LPBYTE>(wbuf), &cb);
    RegCloseKey(key);

    if (st != ERROR_SUCCESS || type != REG_SZ || wbuf[0] == 0)
        return false;

    size_t i = 0;
    while (wbuf[i] && (i + 1) < cap) {
        out[i] = (wbuf[i] < 128) ? static_cast<char>(wbuf[i]) : '0';
        i++;
    }
    out[i] = 0;
    return i >= 4;
}

void RandomizePreservingFormat(const char *orig, char *dst, size_t cap, std::mt19937_64 &rng)
{
    size_t len = strlen(orig);
    if (len >= cap)
        len = cap - 1;

    size_t alnumCount = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = static_cast<unsigned char>(orig[i]);
        if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))
            alnumCount++;
    }

    /* Keep ~1/3 of leading alphanumeric chars (at least 2, at most 4) as vendor prefix,
     * preserve all separators (-, _, ., etc.), and randomize the rest in-place. */
    size_t keepAlnum = alnumCount / 3;
    if (keepAlnum < 2 && alnumCount >= 4) keepAlnum = 2;
    if (keepAlnum > 4) keepAlnum = 4;

    size_t seenAlnum = 0;
    for (size_t i = 0; i < len; i++) {
        char c = orig[i];
        bool isDigit = (c >= '0' && c <= '9');
        bool isUpper = (c >= 'A' && c <= 'Z');
        bool isLower = (c >= 'a' && c <= 'z');
        if (!isDigit && !isUpper && !isLower) {
            dst[i] = c;
            continue;
        }
        seenAlnum++;
        if (seenAlnum <= keepAlnum) {
            dst[i] = c;
            continue;
        }
        char rep = c;
        for (int attempt = 0; attempt < 4 && rep == c; attempt++) {
            if (isDigit)
                rep = static_cast<char>('0' + (rng() % 10));
            else if (isUpper)
                rep = static_cast<char>('A' + (rng() % 26));
            else
                rep = static_cast<char>('a' + (rng() % 26));
        }
        dst[i] = rep;
    }
    dst[len] = 0;
}

bool ReadFirstDiskSerialAscii(char *out, size_t cap)
{
    if (!out || cap < 2)
        return false;
    out[0] = 0;

    HANDLE h = CreateFileW(L"\\\\.\\PhysicalDrive0", 0,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE)
        return false;

    STORAGE_PROPERTY_QUERY q{};
    q.PropertyId = StorageDeviceProperty;
    q.QueryType = PropertyStandardQuery;
    uint8_t buf[1024]{};
    DWORD bytes = 0;
    bool ok = false;
    if (DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q),
                        buf, sizeof(buf), &bytes, nullptr) &&
        bytes >= sizeof(STORAGE_DEVICE_DESCRIPTOR)) {
        const auto *desc = reinterpret_cast<const STORAGE_DEVICE_DESCRIPTOR *>(buf);
        if (desc->SerialNumberOffset != 0 && desc->SerialNumberOffset < bytes) {
            const char *src = reinterpret_cast<const char *>(buf + desc->SerialNumberOffset);
            size_t len = 0;
            while (src[len] && (desc->SerialNumberOffset + len) < bytes && (len + 1) < cap) {
                out[len] = src[len];
                len++;
            }
            while (len > 0 && (out[len - 1] == ' ' || out[len - 1] == '\t'))
                len--;
            out[len] = 0;
            size_t start = 0;
            while (out[start] == ' ' || out[start] == '\t')
                start++;
            if (start > 0)
                memmove(out, out + start, len - start + 1);
            ok = strlen(out) >= 4;
        }
    }
    CloseHandle(h);
    return ok;
}

void MakePreservedDiskSerial(char *dst, size_t cap, std::mt19937_64 &rng)
{
    char orig[128]{};
    if (ReadFirstDiskSerialAscii(orig, sizeof(orig))) {
        RandomizePreservingFormat(orig, dst, cap, rng);
        return;
    }
    MakeDiskSerial(dst, cap, rng);
}

void MakePreservedBiosSerial(const wchar_t *regValue, char *dst, size_t cap, std::mt19937_64 &rng)
{
    char orig[128]{};
    if (ReadBiosRegAscii(regValue, orig, sizeof(orig))) {
        RandomizePreservingFormat(orig, dst, cap, rng);
        return;
    }
    MakeSmbiosSerial(dst, cap, rng);
}

/* The live Type 1 UUID, in the same canonical form the corpus generator
 * produces. A draw is only accepted when it changes every field a checker
 * reads, and UUID is one of them. */
std::string ReadLiveUuidImpl()
{
    const UINT size = GetSystemFirmwareTable('RSMB', 0, nullptr, 0);
    if (size < 16 || size > 0x40000)
        return {};

    std::vector<uint8_t> raw(size);
    if (GetSystemFirmwareTable('RSMB', 0, raw.data(), size) != size)
        return {};

    const uint8_t *p = raw.data() + 8;
    const uint8_t *end = raw.data() + raw.size();
    while (p + 4 <= end) {
        const uint8_t type = p[0];
        const uint8_t len = p[1];
        if (len < 4 || p + len > end)
            break;
        if (type == 127)
            break;

        const uint8_t *strings = p + len;
        const uint8_t *next = strings;
        while (next + 1 < end && !(next[0] == 0 && next[1] == 0))
            ++next;
        next += 2;
        if (next > end)
            break;

        if (type == 1 && len >= 0x18) {
            const uint8_t *b = p + 8;   // SMBIOS stores the first three groups LE
            char out[40]{};
            std::snprintf(out, sizeof(out),
                "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
                b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6],
                b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
            return out;
        }
        p = next;
    }
    return {};
}

bool SameText(const std::string &a, const char *b)
{
    if (a.empty() || !b || !*b)
        return false;
    return _stricmp(a.c_str(), b) == 0;
}

void WidenAscii(const char *src, wchar_t *dst, size_t cap)
{
    size_t i = 0;
    while (src[i] && (i + 1) < cap) {
        dst[i] = static_cast<wchar_t>(static_cast<unsigned char>(src[i]));
        i++;
    }
    dst[i] = 0;
}

std::mt19937_64 MakeCsprng()
{
    std::array<uint32_t, 8> seed{};
    if (BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(seed.data()),
                        static_cast<ULONG>(seed.size() * sizeof(uint32_t)),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        std::random_device rd;
        for (auto &w : seed)
            w = rd();
    }
    std::seed_seq seq(seed.begin(), seed.end());
    return std::mt19937_64(seq);
}

} // namespace

std::wstring GuidToString(const GUID &g)
{
    wchar_t buf[40];
    swprintf_s(buf, L"%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X",
               g.Data1, g.Data2, g.Data3,
               g.Data4[0], g.Data4[1], g.Data4[2], g.Data4[3],
               g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7]);
    return std::wstring(buf);
}

uint64_t IdentityMix(const std::wstring &text, uint64_t salt)
{
    uint64_t h = 0xCBF29CE484222325ULL ^ salt;
    for (wchar_t c : text) {
        h ^= static_cast<uint64_t>(static_cast<unsigned short>(c));
        h *= 0x100000001B3ULL;
        h ^= h >> 29;
    }

    h += 0x9E3779B97F4A7C15ULL;
    h = (h ^ (h >> 30)) * 0xBF58476D1CE4E5B9ULL;
    h = (h ^ (h >> 27)) * 0x94D049BB133111EBULL;
    return h ^ (h >> 31);
}

void IdentityGuidBytes(const wchar_t *tag, const std::wstring &seed, BYTE out[16])
{
    const std::wstring salted = std::wstring(tag) + L"|" + seed;
    const uint64_t a = IdentityMix(salted, 0x51ED2701ULL);
    const uint64_t b = IdentityMix(salted, 0xA17E5D3BULL);

    GUID g{};
    g.Data1 = static_cast<unsigned long>(a >> 32);
    g.Data2 = static_cast<unsigned short>(a >> 16);
    g.Data3 = static_cast<unsigned short>((a & 0x0FFF) | 0x4000);
    for (int i = 0; i < 8; i++)
        g.Data4[i] = static_cast<unsigned char>(b >> (8 * i));
    g.Data4[0] = static_cast<unsigned char>((g.Data4[0] & 0x3F) | 0x80);

    memcpy(out, &g, 16);
}

std::wstring IdentityGuid(const wchar_t *tag, const std::wstring &seed)
{
    GUID g{};
    IdentityGuidBytes(tag, seed, reinterpret_cast<BYTE *>(&g));
    return GuidToString(g);
}

void MakeFirmwareIds(std::wstring &uuid, std::wstring &cpuSerial)
{
    std::mt19937_64 rng = MakeCsprng();

    GUID g{};
    g.Data1 = static_cast<unsigned long>(rng());
    g.Data2 = static_cast<unsigned short>(rng());
    g.Data3 = static_cast<unsigned short>((rng() & 0x0FFF) | 0x4000);
    for (int i = 0; i < 8; i++)
        g.Data4[i] = static_cast<unsigned char>(rng());
    g.Data4[0] = static_cast<unsigned char>((g.Data4[0] & 0x3F) | 0x80);

    uuid = GuidToString(g);

    wchar_t buf[24];
    uint64_t v = rng() ^ (rng() << 17);
    swprintf_s(buf, L"%016llX", static_cast<unsigned long long>(v));
    cpuSerial = buf;
}

void CopyAscii(char *dst, size_t cap, const std::string &src)
{
    if (!dst || cap == 0)
        return;
    size_t n = src.size();
    if (n >= cap)
        n = cap - 1;
    if (n)
        memcpy(dst, src.data(), n);
    dst[n] = 0;
}

std::string ReadLiveUuid()
{
    return ReadLiveUuidImpl();
}

void MakeProfile(SPOOF_PROFILE &p)
{
    std::mt19937_64 rng = MakeCsprng();

    memset(&p, 0, sizeof(p));

    /* A spoof is only a spoof if the value changed. The corpus carries one
     * coherent machine, but a draw can legitimately collide with the live
     * board on a placeholder (DIY boards ship "Default string" for SKU) or on
     * the AMI BIOS vendor every AIB uses. The draw is therefore scored against
     * the live Type 0/1 strings and redrawn until every field a checker reads
     * is different, so BIOSVendor, BIOSVersion, SystemManufacturer, SystemSKU
     * and the UUID all move in one run. */
    char live_bios_vendor[128]{};
    char live_bios_version[128]{};
    char live_sys_mfg[128]{};
    char live_sys_sku[128]{};
    ReadBiosRegAscii(L"BIOSVendor", live_bios_vendor, sizeof(live_bios_vendor));
    ReadBiosRegAscii(L"BIOSVersion", live_bios_version, sizeof(live_bios_version));
    ReadBiosRegAscii(L"SystemManufacturer", live_sys_mfg, sizeof(live_sys_mfg));
    ReadBiosRegAscii(L"SystemSKU", live_sys_sku, sizeof(live_sys_sku));
    const std::string live_uuid = ReadLiveUuid();

    auto collisions = [&](const hwid_corpus::Identity &id) {
        int hits = 0;
        hits += SameText(id.bios_vendor, live_bios_vendor) ? 1 : 0;
        hits += SameText(id.bios_version, live_bios_version) ? 1 : 0;
        hits += SameText(id.sys_mfg, live_sys_mfg) ? 1 : 0;
        hits += SameText(id.sys_sku, live_sys_sku) ? 1 : 0;
        hits += SameText(id.uuid, live_uuid.c_str()) ? 1 : 0;
        return hits;
    };

    hwid_corpus::Identity identity = hwid_corpus::draw(rng);
    for (int attempt = 0; attempt < 64 && collisions(identity) > 0; ++attempt)
        identity = hwid_corpus::draw(rng);

    CopyAscii(p.BiosVendor, sizeof(p.BiosVendor), identity.bios_vendor);
    CopyAscii(p.BiosVersion, sizeof(p.BiosVersion), identity.bios_version);
    CopyAscii(p.BiosDate, sizeof(p.BiosDate), identity.bios_date);
    CopyAscii(p.SysMfg, sizeof(p.SysMfg), identity.sys_mfg);
    CopyAscii(p.SysProduct, sizeof(p.SysProduct), identity.sys_product);
    CopyAscii(p.SysVersion, sizeof(p.SysVersion), identity.sys_version);
    CopyAscii(p.SysFamily, sizeof(p.SysFamily), identity.sys_family);
    CopyAscii(p.SysSku, sizeof(p.SysSku), identity.sys_sku);
    CopyAscii(p.BoardMfg, sizeof(p.BoardMfg), identity.board_mfg);
    CopyAscii(p.BoardProduct, sizeof(p.BoardProduct), identity.board_product);
    CopyAscii(p.ChassisAsset, sizeof(p.ChassisAsset), identity.chassis_asset);

    CopyAscii(p.SmbiosSystemSerial, sizeof(p.SmbiosSystemSerial), identity.sys_serial);
    CopyAscii(p.SmbiosBaseboardSerial, sizeof(p.SmbiosBaseboardSerial), identity.board_serial);
    CopyAscii(p.SmbiosChassisSerial, sizeof(p.SmbiosChassisSerial), identity.chassis_serial);

    CopyAscii(p.Uuid, sizeof(p.Uuid), identity.uuid);

    p.IdentityValid = 1;

    MakePreservedDiskSerial(p.DiskSerial, sizeof(p.DiskSerial), rng);

    GUID guid{};
    guid.Data1 = static_cast<unsigned long>(rng());
    guid.Data2 = static_cast<unsigned short>(rng());
    guid.Data3 = static_cast<unsigned short>((rng() & 0x0FFF) | 0x4000);
    for (int i = 0; i < 8; i++)
        guid.Data4[i] = static_cast<unsigned char>(rng());
    guid.Data4[0] = static_cast<unsigned char>((guid.Data4[0] & 0x3F) | 0x80);

    std::wstring g = GuidToString(guid);
    wcsncpy_s(p.MachineGuid, g.c_str(), _TRUNCATE);

    wchar_t productId[40];
    swprintf_s(productId, L"%05u-%05u-%05u-AA%03u",
               static_cast<unsigned>(rng() % 100000),
               static_cast<unsigned>(rng() % 100000),
               static_cast<unsigned>(rng() % 100000),
               static_cast<unsigned>(rng() % 1000));
    wcsncpy_s(p.ProductId, productId, _TRUNCATE);

    unsigned serial = static_cast<unsigned>(rng() & 0xFFFFFFFFu);
    swprintf_s(p.VolumeSerial, L"%08X", serial);

    /* Real OUIs only, with the multicast and locally-administered bits clear.
     * A 02:xx:xx address is a software-assigned MAC by definition. */
    memcpy(p.Mac, identity.mac, 6);
    p.MacValid = 1;
    p.Active = 1;
}
