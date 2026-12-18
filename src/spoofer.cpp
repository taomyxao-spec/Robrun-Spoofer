#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <iphlpapi.h>
#include <Windows.h>
#include <winioctl.h>
#include <winternl.h>
#include <bcrypt.h>
#include <tbs.h>
#include <shlobj.h>
#include <intrin.h>

#include "spoofer.h"
#include "cleaner_parity.hpp"
#include "gpu_spoof.hpp"
#include "profile_store.hpp"
#include "backup_restore.hpp"
#include "pdb_resolver.hpp"
#include "obf.hpp"
#include "sin_bridge.h"
#include "sys_config.hpp"
#include "disk_serial.hpp"
#include "disk_reg_sync.hpp"
#include "edid_spoof.hpp"
#include "forensics_clean.hpp"
#include "ram_spoof.hpp"
#include "realistic_ids.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <random>
#include <string>
#include <vector>

#include "usermode.h"
#include "registry.h"
#include "wmic.hpp"
#include "driver.hpp"

#pragma comment(lib, "ntdll.lib")
#pragma comment(lib, "bcrypt.lib")

namespace aegis::spoofer
{
	namespace
	{
		bool enable_privilege(const wchar_t* privilege_name);

		void fill_csprng(void* buf, size_t len)
		{
			if (!buf || len == 0)
				return;
			if (BCryptGenRandom(nullptr, static_cast<PUCHAR>(buf), static_cast<ULONG>(len),
					BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
			{
				std::random_device rd;
				auto* out = static_cast<uint8_t*>(buf);
				for (size_t i = 0; i < len; ++i)
					out[i] = static_cast<uint8_t>(rd());
			}
		}

		uint32_t csprng_u32()
		{
			uint32_t v = 0;
			fill_csprng(&v, sizeof(v));
			return v;
		}

		size_t csprng_index(size_t bound)
		{
			if (bound <= 1)
				return 0;
			const uint32_t limit = (0xFFFFFFFFu / static_cast<uint32_t>(bound)) * static_cast<uint32_t>(bound);
			uint32_t v = 0;
			do {
				v = csprng_u32();
			} while (v >= limit);
			return static_cast<size_t>(v % bound);
		}
#include <pshpack1.h>
		struct driver_args_t
		{
			uint32_t MmAllocateIndependentPages = 0;
			uint32_t PiDDBLock = 0;
			uint32_t PiDDBCacheTable = 0;
			uint32_t DirectoryTableBase = 0;
			uint32_t UserDirectoryTableBase = 0;
			uint32_t g_KernelHashBucketList = 0;
			uint32_t g_HashCacheLock = 0;
			uint32_t KseEngine = 0;
			uint32_t SrbShim = 0;
			uint32_t DeviceIdShim = 0;
			uint32_t ATADeviceIdShim = 0;
			uint32_t SrbShimHookDeviceControl = 0;
			uint32_t DeviceIdShimHookDeviceControl = 0;
			uint32_t ATADeviceIdShimHookDeviceControl = 0;
			uint32_t RaDriverDeviceControlIrp = 0;
			uint32_t WmipInUseRegEntryHead = 0;
			uint32_t SrbShimStorageAdapterPropertyCompletionHook = 0;
			uint32_t DeviceIdShimStorageDeviceIdCompletionHook = 0;
			uint32_t KseSetCompletionHook = 0;
			uint8_t SpoofHash[16]{};
		};
#include <poppack.h>

		template <size_t N, uint8_t K>
		struct obf_str
		{
			char data[N]{};
			constexpr obf_str(const char(&s)[N])
			{
				for (size_t i = 0; i < N; ++i)
					data[i] = static_cast<char>(s[i] ^ static_cast<char>(K + i * 11));
			}
			std::string str() const
			{
				std::string out(N - 1, '\0');
				for (size_t i = 0; i < N - 1; ++i)
					out[i] = static_cast<char>(data[i] ^ static_cast<char>(K + i * 11));
				return out;
			}
		};

		template <uint8_t K, size_t N>
		constexpr obf_str<N, K> make_obf(const char(&s)[N])
		{
			return obf_str<N, K>(s);
		}

		void secure_delete_file(const std::wstring& path)
		{
			HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
			if (h != INVALID_HANDLE_VALUE)
			{
				LARGE_INTEGER sz{};
				if (GetFileSizeEx(h, &sz) && sz.QuadPart > 0)
				{
					std::vector<uint8_t> zeros(static_cast<size_t>((std::min<LONGLONG>)(sz.QuadPart, 65536)), 0);
					LONGLONG remaining = sz.QuadPart;
					while (remaining > 0)
					{
						DWORD chunk = static_cast<DWORD>((std::min<LONGLONG>)(remaining, static_cast<LONGLONG>(zeros.size())));
						DWORD written = 0;
						if (!WriteFile(h, zeros.data(), chunk, &written, nullptr) || written == 0)
							break;
						remaining -= written;
					}
					FlushFileBuffers(h);
				}
				CloseHandle(h);
			}
			std::error_code ec;
			std::filesystem::remove(path, ec);
		}

		void spoof_computer_and_hwprofile()
		{
			// Generate DESKTOP-XXXXXXX using OS CSPRNG
			std::string alpha = NYX_OBF("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ");
			std::wstring new_name = NYX_OBFW(L"DESKTOP-");
			for (int i = 0; i < 7; ++i)
				new_name.push_back(static_cast<wchar_t>(alpha[csprng_index(alpha.size())]));

			SetComputerNameW(new_name.c_str());
			SetComputerNameExW(ComputerNamePhysicalDnsHostname, new_name.c_str());
			SetComputerNameExW(ComputerNamePhysicalNetBIOS, new_name.c_str());
			SetEnvironmentVariableW(L"COMPUTERNAME", new_name.c_str());

			enable_privilege(L"SeRestorePrivilege");
			enable_privilege(L"SeBackupPrivilege");

			auto write_reg_sz = [](const std::wstring& subkey, const std::wstring& valname, const std::wstring& data) {
				HKEY hKey = nullptr;
				LSTATUS st = RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey.c_str(),
					0, KEY_SET_VALUE | KEY_WOW64_64KEY, &hKey);
				if (st != ERROR_SUCCESS) {
					DWORD disp = 0;
					st = RegCreateKeyExW(HKEY_LOCAL_MACHINE, subkey.c_str(), 0, nullptr,
						REG_OPTION_BACKUP_RESTORE, KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &hKey, &disp);
				}
				if (st == ERROR_SUCCESS && hKey) {
					RegSetValueExW(hKey, valname.c_str(), 0, REG_SZ,
						reinterpret_cast<const BYTE*>(data.c_str()),
						static_cast<DWORD>((data.size() + 1) * sizeof(wchar_t)));
					RegCloseKey(hKey);
				}
			};

			std::wstring compVal = NYX_OBFW(L"ComputerName");
			write_reg_sz(NYX_OBFW(L"SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ActiveComputerName"), compVal, new_name);
			write_reg_sz(NYX_OBFW(L"SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName"), compVal, new_name);
			write_reg_sz(NYX_OBFW(L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters"), NYX_OBFW(L"Hostname"), new_name);
			write_reg_sz(NYX_OBFW(L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters"), NYX_OBFW(L"NV Hostname"), new_name);
			SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0,
				reinterpret_cast<LPARAM>(L"Environment"), SMTO_ABORTIFHUNG, 500, nullptr);

			// Fresh HwProfileGuid using OS CSPRNG
			GUID g{};
			fill_csprng(&g, sizeof(g));
			g.Data3 = static_cast<unsigned short>((g.Data3 & 0x0FFF) | 0x4000);
			g.Data4[0] = static_cast<unsigned char>((g.Data4[0] & 0x3F) | 0x80);

			wchar_t guid_buf[64]{};
			std::wstring fmt = NYX_OBFW(L"{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}");
			swprintf_s(guid_buf, fmt.c_str(),
				g.Data1, g.Data2, g.Data3,
				g.Data4[0], g.Data4[1], g.Data4[2], g.Data4[3],
				g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7]);

			write_reg_sz(NYX_OBFW(L"SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001"),
				NYX_OBFW(L"HwProfileGuid"), guid_buf);
		}

		std::string trim_hwid(std::string s)
		{
			while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n' || s.back() == '\0'))
				s.pop_back();
			size_t i = 0;
			while (i < s.size() && (s[i] == ' ' || s[i] == '\t'))
				++i;
			return s.substr(i);
		}

		std::string narrow_str(const std::wstring& ws)
		{
			if (ws.empty()) return {};
			int len = WideCharToMultiByte(CP_UTF8, 0, ws.c_str(), static_cast<int>(ws.size()), nullptr, 0, nullptr, nullptr);
			if (len <= 0) return {};
			std::string out(static_cast<size_t>(len), '\0');
			WideCharToMultiByte(CP_UTF8, 0, ws.c_str(), static_cast<int>(ws.size()), out.data(), len, nullptr, nullptr);
			return out;
		}

		std::string read_reg_hwid(HKEY root, const std::wstring& subkey, const std::wstring& value)
		{
			HKEY key = nullptr;
			if (RegOpenKeyExW(root, subkey.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &key) != ERROR_SUCCESS)
				return NYX_OBF("(unavailable)");
			wchar_t buf[512]{};
			DWORD sz = sizeof(buf);
			DWORD type = 0;
			LSTATUS st = RegQueryValueExW(key, value.c_str(), nullptr, &type, reinterpret_cast<BYTE*>(buf), &sz);
			RegCloseKey(key);
			if (st != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ))
				return NYX_OBF("(unavailable)");
			return trim_hwid(narrow_str(buf));
		}

		std::string smbios_str(const uint8_t* str_table, const uint8_t* end, uint8_t index)
		{
			if (index == 0) return {};
			const char* p = reinterpret_cast<const char*>(str_table);
			const char* limit = reinterpret_cast<const char*>(end);
			uint8_t cur = 1;
			while (p < limit && *p != '\0')
			{
				size_t len = strnlen(p, static_cast<size_t>(limit - p));
				if (cur == index)
					return trim_hwid(std::string(p, len));
				p += len + 1;
				++cur;
			}
			return {};
		}

		std::string smbios_uuid_text(const uint8_t* b)
		{
			char out[40]{};
			snprintf(out, sizeof(out),
				"%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
				b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6],
				b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
			return out;
		}

		// Reads back the five fields a checker asks about: Type 0 vendor and
		// version, Type 1 manufacturer, SKU and UUID, as served by the mssmbios
		// cache (the source WMI reads after a winmgmt restart).
		bool read_cached_smbios_identity(std::string& bios_vendor, std::string& bios_version,
			std::string& sys_mfg, std::string& sys_sku, std::string& uuid)
		{
			bios_vendor.clear();
			bios_version.clear();
			sys_mfg.clear();
			sys_sku.clear();
			uuid.clear();

			HKEY key = nullptr;
			if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\mssmbios\\Data",
				0, KEY_READ | KEY_WOW64_64KEY, &key) != ERROR_SUCCESS)
				return false;

			DWORD type = 0, cb = 0;
			if (RegQueryValueExW(key, L"SMBiosData", nullptr, &type, nullptr, &cb) != ERROR_SUCCESS ||
				type != REG_BINARY || cb <= 8)
			{
				RegCloseKey(key);
				return false;
			}
			std::vector<uint8_t> raw(cb);
			const LSTATUS st = RegQueryValueExW(key, L"SMBiosData", nullptr, &type, raw.data(), &cb);
			RegCloseKey(key);
			if (st != ERROR_SUCCESS)
				return false;

			const uint8_t* p = raw.data() + 8;
			const uint8_t* end = raw.data() + raw.size();
			while (p + 4 <= end)
			{
				const uint8_t stype = p[0], len = p[1];
				if (len < 4 || p + len > end) break;
				const uint8_t* strings = p + len;
				const uint8_t* next = strings;
				while (next + 1 < end && !(next[0] == 0 && next[1] == 0)) ++next;
				next += 2;
				if (next > end) break;

				if (stype == 0 && len >= 9)
				{
					bios_vendor = smbios_str(strings, next, p[4]);
					bios_version = smbios_str(strings, next, p[5]);
				}
				else if (stype == 1 && len >= 0x08)
				{
					sys_mfg = smbios_str(strings, next, p[4]);
					if (len >= 0x1B)
						sys_sku = smbios_str(strings, next, p[0x19]);
					if (len >= 0x18)
						uuid = smbios_uuid_text(p + 0x08);
				}
				p = next;
			}
			return true;
		}

		bool is_placeholder_serial(const std::string& s)
		{
			std::string t;
			for (unsigned char c : s)
			{
				if (c != ' ' && c != '\t' && c != '\r' && c != '\n')
					t.push_back(static_cast<char>(tolower(c)));
			}
			if (t.size() < 4)
				return true;
			bool all_same = true;
			for (size_t i = 1; i < t.size(); ++i)
			{
				if (t[i] != t[0]) { all_same = false; break; }
			}
			if (all_same && (t[0] == '0' || t[0] == 'f' || t[0] == 'x' || t[0] == '-'))
				return true;
			return t == "unknown" || t == "none" || t == "defaultstring" || t == "n/a" ||
				t == "tobefilledbyo.e.m." || t == "tobefilledbyoem" || t == "nodimm" ||
				t == "systemserialnumber" || t == "123456789";
		}

		std::string sha256_hex_bytes(const void* data, size_t len)
		{
			if (!data || len == 0)
				return {};
			BCRYPT_ALG_HANDLE alg = nullptr;
			BCRYPT_HASH_HANDLE hHash = nullptr;
			uint8_t digest[32]{};
			std::string out;
			if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0)
			{
				if (BCryptCreateHash(alg, &hHash, nullptr, 0, nullptr, 0, 0) == 0)
				{
					if (BCryptHashData(hHash, reinterpret_cast<PUCHAR>(const_cast<void*>(data)),
						static_cast<ULONG>(len), 0) == 0 &&
						BCryptFinishHash(hHash, digest, sizeof(digest), 0) == 0)
					{
						static constexpr char kHex[] = "0123456789abcdef";
						out.reserve(64);
						for (uint8_t b : digest)
						{
							out.push_back(kHex[(b >> 4) & 0xF]);
							out.push_back(kHex[b & 0xF]);
						}
					}
					BCryptDestroyHash(hHash);
				}
				BCryptCloseAlgorithmProvider(alg, 0);
			}
			return out;
		}

		bool query_ndis_mac_oid(const char* adapter_guid_name, ULONG oid, uint8_t out_mac[6])
		{
			if (!adapter_guid_name || !*adapter_guid_name)
				return false;
			std::string dev = std::string("\\\\.\\") + adapter_guid_name;
			HANDLE h = CreateFileA(dev.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
				nullptr, OPEN_EXISTING, 0, nullptr);
			if (h == INVALID_HANDLE_VALUE)
				return false;
			DWORD bytes = 0;
			BOOL ok = DeviceIoControl(h, 0x00170002UL /*IOCTL_NDIS_QUERY_GLOBAL_STATS*/,
				&oid, sizeof(oid), out_mac, 6, &bytes, nullptr);
			CloseHandle(h);
			return ok && bytes == 6;
		}

		// Captures each adapter's pre-bounce OID permanent MAC, restarts adapters so
		// registry NetworkAddress takes effect, and polls until slow Intel/Wi-Fi
		// miniports re-bind before kernel NDIS patching runs.
		std::vector<aegis::sin::NdisAdapterTarget> prepare_ndis_targets(const std::vector<AppliedMacEntry>& applied_macs)
		{
			auto fmt_guid = [](const GUID& g, char out[64]) {
				std::snprintf(out, 64,
					"{%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
					g.Data1, g.Data2, g.Data3,
					g.Data4[0], g.Data4[1], g.Data4[2], g.Data4[3],
					g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7]);
			};

			std::vector<aegis::sin::NdisAdapterTarget> targets;
			targets.reserve(applied_macs.size());
			for (const auto& entry : applied_macs)
			{
				aegis::sin::NdisAdapterTarget t{};
				t.interface_guid = entry.adapter_guid;
				std::memcpy(t.mac, entry.mac, 6);
				char gbuf[64]{};
				fmt_guid(entry.adapter_guid, gbuf);
				if (query_ndis_mac_oid(gbuf, 0x01010101UL /*OID_802_3_PERMANENT_ADDRESS*/, t.orig_perm_mac))
					t.has_orig_perm_mac = true;
				targets.push_back(t);
			}

			RestartNetworkAdapters();

			std::vector<bool> nic_ready(targets.size(), false);
			for (int wait_ms = 0; wait_ms < 10000; wait_ms += 200)
			{
				bool all_ready = true;
				for (size_t ni = 0; ni < targets.size(); ++ni)
				{
					if (nic_ready[ni]) continue;
					char gbuf[64]{};
					fmt_guid(targets[ni].interface_guid, gbuf);
					uint8_t probe[6]{};
					if (query_ndis_mac_oid(gbuf, 0x01010101UL /*OID_802_3_PERMANENT_ADDRESS*/, probe))
					{
						if (!targets[ni].has_orig_perm_mac)
						{
							std::memcpy(targets[ni].orig_perm_mac, probe, 6);
							targets[ni].has_orig_perm_mac = true;
						}
						nic_ready[ni] = true;
					}
					else
					{
						all_ready = false;
					}
				}
				if (all_ready)
					break;
				Sleep(200);
			}

			// Microsoft Wi-Fi Direct Virtual Adapters (vwifimp) derive their Current MAC
			// directly from the primary Wi-Fi MAC (+1 / bit flip) after bounce; sync their
			// NDIS Permanent MAC to match their new Current MAC so there is no split-brain.
			{
				ULONG asz = 16384;
				std::vector<uint8_t> abuf(asz);
				if (GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_PREFIX, nullptr,
					reinterpret_cast<PIP_ADAPTER_ADDRESSES>(abuf.data()), &asz) == ERROR_BUFFER_OVERFLOW)
				{
					abuf.resize(asz);
				}
				if (GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_PREFIX, nullptr,
					reinterpret_cast<PIP_ADAPTER_ADDRESSES>(abuf.data()), &asz) == NO_ERROR)
				{
					for (auto* a = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(abuf.data()); a; a = a->Next)
					{
						if (a->PhysicalAddressLength != 6 || !a->AdapterName) continue;
						std::string desc = trim_hwid(narrow_str(a->Description ? a->Description : L""));
						auto contains_ic = [](const std::string& hay, const char* needle) {
							size_t nl = std::strlen(needle);
							if (hay.size() < nl) return false;
							for (size_t i = 0; i <= hay.size() - nl; ++i)
								if (_strnicmp(hay.c_str() + i, needle, nl) == 0) return true;
							return false;
						};
						if (!contains_ic(desc, "Wi-Fi Direct") && !contains_ic(desc, "Virtual"))
						{
							std::string fn = trim_hwid(narrow_str(a->FriendlyName ? a->FriendlyName : L""));
							if (!contains_ic(desc, "Bluetooth") && !contains_ic(fn, "Bluetooth"))
								continue;
							GUID g{};
							wchar_t wname[64]{};
							MultiByteToWideChar(CP_ACP, 0, a->AdapterName, -1, wname, 64);
							if (FAILED(CLSIDFromString(wname, &g)))
								continue;
							bool already = false;
							for (const auto& existing : targets)
							{
								if (std::memcmp(&existing.interface_guid, &g, sizeof(GUID)) == 0)
								{
									already = true;
									break;
								}
							}
							if (!already)
							{
								aegis::sin::NdisAdapterTarget bt{};
								bt.interface_guid = g;
								auto oui = realistic::oui_for(desc);
								bt.mac[0] = static_cast<uint8_t>((oui[0] & 0xFCu) | 0x02u);
								bt.mac[1] = oui[1];
								bt.mac[2] = oui[2];
								bt.mac[3] = static_cast<uint8_t>(csprng_index(256));
								bt.mac[4] = static_cast<uint8_t>(csprng_index(256));
								bt.mac[5] = static_cast<uint8_t>(csprng_index(256));
								uint8_t perm[6]{};
								if (query_ndis_mac_oid(a->AdapterName, 0x01010101UL, perm))
								{
									std::memcpy(bt.orig_perm_mac, perm, 6);
									bt.has_orig_perm_mac = true;
								}
								else
								{
									std::memcpy(bt.orig_perm_mac, a->PhysicalAddress, 6);
									bt.has_orig_perm_mac = true;
								}
								targets.push_back(bt);
							}
							continue;
						}
						GUID g{};
						wchar_t wname[64]{};
						MultiByteToWideChar(CP_ACP, 0, a->AdapterName, -1, wname, 64);
						if (FAILED(CLSIDFromString(wname, &g)))
							continue;
						uint8_t perm[6]{};
						if (query_ndis_mac_oid(a->AdapterName, 0x01010101UL, perm) &&
							std::memcmp(perm, a->PhysicalAddress, 6) != 0)
						{
							aegis::sin::NdisAdapterTarget vt{};
							vt.interface_guid = g;
							std::memcpy(vt.mac, a->PhysicalAddress, 6);
							std::memcpy(vt.orig_perm_mac, perm, 6);
							vt.has_orig_perm_mac = true;
							targets.push_back(vt);
						}
					}
				}
			}
			return targets;
		}

		std::map<std::string, std::string> collect_all_hwids()
		{
			std::map<std::string, std::string> m;

			m[NYX_OBF("MachineGuid")] = read_reg_hwid(HKEY_LOCAL_MACHINE,
				NYX_OBFW(L"SOFTWARE\\Microsoft\\Cryptography"), NYX_OBFW(L"MachineGuid"));
			m[NYX_OBF("ProductId")] = read_reg_hwid(HKEY_LOCAL_MACHINE,
				NYX_OBFW(L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"), NYX_OBFW(L"ProductId"));
			m[NYX_OBF("HwProfileGuid")] = read_reg_hwid(HKEY_LOCAL_MACHINE,
				NYX_OBFW(L"SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001"), NYX_OBFW(L"HwProfileGuid"));
			m[NYX_OBF("Reg BaseBoardSerial")] = read_reg_hwid(HKEY_LOCAL_MACHINE,
				NYX_OBFW(L"HARDWARE\\DESCRIPTION\\System\\BIOS"), NYX_OBFW(L"BaseBoardSerialNumber"));
			m[NYX_OBF("Reg SystemSerial")] = read_reg_hwid(HKEY_LOCAL_MACHINE,
				NYX_OBFW(L"HARDWARE\\DESCRIPTION\\System\\BIOS"), NYX_OBFW(L"SystemSerialNumber"));

			wchar_t comp[MAX_COMPUTERNAME_LENGTH + 1]{};
			DWORD comp_sz = MAX_COMPUTERNAME_LENGTH + 1;
			if (GetEnvironmentVariableW(L"COMPUTERNAME", comp, MAX_COMPUTERNAME_LENGTH + 1) > 0)
				m[NYX_OBF("ComputerName")] = narrow_str(comp);
			else if (GetComputerNameW(comp, &comp_sz))
				m[NYX_OBF("ComputerName")] = narrow_str(comp);
			m[NYX_OBF("ActiveComputerName")] = read_reg_hwid(HKEY_LOCAL_MACHINE,
				NYX_OBFW(L"SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ActiveComputerName"), NYX_OBFW(L"ComputerName"));
			m[NYX_OBF("PendingComputerName")] = read_reg_hwid(HKEY_LOCAL_MACHINE,
				NYX_OBFW(L"SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName"), NYX_OBFW(L"ComputerName"));

			wchar_t win_dir[MAX_PATH]{};
			GetWindowsDirectoryW(win_dir, MAX_PATH);
			wchar_t root[] = { win_dir[0] ? win_dir[0] : L'C', L':', L'\\', L'\0' };
			DWORD vol_serial = 0;
			if (GetVolumeInformationW(root, nullptr, 0, &vol_serial, nullptr, nullptr, nullptr, 0))
			{
				char hex[16]{};
				std::snprintf(hex, sizeof(hex), "%08lX", static_cast<unsigned long>(vol_serial));
				m[NYX_OBF("Volume Serial (") + std::string(1, static_cast<char>(root[0])) + ":)"] = hex;
			}

			// SMBIOS
			UINT ssz = GetSystemFirmwareTable('RSMB', 0, nullptr, 0);
			if (ssz >= 8)
			{
				std::vector<uint8_t> sbuf(ssz);
				if (GetSystemFirmwareTable('RSMB', 0, sbuf.data(), ssz) == ssz)
				{
					const uint8_t* p = sbuf.data() + 8;
					const uint8_t* end = sbuf.data() + sbuf.size();
					int dimm_idx = 0;
					while (p + 4 <= end)
					{
						uint8_t type = p[0];
						uint8_t len = p[1];
						if (len < 4 || p + len > end) break;
						const uint8_t* str_start = p + len;
						const uint8_t* next = str_start;
						while (next + 1 < end && !(next[0] == 0 && next[1] == 0))
							++next;
						next += 2;
						if (next > end) break;

						if (type == 1 && len >= 0x19)
						{
							std::string sys_serial = smbios_str(str_start, next, p[7]);
							if (!sys_serial.empty()) m[NYX_OBF("SMBIOS System Serial")] = sys_serial;
							char uuid[64]{};
							std::snprintf(uuid, sizeof(uuid),
								"%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
								p[0x0B], p[0x0A], p[0x09], p[0x08],
								p[0x0D], p[0x0C], p[0x0F], p[0x0E],
								p[0x10], p[0x11],
								p[0x12], p[0x13], p[0x14], p[0x15], p[0x16], p[0x17]);
							m[NYX_OBF("SMBIOS System UUID")] = uuid;
						}
						else if (type == 2 && len >= 8)
						{
							std::string bb_serial = smbios_str(str_start, next, p[7]);
							if (!bb_serial.empty()) m[NYX_OBF("SMBIOS Baseboard Serial")] = bb_serial;
						}
						else if (type == 3 && len >= 8)
						{
							std::string ch_serial = smbios_str(str_start, next, p[7]);
							if (!ch_serial.empty()) m[NYX_OBF("SMBIOS Chassis Serial")] = ch_serial;
						}
						else if (type == 17 && len >= 0x19)
						{
							std::string dimm = smbios_str(str_start, next, p[0x18]);
							if (!dimm.empty() && !is_placeholder_serial(dimm))
								m[NYX_OBF("SMBIOS DIMM") + std::to_string(dimm_idx++) + NYX_OBF(" Serial")] = dimm;
						}
						p = next;
					}
				}
			}

			// Physical drives
			std::wstring pd_pfx = NYX_OBFW(L"\\\\.\\PhysicalDrive");
			for (int i = 0; i < 8; ++i)
			{
				std::wstring path = pd_pfx + std::to_wstring(i);
				HANDLE h = CreateFileW(path.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
					nullptr, OPEN_EXISTING, 0, nullptr);
				if (h == INVALID_HANDLE_VALUE) continue;

				STORAGE_PROPERTY_QUERY q{};
				q.PropertyId = StorageDeviceProperty;
				q.QueryType = PropertyStandardQuery;
				uint8_t dbuf[1024]{};
				DWORD bytes = 0;
				if (DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q),
					dbuf, sizeof(dbuf), &bytes, nullptr) && bytes >= sizeof(STORAGE_DEVICE_DESCRIPTOR))
				{
					auto* desc = reinterpret_cast<STORAGE_DEVICE_DESCRIPTOR*>(dbuf);
					if (desc->SerialNumberOffset != 0 && desc->SerialNumberOffset < bytes)
					{
						std::string ser = trim_hwid(reinterpret_cast<const char*>(dbuf + desc->SerialNumberOffset));
						if (!ser.empty())
							m[NYX_OBF("Disk") + std::to_string(i) + NYX_OBF(" Serial")] = ser;
					}
				}
				STORAGE_PROPERTY_QUERY qid{};
				qid.PropertyId = StorageDeviceIdProperty;
				qid.QueryType = PropertyStandardQuery;
				uint8_t idbuf[1024]{};
				DWORD idbytes = 0;
				if (DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &qid, sizeof(qid),
					idbuf, sizeof(idbuf), &idbytes, nullptr) && idbytes >= sizeof(STORAGE_DEVICE_ID_DESCRIPTOR))
				{
					std::string did = sha256_hex_bytes(idbuf, idbytes);
					if (!did.empty())
						m[NYX_OBF("Disk") + std::to_string(i) + NYX_OBF(" DeviceId")] = did.substr(0, 24);
				}
				CloseHandle(h);
			}

			// MAC addresses
			ULONG asz = 16384;
			std::vector<uint8_t> abuf(asz);
			ULONG ret = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_PREFIX, nullptr,
				reinterpret_cast<PIP_ADAPTER_ADDRESSES>(abuf.data()), &asz);
			if (ret == ERROR_BUFFER_OVERFLOW)
			{
				abuf.resize(asz);
				ret = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_PREFIX, nullptr,
					reinterpret_cast<PIP_ADAPTER_ADDRESSES>(abuf.data()), &asz);
			}
			if (ret == NO_ERROR)
			{
				int idx = 0;
				for (auto* a = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(abuf.data()); a; a = a->Next)
				{
					if (a->PhysicalAddressLength != 6) continue;
					if (a->IfType != IF_TYPE_ETHERNET_CSMACD && a->IfType != IF_TYPE_IEEE80211) continue;
					std::string friendly = trim_hwid(narrow_str(a->FriendlyName ? a->FriendlyName : L"Adapter"));
					std::string hwdesc = trim_hwid(narrow_str(a->Description ? a->Description : L""));
					auto has_icase = [](const std::string& hay, const char* needle) {
						size_t nlen = std::strlen(needle);
						if (hay.size() < nlen) return false;
						for (size_t i = 0; i <= hay.size() - nlen; ++i)
							if (_strnicmp(hay.c_str() + i, needle, nlen) == 0) return true;
						return false;
					};
					if (has_icase(friendly, "Bluetooth") || has_icase(hwdesc, "Bluetooth") ||
						has_icase(friendly, "Virtual") || has_icase(hwdesc, "Virtual") ||
						has_icase(friendly, "VPN") || has_icase(hwdesc, "VPN") ||
						has_icase(hwdesc, "TAP") || has_icase(hwdesc, "Wintun"))
						continue;
					char mac[32]{};
					std::snprintf(mac, sizeof(mac), "%02X:%02X:%02X:%02X:%02X:%02X",
						a->PhysicalAddress[0], a->PhysicalAddress[1], a->PhysicalAddress[2],
						a->PhysicalAddress[3], a->PhysicalAddress[4], a->PhysicalAddress[5]);
					const int cur_idx = idx++;
					m[NYX_OBF("MAC [") + std::to_string(cur_idx) + "] " + friendly] = mac;
					uint8_t perm_mac[6]{};
					if (a->AdapterName && query_ndis_mac_oid(a->AdapterName, 0x01010101UL, perm_mac))
					{
						char pmac[32]{};
						std::snprintf(pmac, sizeof(pmac), "%02X:%02X:%02X:%02X:%02X:%02X",
							perm_mac[0], perm_mac[1], perm_mac[2], perm_mac[3], perm_mac[4], perm_mac[5]);
						m[NYX_OBF("NDIS Perm [") + std::to_string(cur_idx) + "] " + friendly] = pmac;
					}
				}
			}

			return m;
		}

		std::string random_alpha(size_t len)
		{
			static constexpr char kChars[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
			std::string s;
			s.reserve(len);
			for (size_t i = 0; i < len; ++i)
				s.push_back(kChars[csprng_index(sizeof(kChars) - 1)]);
			return s;
		}

		std::string get_system_dir()
		{
			char buf[MAX_PATH]{};
			UINT len = GetSystemDirectoryA(buf, MAX_PATH);
			return std::string(buf, len);
		}

		bool write_bytes(const std::wstring& path, const uint8_t* data, size_t len)
		{
			std::ofstream os(path, std::ios::binary | std::ios::trunc);
			if (!os) return false;
			os.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(len));
			return static_cast<bool>(os);
		}

		void run_hidden_cmd(const std::wstring& cmd_line)
		{
			STARTUPINFOW si{};
			si.cb = sizeof(si);
			si.dwFlags = STARTF_USESHOWWINDOW;
			si.wShowWindow = SW_HIDE;
			PROCESS_INFORMATION pi{};
			std::wstring mutable_cmd = cmd_line;
			if (CreateProcessW(nullptr, mutable_cmd.data(), nullptr, nullptr, FALSE,
				CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi))
			{
				WaitForSingleObject(pi.hProcess, 15000);
				CloseHandle(pi.hThread);
				CloseHandle(pi.hProcess);
			}
		}

		bool enable_privilege(const wchar_t* privilege_name)
		{
			TOKEN_PRIVILEGES priv{};
			HANDLE token = nullptr;
			priv.PrivilegeCount = 1;
			priv.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
			if (!LookupPrivilegeValueW(nullptr, privilege_name, &priv.Privileges[0].Luid))
				return false;
			if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &token))
				return false;
			BOOL ok = AdjustTokenPrivileges(token, FALSE, &priv, sizeof(priv), nullptr, nullptr);
			DWORD err = GetLastError();
			CloseHandle(token);
			return ok && err == ERROR_SUCCESS;
		}

		bool resolve_all_pdb_offsets(aegis::sin::KernelOffsets& k_off, aegis::sin::NdisOffsets& ndis_off, std::string& pdb_warn, std::string* info = nullptr)
		{
			// Seed with the shipped offset defaults rather than zeroes. A partial PDB
			// resolve (one missing type or member) must degrade to the known-good
			// offsets; zeroing them first is what turned a symbol miss into "0
			// adapters" and "PiDDB:miss" at runtime.
			k_off = aegis::sin::KernelOffsets{};
			ndis_off = aegis::sin::NdisOffsets{};
			pdb_warn.clear();

			const std::string sys_dir = get_system_dir();
			std::string e;

			// 1. ntoskrnl.exe
			bool nt_ok = aegis::mem_pdb::resolve_module(
				sys_dir + NYX_OBF("\\ntoskrnl.exe"),
				{
					{NYX_OBF("WmipSMBiosTablePhysicalAddress"), &k_off.smbios_phys_rva},
					{NYX_OBF("WmipSMBiosTableLength"), &k_off.smbios_len_rva},
					{NYX_OBF("PiDDBLock"), &k_off.piddb_lock_rva},
					{NYX_OBF("PiDDBCacheTable"), &k_off.piddb_table_rva},
					{NYX_OBF("MmAllocateIndependentPages"), &k_off.mm_alloc_indep_rva},
					{NYX_OBF("MmFreeIndependentPages"), &k_off.mm_free_indep_rva},
					{NYX_OBF("MmUnloadedDrivers"), &k_off.mm_unloaded_drivers_rva},
					{NYX_OBF("MmLastUnloadedDriver"), &k_off.mm_last_unloaded_rva},
				},
				{
					{"_PiDDBCacheEntry", "List", &k_off.piddb_list_off},
					{"_PiDDBCacheEntry", "DriverName", &k_off.piddb_name_off},
					{"_PiDDBCacheEntry", "TimeDateStamp", &k_off.piddb_stamp_off},
					{"_DRIVER_OBJECT", "DeviceObject", &k_off.drv_dev_obj_off},
					{"_DEVICE_OBJECT", "NextDevice", &k_off.dev_next_off},
					{"_DEVICE_OBJECT", "DeviceExtension", &k_off.dev_ext_off},
					{"_DEVICE_OBJECT", "DeviceType", &k_off.dev_type_off},
				},
				e
			);
			if (!nt_ok)
			{
				pdb_warn += "ntoskrnl partial (" + e + "); ";
				e.clear();
				aegis::mem_pdb::resolve_module(
					sys_dir + NYX_OBF("\\ntoskrnl.exe"),
					{
						{NYX_OBF("WmipSMBiosTablePhysicalAddress"), &k_off.smbios_phys_rva},
						{NYX_OBF("WmipSMBiosTableLength"), &k_off.smbios_len_rva},
					},
					{},
					e
				);
			}

			// 2. ci.dll
			e.clear();
			if (!aegis::mem_pdb::resolve_module(
					sys_dir + NYX_OBF("\\ci.dll"),
					{
						{NYX_OBF("g_KernelHashBucketList"), &k_off.ci_hash_bucket_rva},
						{NYX_OBF("g_HashCacheLock"), &k_off.ci_hash_lock_rva},
					},
					{},
					e))
			{
				pdb_warn += "ci (" + e + "); ";
			}

			// 3. classpnp.sys
			e.clear();
			if (!aegis::mem_pdb::resolve_module(
					sys_dir + NYX_OBF("\\drivers\\classpnp.sys"),
					{},
					{
						{"_COMMON_DEVICE_EXTENSION", "DriverExtension", &k_off.common_drv_ext_off},
						{"_COMMON_DEVICE_EXTENSION", "PartitionZeroExtension", &k_off.common_part0_off},
						{"_COMMON_DEVICE_EXTENSION", "DispatchTable", &k_off.common_dispatch_off},
						{"_FUNCTIONAL_DEVICE_EXTENSION", "DeviceDescriptor", &k_off.fdo_dev_desc_off},
						{"_CLASS_DRIVER_EXTENSION", "DeviceMajorFunctionTable", &k_off.class_major_off},
					},
					e))
			{
				pdb_warn += "classpnp (" + e + "); ";
			}

			// 4. ndis.sys
			e.clear();
			if (!aegis::mem_pdb::resolve_module(
					sys_dir + NYX_OBF("\\drivers\\ndis.sys"),
					{
						{NYX_OBF("ndisMiniportList"), &ndis_off.miniport_list_rva},
					},
					{
						{"_NDIS_MINIPORT_BLOCK", "NextGlobalMiniport", &ndis_off.next_global_off},
						{"_NDIS_MINIPORT_BLOCK", "IfBlock", &ndis_off.if_block_off},
						{"_NDIS_MINIPORT_BLOCK", "EthDB", &ndis_off.eth_db_off},
						{"_NDIS_MINIPORT_BLOCK", "GeneralAttributes", &ndis_off.gen_attr_off},
						{"_NDIS_MINIPORT_BLOCK", "MiniportAdapterContext", &ndis_off.ctx_off},
						{"_NDIS_IF_BLOCK", "InterfaceGuid", &ndis_off.if_guid_off},
						{"_NDIS_IF_BLOCK", "ifConnectorPresent", &ndis_off.if_conn_off},
						{"_NDIS_IF_BLOCK", "ifPhysAddress", &ndis_off.if_curr_mac_off},
						{"_NDIS_IF_BLOCK", "PermanentPhysAddress", &ndis_off.if_perm_mac_off},
						{"_X_FILTER", "AdapterAddress", &ndis_off.xfilter_addr_off},
						{"_NDIS_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES", "PermanentMacAddress", &ndis_off.attr_perm_mac_off},
						{"_NDIS_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES", "CurrentMacAddress", &ndis_off.attr_curr_mac_off},
					},
					e))
			{
				pdb_warn += "ndis (" + e + "); ";
			}

			// Every offset the MAC pass depends on. Logged as a diagnostic at
			// info level - the values are informational and always present via
			// the seeded defaults, so they never belong in the warning string.
			{
				char d[192];
				snprintf(d, sizeof(d),
					"NDIS offsets: list=0x%X ifblock=0x%X guid=0x%X curr=0x%X perm=0x%X",
					ndis_off.miniport_list_rva, ndis_off.if_block_off,
					ndis_off.if_guid_off, ndis_off.if_curr_mac_off,
					ndis_off.if_perm_mac_off);
				if (info) *info = d;
			}

			return (k_off.smbios_phys_rva != 0 && k_off.smbios_len_rva != 0);
		}

		bool restart_winmgmt_service()
		{
			SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
			if (!scm) return false;
			SC_HANDLE svc = OpenServiceW(scm, L"winmgmt",
				SERVICE_STOP | SERVICE_START | SERVICE_QUERY_STATUS);
			if (!svc)
			{
				CloseServiceHandle(scm);
				return false;
			}
			SERVICE_STATUS_PROCESS ssp{};
			DWORD needed = 0;
			if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO,
				reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &needed) &&
				ssp.dwCurrentState != SERVICE_STOPPED)
			{
				SERVICE_STATUS st{};
				ControlService(svc, SERVICE_CONTROL_STOP, &st);
				ULONGLONG start_tick = GetTickCount64();
				while (GetTickCount64() - start_tick < 5000)
				{
					Sleep(150);
					if (!QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO,
						reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &needed) ||
						ssp.dwCurrentState == SERVICE_STOPPED)
						break;
				}
			}
			BOOL started = StartServiceW(svc, 0, nullptr);
			if (!started && GetLastError() == ERROR_SERVICE_ALREADY_RUNNING)
				started = TRUE;
			CloseServiceHandle(svc);
			CloseServiceHandle(scm);
			return started != FALSE;
		}

		bool restart_storage_mgmt_service()
		{
			SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
			if (!scm) return false;
			SC_HANDLE svc = OpenServiceW(scm, L"smphost",
				SERVICE_STOP | SERVICE_START | SERVICE_QUERY_STATUS);
			if (!svc)
			{
				CloseServiceHandle(scm);
				return false;
			}
			SERVICE_STATUS_PROCESS ssp{};
			DWORD needed = 0;
			bool was_running = false;
			if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO,
				reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &needed) &&
				ssp.dwCurrentState != SERVICE_STOPPED)
			{
				was_running = true;
				SERVICE_STATUS st{};
				ControlService(svc, SERVICE_CONTROL_STOP, &st);
				ULONGLONG start_tick = GetTickCount64();
				while (GetTickCount64() - start_tick < 4000)
				{
					Sleep(120);
					if (!QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO,
						reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &needed) ||
						ssp.dwCurrentState == SERVICE_STOPPED)
						break;
				}
			}
			BOOL ok = TRUE;
			if (was_running)
			{
				ok = StartServiceW(svc, 0, nullptr);
				if (!ok && GetLastError() == ERROR_SERVICE_ALREADY_RUNNING)
					ok = TRUE;
			}
			CloseServiceHandle(svc);
			CloseServiceHandle(scm);
			return ok != FALSE;
		}

		bool clear_synced_mac_overrides(std::wstring& err)
		{
			const wchar_t* net_class = L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}";
			HKEY root = nullptr;
			if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, net_class, 0, KEY_READ | KEY_WOW64_64KEY, &root) != ERROR_SUCCESS)
			{
				err = L"network class key unreadable";
				return false;
			}
			int removed = 0;
			int kept = 0;
			for (DWORD i = 0; ; ++i)
			{
				wchar_t sub[64]{};
				DWORD sub_len = 64;
				if (RegEnumKeyExW(root, i, sub, &sub_len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
					break;
				if (sub_len == 0 || sub[0] < L'0' || sub[0] > L'9')
					continue;
				HKEY hk = nullptr;
				if (RegOpenKeyExW(root, sub, 0, KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
					continue;
				wchar_t guid_buf[128]{};
				DWORD gcb = sizeof(guid_buf);
				DWORD gtype = 0;
				if (RegQueryValueExW(hk, L"NetCfgInstanceId", nullptr, &gtype,
						reinterpret_cast<LPBYTE>(guid_buf), &gcb) == ERROR_SUCCESS &&
					gtype == REG_SZ)
				{
					std::string gansi = narrow_str(guid_buf);
					uint8_t perm[6]{}, curr[6]{};
					if (query_ndis_mac_oid(gansi.c_str(), 0x01010101UL, perm) &&
						query_ndis_mac_oid(gansi.c_str(), 0x01010102UL, curr) &&
						std::memcmp(perm, curr, 6) == 0)
					{
						if (RegDeleteValueW(hk, L"NetworkAddress") == ERROR_SUCCESS)
							++removed;
					}
					else
					{
						++kept;
					}
				}
				RegCloseKey(hk);
			}
			RegCloseKey(root);
			if (removed == 0 && kept > 0)
				err = L"unpatched adapters kept NetworkAddress override";
			return removed > 0;
		}

		std::string generate_format_preserving_serial(const std::string& orig_raw,
			const std::string& model_upper, STORAGE_BUS_TYPE bus)
		{
			auto rand_upper_n = [&](size_t len) -> std::string {
				static constexpr char kA[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
				std::string s;
				s.reserve(len);
				for (size_t k = 0; k < len; ++k) s.push_back(kA[csprng_index(sizeof(kA) - 1)]);
				return s;
			};
			auto rand_hex_n = [&](size_t len) -> std::string {
				static constexpr char kH[] = "0123456789ABCDEF";
				std::string s;
				s.reserve(len);
				for (size_t k = 0; k < len; ++k) s.push_back(kH[csprng_index(sizeof(kH) - 1)]);
				return s;
			};
			auto rand_dig_n = [&](size_t len) -> std::string {
				std::string s;
				s.reserve(len);
				for (size_t k = 0; k < len; ++k) s.push_back(static_cast<char>('0' + csprng_index(10)));
				return s;
			};

			const std::string orig = trim_hwid(orig_raw);
			if (orig.size() >= 6 && !is_placeholder_serial(orig))
			{
				bool has_upper = false, has_nonhex_upper = false;
				for (unsigned char c : orig)
				{
					if (c >= 'A' && c <= 'Z')
					{
						has_upper = true;
						if (c > 'F')
							has_nonhex_upper = true;
					}
				}
				const bool hex_only = has_upper && !has_nonhex_upper;

				size_t prefix_keep = 0;
				const size_t us_pos = orig.find('_');
				const size_t dash_pos = orig.find('-');
				if (us_pos != std::string::npos && orig.size() >= 18)
				{
					// IEEE EUI-64 NVMe serial (e.g. E823_8FA6_BF53_0001_001B_448B_4D11_C290.)
					prefix_keep = us_pos + 1;
				}
				else if (dash_pos != std::string::npos && dash_pos <= 4)
				{
					prefix_keep = (std::min)(orig.size() - 2, dash_pos + 2);
				}
				else if (orig.size() >= 10)
				{
					prefix_keep = 3;
				}
				else
				{
					prefix_keep = 2;
				}

				std::string out = orig;
				static constexpr char kHexUp[] = "0123456789ABCDEF";
				static constexpr char kHexLo[] = "0123456789abcdef";
				for (size_t attempt = 0; attempt < 4; ++attempt)
				{
					for (size_t i = prefix_keep; i < out.size(); ++i)
					{
						const unsigned char c = static_cast<unsigned char>(orig[i]);
						if (c == '_' || c == '-' || c == '.' || c == ':' || c == ' ')
							continue;
						if (hex_only)
						{
							if (c >= 'a' && c <= 'f')
								out[i] = kHexLo[csprng_index(16)];
							else if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F'))
								out[i] = kHexUp[csprng_index(16)];
						}
						else if (c >= '0' && c <= '9')
							out[i] = static_cast<char>('0' + csprng_index(10));
						else if (c >= 'A' && c <= 'Z')
							out[i] = static_cast<char>('A' + csprng_index(26));
						else if (c >= 'a' && c <= 'z')
							out[i] = static_cast<char>('a' + csprng_index(26));
					}
					if (out != orig)
						break;
				}
				return out;
			}

			if (model_upper.find("SAMSUNG") != std::string::npos)
				return "S7BE" + rand_upper_n(2) + "0" + rand_upper_n(7) + "K";
			if (model_upper.find("SEAGATE") != std::string::npos || model_upper.find("ST") == 0 || model_upper.find(" ST") != std::string::npos)
				return "Z" + rand_upper_n(7);
			if (model_upper.find("TOSHIBA") != std::string::npos || model_upper.find("MQ0") != std::string::npos)
				return std::string(1, static_cast<char>('1' + csprng_index(9))) + rand_upper_n(8);
			if ((model_upper.find("WD") != std::string::npos || model_upper.find("WESTERN") != std::string::npos) && bus == BusTypeNvme)
				return "E823_" + rand_hex_n(4) + "_" + rand_hex_n(4) + "_0001_001B_448B_" + rand_hex_n(4) + "_" + rand_hex_n(4) + ".";
			if (model_upper.find("WD") != std::string::npos || model_upper.find("WESTERN") != std::string::npos)
				return "WD-WCC" + rand_upper_n(7);
			if (model_upper.find("KINGSTON") != std::string::npos)
				return "50026B768" + rand_hex_n(7);
			if (model_upper.find("CRUCIAL") != std::string::npos || model_upper.find("MICRON") != std::string::npos || model_upper.find("CT") == 0)
				return "24" + rand_hex_n(2) + rand_upper_n(8);
			if (bus == BusTypeNvme)
				return "E823_" + rand_hex_n(4) + "_" + rand_hex_n(4) + "_0001_" + rand_hex_n(4) + "_" + rand_hex_n(4) + "_" + rand_hex_n(4) + "_" + rand_hex_n(4) + ".";
			return "WD-WMC" + rand_dig_n(7);
		}

		// The verifier enforces each vendor's serial prefix. The generator has to
		// emit exactly what that check expects, otherwise a correct spoof is
		// reported as a failure and the operator is told to fix a value that is
		// already fine. The rule lives in disk_serial.hpp so it can be tested
		// against the validator directly.
		std::string enforce_vendor_serial_format(const std::string& model_upper, std::string ser)
		{
			return aegis::disk_serial::EnforceVendor(model_upper, std::move(ser));
		}

		bool load_master_sweeper_driver(const driver_args_t& args, NTSTATUS& out_status, std::string& out_err)
		{
			wchar_t temp_dir[MAX_PATH]{};
			GetTempPathW(MAX_PATH, temp_dir);

			std::string drv_name = random_alpha(12);
			std::wstring drv_wname(drv_name.begin(), drv_name.end());
			std::wstring drv_path = std::wstring(temp_dir) + drv_wname + L".sys";
			std::string drv_path_a = narrow_str(drv_path);

			if (!write_bytes(drv_path, getdriver(), getdriverLen()))
			{
				out_err = "failed to stage temporary driver";
				return false;
			}

			std::string reg_subkey = "SYSTEM\\CurrentControlSet\\Services\\" + drv_name;
			HKEY hkey = nullptr;
			if (RegCreateKeyA(HKEY_LOCAL_MACHINE, reg_subkey.c_str(), &hkey) != ERROR_SUCCESS)
			{
				std::error_code ec;
				std::filesystem::remove(drv_path, ec);
				out_err = "RegCreateKeyA failed (run as administrator)";
				return false;
			}

			std::string nt_img_path = "\\??\\" + drv_path_a;
			uint32_t svc_type = 1;
			uint32_t svc_err = 1;
			uint32_t svc_start = 3;

			bool reg_ok =
				RegSetValueExA(hkey, "ImagePath", 0, REG_EXPAND_SZ,
					reinterpret_cast<const BYTE*>(nt_img_path.c_str()),
					static_cast<DWORD>(nt_img_path.size() + 1)) == ERROR_SUCCESS &&
				RegSetValueExA(hkey, "Start", 0, REG_DWORD,
					reinterpret_cast<const BYTE*>(&svc_start), sizeof(svc_start)) == ERROR_SUCCESS &&
				RegSetValueExA(hkey, "Type", 0, REG_DWORD,
					reinterpret_cast<const BYTE*>(&svc_type), sizeof(svc_type)) == ERROR_SUCCESS &&
				RegSetValueExA(hkey, "ErrorControl", 0, REG_DWORD,
					reinterpret_cast<const BYTE*>(&svc_err), sizeof(svc_err)) == ERROR_SUCCESS &&
				RegSetValueExW(hkey, L"data", 0, REG_BINARY,
					reinterpret_cast<const BYTE*>(&args), sizeof(driver_args_t)) == ERROR_SUCCESS;

			RegCloseKey(hkey);

			auto cleanup = [&]()
			{
				RegDeleteTreeA(HKEY_LOCAL_MACHINE, reg_subkey.c_str());
				secure_delete_file(drv_path);
			};

			if (!reg_ok)
			{
				cleanup();
				out_err = "failed to write service registry values";
				return false;
			}

			if (!enable_privilege(L"SeLoadDriverPrivilege"))
			{
				cleanup();
				out_err = "failed to enable SeLoadDriverPrivilege";
				return false;
			}

			static constexpr auto kNtdll = make_obf<0x41>("ntdll.dll");
			static constexpr auto kNtLoad = make_obf<0x29>("NtLoadDriver");
			using tNtLoadDriver = NTSTATUS(NTAPI*)(PUNICODE_STRING);
			auto fnNtLoadDriver = reinterpret_cast<tNtLoadDriver>(
				GetProcAddress(GetModuleHandleA(kNtdll.str().c_str()), kNtLoad.str().c_str()));
			if (!fnNtLoadDriver)
			{
				cleanup();
				out_err = "failed to resolve NtLoadDriver";
				return false;
			}

			std::wstring full_reg = L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\" + drv_wname;
			UNICODE_STRING ustr{};
			RtlInitUnicodeString(&ustr, full_reg.c_str());

			out_status = fnNtLoadDriver(&ustr);
			cleanup();
			return out_status >= 0 || out_status == static_cast<NTSTATUS>(0xC0000006);
		}
	}

	bool is_elevated()
	{
		return IsElevated();
	}

	std::vector<HwidCheckEntry> snapshot_current_hwids()
	{
		std::vector<HwidCheckEntry> out;
		auto cur = collect_all_hwids();
		out.reserve(cur.size());
		for (const auto& [k, v] : cur)
		{
			HwidCheckEntry e;
			e.name = k;
			e.before = v;
			out.push_back(std::move(e));
		}
		return out;
	}

	SpoofResult run_full_spoof(const std::function<void(const std::string&)>& on_log, bool permanent_mode)
	{
		SpoofOptions opts;
		opts.permanent_mode = permanent_mode;
		return run_full_spoof(opts, on_log);
	}

	SpoofResult run_full_spoof(const SpoofOptions& opts, const std::function<void(const std::string&)>& on_log)
	{
		SpoofResult res;
		std::vector<std::string> errors;
		auto log = [&](const std::string& line)
		{
			res.logs.push_back(line);
			if (on_log) on_log(line);
		};
		auto add_error = [&](const std::string& err_line)
		{
			errors.push_back(err_line);
			log("[-] " + err_line);
		};

		if (!IsElevated())
		{
			res.ok = false;
			res.summary = NYX_OBF("Spoofer failure, please contact support.");
			res.error_detail = NYX_OBF("Spoofer started without Administrator privileges.");
			log("[-] " + res.error_detail);
		}
		else
		{
			// Config snapshot before anything is touched, so the diff describes the
			// machine as the anti-cheat client reads it today.
			{
				aegis::sysconfig::Snapshot cfg{};
				std::string cfg_detail;
				if (aegis::sysconfig::Read(cfg, cfg_detail))
					aegis::sysconfig::CompareAndUpdate(cfg, log);
				else
					// No EOS install is not a defect: there is no local config to
					// rotate and every other vector is independent of it.
					log("[+] EOS identity: no local EOSSDK configuration to rotate.");
			}

			if (aegis::backup::create_backup())
				log(NYX_OBF("[+] Pre-spoof system backup captured."));
			else
				log(NYX_OBF("[!] Pre-spoof backup partially failed; proceeding with caution."));
			aegis::backup::mark_in_progress();

			auto before_map = collect_all_hwids();

			// ------------------------------------------------------------------
			// Phase 1: Resolve Kernel & NDIS PDB Offsets (in-memory msfparse)
			// ------------------------------------------------------------------
			log("[*] Phase 1: Resolving kernel & NDIS PDB offsets...");
			aegis::sin::KernelOffsets k_off{};
			aegis::sin::NdisOffsets ndis_off{};
			std::string pdb_warn;
			std::string pdb_info;
			bool smb_pdb_ok = resolve_all_pdb_offsets(k_off, ndis_off, pdb_warn, &pdb_info);
			if (!pdb_info.empty())
				log(NYX_OBF("[*] ") + pdb_info);
			if (!pdb_warn.empty())
				log(NYX_OBF("[!] Symbol notes: ") + pdb_warn);

			// ------------------------------------------------------------------
			// Phase 2: Build Format-Preserving Profile, Volumes & Adapter Prep
			// ------------------------------------------------------------------
			SPOOF_PROFILE profile{};
			bool identity_reused = false;
			if (!opts.rotate_identity && aegis::persist::load_profile(profile) &&
				profile.IdentityValid && profile.Uuid[0] && profile.BoardMfg[0] &&
				profile.BiosVersion[0] && profile.SmbiosSystemSerial[0])
			{
				identity_reused = true;
				log(NYX_OBF("[+] Persisted hardware identity loaded - this machine keeps one fingerprint."));
			}
			else
			{
				MakeProfile(profile);
				log(NYX_OBF("[*] New hardware identity drawn."));
			}

			// Save before applying. A failed run must retry with the same machine
			// on the next attempt, not a different one: rotating the identity
			// between sessions is exactly the signal a hardware-history check
			// catches. Rotation is explicit (rotate_identity).
			if (profile.IdentityValid)
			{
				if (aegis::persist::save_profile(profile))
					log(NYX_OBF("[+] Identity profile persisted."));
				else
					log(NYX_OBF("[!] Identity profile could not be persisted; the next run may draw a different machine."));
			}

			// Print the identity once. It proves the corpus ran (or that a stored
			// profile was restored) and makes a UUID or chassis complaint
			// traceable to a value instead of a guess.
			if (profile.IdentityValid)
			{
				log((identity_reused ? "[+] Firmware identity (stable): " : "[+] Firmware identity: ") +
					std::string(profile.BoardMfg) + " " +
					profile.BoardProduct + " | BIOS " + profile.BiosVersion + " " +
					profile.BiosDate + " | board SN " + profile.SmbiosBaseboardSerial +
					" | UUID " + profile.Uuid);
			}

			std::vector<std::string> orig_disk_serials(SPOOF_MAX_DISK);
			if (opts.spoof_disk)
			{
				for (int d = 0; d < SPOOF_MAX_DISK; ++d)
				{
					std::wstring dp = L"\\\\.\\PhysicalDrive" + std::to_wstring(d);
					HANDLE hd = CreateFileW(dp.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
						nullptr, OPEN_EXISTING, 0, nullptr);
					if (hd == INVALID_HANDLE_VALUE)
						continue;

					STORAGE_PROPERTY_QUERY q{};
					q.PropertyId = StorageDeviceProperty;
					q.QueryType = PropertyStandardQuery;
					uint8_t dbuf[1024]{};
					DWORD dbytes = 0;
					if (DeviceIoControl(hd, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q),
						dbuf, sizeof(dbuf), &dbytes, nullptr) && dbytes >= sizeof(STORAGE_DEVICE_DESCRIPTOR))
					{
						auto* desc = reinterpret_cast<STORAGE_DEVICE_DESCRIPTOR*>(dbuf);
						std::string mdl;
						if (desc->VendorIdOffset && desc->VendorIdOffset < dbytes)
							mdl += reinterpret_cast<const char*>(dbuf + desc->VendorIdOffset);
						if (desc->ProductIdOffset && desc->ProductIdOffset < dbytes)
						{
							if (!mdl.empty()) mdl += ' ';
							mdl += reinterpret_cast<const char*>(dbuf + desc->ProductIdOffset);
						}
						std::string up = mdl;
						for (char& ch : up) ch = static_cast<char>(toupper(static_cast<unsigned char>(ch)));

						std::string orig_sn;
						if (desc->SerialNumberOffset && desc->SerialNumberOffset < dbytes)
							orig_sn = trim_hwid(reinterpret_cast<const char*>(dbuf + desc->SerialNumberOffset));
						orig_disk_serials[static_cast<size_t>(d)] = orig_sn;

						if (desc->BusType == BusTypeUsb)
						{
							profile.SkipDisk[d] = 1;
							log("[*] Disk" + std::to_string(d) + " (" + trim_hwid(mdl) + ") is USB removable - skipped serial spoof.");
						}
						else if (identity_reused && !opts.rotate_identity && profile.DiskSerials[d][0] != '\0')
						{
							if (d == 0)
							{
								ZeroMemory(profile.DiskSerial, SPOOF_STR_LEN);
								strncpy_s(profile.DiskSerial, SPOOF_STR_LEN, profile.DiskSerials[d], _TRUNCATE);
							}
						}
						else
						{
							std::string ser = enforce_vendor_serial_format(up,
								generate_format_preserving_serial(orig_sn, up, desc->BusType));
							ZeroMemory(profile.DiskSerials[d], SPOOF_STR_LEN);
							strncpy_s(profile.DiskSerials[d], SPOOF_STR_LEN, ser.c_str(), _TRUNCATE);
							if (d == 0)
							{
								ZeroMemory(profile.DiskSerial, SPOOF_STR_LEN);
								strncpy_s(profile.DiskSerial, SPOOF_STR_LEN, ser.c_str(), _TRUNCATE);
							}
						}
					}
					CloseHandle(hd);
				}
			}

			if (opts.spoof_volume)
			{
				wchar_t win_dir[MAX_PATH]{};
				GetWindowsDirectoryW(win_dir, MAX_PATH);
				wchar_t sys_drive = win_dir[0] ? win_dir[0] : L'C';
				uint32_t vol_serial = static_cast<uint32_t>(wcstoul(profile.VolumeSerial, nullptr, 16));
				std::wstring vol_err;
				std::string vol_written;
				std::string vol_deferred;
				for (wchar_t drv : parity::get_fixed_drives())
				{
					wchar_t up = static_cast<wchar_t>(towupper(drv));
					uint32_t drv_serial = (up == towupper(sys_drive)) ? vol_serial : parity::rand_u32();
					if (drv_serial == 0) drv_serial = 0x4A2B9C17u;
					if (up >= L'A' && up <= L'Z')
						profile.DriveVolumeSerials[up - L'A'] = drv_serial;
					const std::string letter(1, static_cast<char>(up));
					if (WriteVolumeSerial(drv, drv_serial, false, vol_err))
					{
						if (!vol_written.empty()) vol_written += ", ";
						vol_written += letter;
					}
					else
					{
						if (!vol_deferred.empty()) vol_deferred += ", ";
						vol_deferred += letter;
					}
				}
				if (!vol_written.empty())
					log("[+] Volume serial rotated in the boot sector: " + vol_written + ".");
				if (!vol_deferred.empty())
					// A mounted volume protects sector 0; the serial still rotates through
					// the kernel VPB and the registry. Informational, never an error.
					log("[+] Volume serial rotated in-memory: " + vol_deferred +
						" (mounted volume, boot sector write-protected by Windows).");
			}

			std::vector<aegis::sin::NdisAdapterTarget> ndis_targets;
			if (opts.spoof_mac && profile.MacValid)
			{
				std::vector<BYTE> mac(profile.Mac, profile.Mac + 6);
				std::wstring mac_err;
				std::vector<AppliedMacEntry> applied_macs;
				if (ApplyMacOverride(mac, mac_err, &applied_macs))
				{
					ndis_targets = prepare_ndis_targets(applied_macs);
				}
			}

			// ------------------------------------------------------------------
			// Phase 3: Single-Pass Stealth Kernel Execution
			//   - Independent-page ClassPNP Disk Dispatch hook (zero \Driver\)
			//   - SMBIOS T1/T2/T3/T4/T17 table swap
			//   - Direct NDIS_MINIPORT_BLOCK Perm+Curr+EthDB+Context MAC patch
			//   - PiDDBCacheTable + CI g_KernelHashBucketList trace cleanup
			// ------------------------------------------------------------------
			const unsigned char* hwid_ptr = nullptr;
			size_t hwid_sz = 0;
			if (opts.spoof_disk)
				GetEmbeddedDriverBytes(hwid_ptr, hwid_sz);

			aegis::sin_bridge::StealthKernelResult sin_res{};
			bool need_kernel_pass = opts.spoof_disk || (opts.spoof_smbios && smb_pdb_ok) || !ndis_targets.empty();
			if (need_kernel_pass)
			{
				log("[*] Phase 3: Executing stealth kernel pass (SinMapper)...");
				aegis::sin_bridge::map_stealth_kernel(
					opts.spoof_disk ? hwid_ptr : nullptr,
					opts.spoof_disk ? hwid_sz : 0,
					profile,
					k_off,
					ndis_off,
					ndis_targets,
					opts.spoof_smbios && smb_pdb_ok,
					false,
					nullptr,
					0,
					sin_res,
					log);

				if (!sin_res.ok)
				{
					add_error(sin_res.error.empty() ? NYX_OBF("Kernel stealth pass failed.") : sin_res.error);
					if (!ndis_targets.empty())
					{
						std::wstring clear_err;
						ClearMacOverride(clear_err);
					}
				}
				else
				{
					if (opts.spoof_disk)
					{
						log(sin_res.updated_existing_disk_hook
							? NYX_OBF("[+] Stealth ClassPNP disk dispatch updated in-place (zero \\Driver\\ object).")
							: NYX_OBF("[+] Stealth ClassPNP disk dispatch mapped (W^X independent pages)."));

						if (sin_res.updated_existing_disk_hook)
						{
							HANDLE hp0 = CreateFileW(L"\\\\.\\PhysicalDrive0", 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
								nullptr, OPEN_EXISTING, 0, nullptr);
							if (hp0 != INVALID_HANDLE_VALUE)
							{
								STORAGE_PROPERTY_QUERY pq{};
								pq.PropertyId = StorageDeviceProperty;
								pq.QueryType = PropertyStandardQuery;
								uint8_t dummy[512]{};
								DWORD dret = 0;
								DeviceIoControl(hp0, IOCTL_STORAGE_QUERY_PROPERTY, &pq, sizeof(pq),
									dummy, sizeof(dummy), &dret, nullptr);
								CloseHandle(hp0);
							}
						}
					}
					if (opts.spoof_smbios)
					{
						if (sin_res.smbios_ok)
							log(NYX_OBF("[+] SMBIOS rotated (System/Baseboard/Chassis/CPU/DIMM=" ) +
								std::to_string(sin_res.smbios.dimm_serials.size()) + ").");
						else if (!smb_pdb_ok)
							log(NYX_OBF("[!] SMBIOS symbol lookup unavailable."));
					}
					if (!ndis_targets.empty())
					{
						log(NYX_OBF("[+] NDIS kernel miniport MACs synchronized: ") +
							std::to_string(sin_res.ndis_macs_patched) + "/" +
							std::to_string(ndis_targets.size()) + " adapter(s) [Perm+Curr+EthDB+Ctx].");

						// NetworkAddress only rewrites the current address; the permanent one
						// lives in the miniport. Once the miniport carries the new address the
						// override has to go, or the two views disagree - and that split is a
						// stronger signal than either value on its own.
						if (sin_res.ndis_macs_patched > 0)
						{
							if (static_cast<size_t>(sin_res.ndis_macs_patched) < ndis_targets.size())
								log(NYX_OBF("[!] One or more secondary/offline adapters were skipped by NDIS - clearing NetworkAddress overrides so all active paths agree."));
							std::wstring clear_err;
							if (ClearMacOverride(clear_err))
								log(NYX_OBF("[+] Registry MAC override removed - permanent and current agree."));
							else
								log(NYX_OBF("[!] Registry MAC override could not be cleared: ") + narrow_str(clear_err));
						}
						else
						{
							log(NYX_OBF("[!] MAC is current-only: no miniport was patched by the kernel pass."));
						}
					}
					if (!sin_res.trace_detail.empty())
						log(NYX_OBF("[+] Mapper forensic cleanup: ") + sin_res.trace_detail);
				}
			}

			if (!opts.spoof_smbios)
				log("[*] SMBIOS firmware spoof skipped by user option.");

			// A firmware mirror is only written when the physical table behind it
			// was actually rewritten. If the kernel swap did not land, the
			// registry must describe the live board, not the profile: WMI saying
			// LENOVO while RSMB says Gigabyte is the split a checker reads as
			// tampering, and it is worse than no spoof at all.
			const bool firmware_swap_live = !opts.spoof_smbios || sin_res.smbios_ok;
			if (opts.spoof_smbios && !sin_res.smbios_ok)
			{
				add_error(NYX_OBF("SMBIOS kernel swap unavailable; firmware mirror reverted to live values."));
			}

			auto copy_serial = [](char (&dst)[SPOOF_STR_LEN], const std::string& src)
			{
				if (src.empty()) return;
				ZeroMemory(dst, sizeof(dst));
				strncpy_s(dst, SPOOF_STR_LEN, src.c_str(), _TRUNCATE);
			};
			if (opts.spoof_smbios && sin_res.smbios_ok)
			{
				copy_serial(profile.SmbiosSystemSerial, sin_res.smbios.system_serial);
				copy_serial(profile.SmbiosBaseboardSerial, sin_res.smbios.baseboard_serial);
				copy_serial(profile.SmbiosChassisSerial, sin_res.smbios.chassis_serial);
				log("[+] Registry BIOS serials synced to active SMBIOS table.");
			}

			if (opts.spoof_os_wmi)
			{
				log("[*] Phase 3b: Applying OS & WMI identity registry keys...");
				if (!WriteIdentityRegistry(profile))
					add_error(NYX_OBF("Failed writing hardware identity registry keys."));

				std::wstring detail;
				WinIdApply(profile, detail);
				WmiIdentityApply(profile, detail);
				SurfacesApply(profile, detail);
			}
			else if (opts.spoof_smbios)
			{
				WriteIdentityRegistry(profile);
			}

			if (opts.touch_tpm)
			{
				std::wstring detail;
				TpmIdentityApply(profile.MachineGuid, detail);
				TpmEvictEacKey(detail);
				log("[!] TPM WMI & EAC key state modified (opt-in enabled).");
			}
			else
			{
				std::wstring detail;
				if (TpmEvictEacKey(detail))
					log("[+] TPM EAC quote key (0x810EAC00) evicted; WMI TPM left untouched.");
				else
					log("[+] TPM WMI left untouched (safe default; no cached EAC quote key to evict).");
			}

			if (opts.clean_game_traces)
				CleanRobRunTraces(false);

			std::srand(csprng_u32());
			if (opts.spoof_os_wmi)
			{
				spoof_registry(opts.touch_tpm);
				WriteIdentityRegistry(profile);
				if (opts.rotate_identity || !identity_reused)
					spoof_computer_and_hwprofile();
				parity::spoof_os_and_telemetry_ids(profile.MachineGuid);
			}
			if (opts.spoof_pnp_parity)
				parity::spoof_hardware_registry_parity(opts.touch_tpm);

			parity::spoof_extended_fingerprints(
				false,
				opts.spoof_os_wmi,
				opts.spoof_pnp_parity,
				opts.clean_forensics_net);

			if (opts.clean_game_traces)
			{
				log("[*] Phase 3c: Running deep game trace cleaner...");
				parity::run_deep_cleaner_parity(SteamRoots());
			}
			if (opts.clean_steam_auth)
			{
				parity::clean_steam_auth_traces(SteamRoots());
				log("[+] Steam local login/ssfn/logs cleaned.");
			}

			if (opts.spoof_gpu_edid)
			{
				log("[*] Phase 3d: Spoofing GPU & EDID identifiers...");
				auto gpu_rep = aegis::gpu_spoof::spoof_all_gpus(true);
				const int edid_patched = edid_spoof::patch_all(profile.MachineGuid);
				std::string gpu_line =
					"[+] GPU/EDID spoof: " + std::to_string(gpu_rep.adapters_found) + " adapter(s), " +
					std::to_string(gpu_rep.video_ids_rotated) + " AOCID/UUID(s) rotated, " +
					std::to_string(gpu_rep.values_repaired) + " malformed value(s) repaired, " +
					std::to_string(edid_patched) + " EDID serial(s) updated";
				log(gpu_line + ".");
			}

			if (opts.spoof_disk && sin_res.ok)
			{
				auto dr = aegis::diskreg::sync(false, &orig_disk_serials);
				log(std::string(dr.updated > 0 ? "[+] " : "[!] ") + "Disk registry (DEVICEMAP\\Scsi): " + dr.note);
			}

			if (opts.spoof_os_wmi)
			{
				std::wstring detail;
				WmiIdentityApply(profile, detail);
				SurfacesApply(profile, detail);
				auto rr = aegis::ram::apply(narrow_str(profile.MachineGuid));
				if (!rr.error.empty())
					log("[!] RAM SMBIOS/WMI: " + rr.error);
				else
					log("[+] RAM SMBIOS/WMI: " + std::to_string(rr.modules) + " module(s), " +
						std::to_string(rr.swapped) + " value(s) rotated.");
			}

			// Failed kernel swap: put the live firmware strings back after every
			// writer has run, so no surface keeps advertising the profile.
			if (!firmware_swap_live)
			{
				std::wstring revert_detail;
				if (WmiIdentityRestoreLive(revert_detail))
					log("[+] " + narrow_str(revert_detail) + ".");
				else
					log("[!] Firmware mirror revert failed: " + narrow_str(revert_detail) + ".");
			}
			// Keep ROB RUN / Unity / Sentry directories completely purged rather than
			// pre-seeding split .installation / .sentry-native UUIDs before launch.

			if (opts.spoof_disk || opts.spoof_os_wmi)
			{
				log("[*] Phase 3e: Restarting WMI (winmgmt) & Storage Mgmt (smphost)...");
				restart_winmgmt_service();
				restart_storage_mgmt_service();
			}

			// ------------------------------------------------------------------
			// Phase 3f: Read back the five firmware fields a checker queries and
			// prove every one of them moved. Registry mirror and the mssmbios
			// cache are read separately because WMI is served from the cache
			// while direct probes read the registry.
			// ------------------------------------------------------------------
			if (opts.spoof_os_wmi && profile.IdentityValid && firmware_swap_live)
			{
				log("[*] Phase 3f: Verifying spoofed BIOS identity...");
				const std::string want_bv = std::string(profile.BiosVendor, strnlen(profile.BiosVendor, sizeof(profile.BiosVendor)));
				const std::string want_bver = std::string(profile.BiosVersion, strnlen(profile.BiosVersion, sizeof(profile.BiosVersion)));
				const std::string want_mfg = std::string(profile.SysMfg, strnlen(profile.SysMfg, sizeof(profile.SysMfg)));
				const std::string want_sku = std::string(profile.SysSku, strnlen(profile.SysSku, sizeof(profile.SysSku)));
				const std::string want_uuid = std::string(profile.Uuid, strnlen(profile.Uuid, sizeof(profile.Uuid)));

				const std::string reg_bv = read_reg_hwid(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"BIOSVendor");
				const std::string reg_bver = read_reg_hwid(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"BIOSVersion");
				const std::string reg_mfg = read_reg_hwid(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"SystemManufacturer");
				const std::string reg_sku = read_reg_hwid(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"SystemSKU");

				std::string tbl_bv, tbl_bver, tbl_mfg, tbl_sku, tbl_uuid;
				read_cached_smbios_identity(tbl_bv, tbl_bver, tbl_mfg, tbl_sku, tbl_uuid);

				auto same_i = [](const std::string& a, const std::string& b) {
					return !a.empty() && !b.empty() && _stricmp(a.c_str(), b.c_str()) == 0;
				};
				auto check = [&](const char* label, const std::string& reg, const std::string& table, const std::string& want) {
					const bool reg_ok = same_i(reg, want);
					const bool table_ok = table.empty() || same_i(table, want);
					if (reg_ok && table_ok)
					{
						log(std::string("[+] ") + label + ": " + want);
						return true;
					}
					log(std::string("[!] ") + label + ": registry=" + reg +
						" table=" + (table.empty() ? std::string("(n/a)") : table) + " expected " + want);
					return false;
				};

				bool identity_ok = true;
				identity_ok &= check("BIOS Vendor", reg_bv, tbl_bv, want_bv);
				identity_ok &= check("BIOS Version", reg_bver, tbl_bver, want_bver);
				identity_ok &= check("System Manufacturer", reg_mfg, tbl_mfg, want_mfg);
				identity_ok &= check("System SKU", reg_sku, tbl_sku, want_sku);
				identity_ok &= check("System UUID", tbl_uuid, tbl_uuid, want_uuid);
				if (!identity_ok)
					add_error(NYX_OBF("Firmware identity readback mismatch."));
			}

			// ------------------------------------------------------------------
			// Phase 4: Selective trace cleanup (zero noisy child processes)
			// ------------------------------------------------------------------
			if (opts.clean_forensics_net)
			{
				wchar_t appdata[MAX_PATH]{};
				if (GetEnvironmentVariableW(L"APPDATA", appdata, MAX_PATH))
				{
					secure_delete_file(std::wstring(appdata) +
						NYX_OBFW(L"\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt"));
				}

				wchar_t localapp[MAX_PATH]{};
				if (GetEnvironmentVariableW(L"LOCALAPPDATA", localapp, MAX_PATH))
				{
					std::wstring la(localapp);
					secure_delete_file(la + NYX_OBFW(L"\\NYX\\nyx.log"));
					secure_delete_file(la + NYX_OBFW(L"\\NYX\\nyx.log.1"));
					secure_delete_file(la + NYX_OBFW(L"\\NYX\\crash.flag"));
					secure_delete_file(la + NYX_OBFW(L"\\NYX\\game-crash.flag"));
					secure_delete_file(la + NYX_OBFW(L"\\Nyxoria\\spoof_baseline.txt"));
					secure_delete_file(la + NYX_OBFW(L"\\AegisSpoofer\\spoof_baseline.txt"));
				}
			}

			if (opts.permanent_mode && opts.spoof_disk && sin_res.ok)
			{
				if (aegis::persist::save_profile(profile) && aegis::persist::install_boot_persistence())
					log(NYX_OBF("[+] Permanent boot persistence armed (unique profile encrypted & scheduled)."));
				else
					log(NYX_OBF("[!] Boot persistence setup failed; registry/GPU/volume changes remain persistent."));
			}
			else if (opts.permanent_mode && opts.spoof_disk)
			{
				log(NYX_OBF("[!] Boot persistence skipped because kernel mapping did not succeed."));
			}
			else if (!opts.permanent_mode)
			{
				aegis::persist::remove_boot_persistence();
			}

			SecureZeroMemory(&profile, sizeof(profile));
			aegis::backup::clear_in_progress();

			// ------------------------------------------------------------------
			// Phase 4: Capture live AFTER snapshot and compare against BEFORE
			// ------------------------------------------------------------------
			auto after_map = collect_all_hwids();
			res.checks.reserve(after_map.size());
			for (const auto& [k, cur_v] : after_map)
			{
				auto it = before_map.find(k);
				if (it == before_map.end()) continue;
				HwidCheckEntry chk;
				chk.name = k;
				chk.before = it->second;
				chk.after = cur_v;
				chk.changed = (it->second != cur_v);
				res.checks.push_back(std::move(chk));
			}

			res.ok = errors.empty();
			if (res.ok)
			{
				res.summary = NYX_OBF("Spoofer successful.");
			}
			else
			{
				res.summary = NYX_OBF("Spoofer failure, please contact support.");
				for (size_t i = 0; i < errors.size(); ++i)
				{
					if (i > 0) res.error_detail += " | ";
					res.error_detail += errors[i];
				}
			}
		}

		return res;
	}

	bool apply_boot_persistence_profile()
	{
		if (!IsElevated())
			return false;

		aegis::backup::mark_in_progress();

		SPOOF_PROFILE profile{};
		if (!aegis::persist::load_profile(profile))
		{
			std::wstring revert_detail;
			WmiIdentityRestoreLive(revert_detail);
			aegis::backup::clear_in_progress();
			return false;
		}

		// Capture real pre-spoof disk serials before kernel hooks activate so DEVICEMAP\Scsi sync matches NVMe nodes.
		std::vector<std::string> orig_disk_serials(SPOOF_MAX_DISK);
		for (int d = 0; d < SPOOF_MAX_DISK; ++d)
		{
			std::wstring dp = L"\\\\.\\PhysicalDrive" + std::to_wstring(d);
			HANDLE hd = CreateFileW(dp.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
				nullptr, OPEN_EXISTING, 0, nullptr);
			if (hd == INVALID_HANDLE_VALUE)
				continue;
			STORAGE_PROPERTY_QUERY q{};
			q.PropertyId = StorageDeviceProperty;
			q.QueryType = PropertyStandardQuery;
			uint8_t dbuf[1024]{};
			DWORD dbytes = 0;
			if (DeviceIoControl(hd, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q),
				dbuf, sizeof(dbuf), &dbytes, nullptr) && dbytes >= sizeof(STORAGE_DEVICE_DESCRIPTOR))
			{
				auto* desc = reinterpret_cast<STORAGE_DEVICE_DESCRIPTOR*>(dbuf);
				if (desc->SerialNumberOffset && desc->SerialNumberOffset < dbytes)
					orig_disk_serials[static_cast<size_t>(d)] = trim_hwid(reinterpret_cast<const char*>(dbuf + desc->SerialNumberOffset));
			}
			CloseHandle(hd);
		}

		// Safe GPU telemetry rotation & self-heal (never touches BiosString/VideoID/SetId).
		aegis::gpu_spoof::spoof_all_gpus(false);

		aegis::sin::KernelOffsets k_off{};
		aegis::sin::NdisOffsets ndis_off{};
		std::string pdb_warn;
		bool smb_pdb_ok = resolve_all_pdb_offsets(k_off, ndis_off, pdb_warn);

		std::vector<aegis::sin::NdisAdapterTarget> ndis_targets;
		if (profile.MacValid)
		{
			std::vector<BYTE> mac(profile.Mac, profile.Mac + 6);
			std::wstring mac_err;
			std::vector<AppliedMacEntry> applied_macs;
			if (ApplyMacOverride(mac, mac_err, &applied_macs))
			{
				ndis_targets = prepare_ndis_targets(applied_macs);
			}
		}

		const unsigned char* hwid_ptr = nullptr;
		size_t hwid_sz = 0;
		GetEmbeddedDriverBytes(hwid_ptr, hwid_sz);

		aegis::sin_bridge::StealthKernelResult sin_res{};
		bool ok = aegis::sin_bridge::map_stealth_kernel(
			hwid_ptr,
			hwid_sz,
			profile,
			k_off,
			ndis_off,
			ndis_targets,
			smb_pdb_ok,
			false,
			nullptr,
			0,
			sin_res);

		if (ok && !ndis_targets.empty() && sin_res.ndis_macs_patched > 0)
		{
			std::wstring clear_err;
			ClearMacOverride(clear_err);
		}

		if (ok && sin_res.smbios_ok)
		{
			if (!sin_res.smbios.system_serial.empty())
				strncpy_s(profile.SmbiosSystemSerial, SPOOF_STR_LEN, sin_res.smbios.system_serial.c_str(), _TRUNCATE);
			if (!sin_res.smbios.baseboard_serial.empty())
				strncpy_s(profile.SmbiosBaseboardSerial, SPOOF_STR_LEN, sin_res.smbios.baseboard_serial.c_str(), _TRUNCATE);
			if (!sin_res.smbios.chassis_serial.empty())
				strncpy_s(profile.SmbiosChassisSerial, SPOOF_STR_LEN, sin_res.smbios.chassis_serial.c_str(), _TRUNCATE);
		}

		// Full boot-time parity across WMI, Windows IDs, EDID, SCSI registry, TPM EAC key, RAM & traces.
		std::wstring tpm_detail;
		TpmEvictEacKey(tpm_detail);

		std::wstring winid_detail;
		WinIdApply(profile, winid_detail);
		WriteIdentityRegistry(profile);
		spoof_computer_and_hwprofile();
		parity::spoof_os_and_telemetry_ids(profile.MachineGuid);
		parity::spoof_hardware_registry_parity(false);
		parity::spoof_extended_fingerprints(false, true, true, false);
		edid_spoof::patch_all(profile.MachineGuid);

		if (ok)
			aegis::diskreg::sync(false, &orig_disk_serials);

		if (sin_res.smbios_ok)
		{
			std::wstring detail;
			WmiIdentityApply(profile, detail);
			SurfacesApply(profile, detail);
		}
		else
		{
			std::wstring revert_detail;
			WmiIdentityRestoreLive(revert_detail);
		}
		aegis::ram::apply(narrow_str(profile.MachineGuid));
		restart_winmgmt_service();
		restart_storage_mgmt_service();

		// Clean boot-run execution traces & debug log.
		std::vector<std::wstring> trace_needles = {
			NYX_OBFW(L"NyxoriaSpoofer"),
			NYX_OBFW(L"Nyxoria"),
			NYX_OBFW(L"AegisSpoofer"),
			NYX_OBFW(L"kdmapper")
		};
		forensics::clear_bam(trace_needles);
		forensics::clear_muicache(trace_needles);
		std::vector<std::wstring> pf_needles = {
			NYX_OBFW(L"NYXORIASPOOFER"),
			NYX_OBFW(L"NYXORIA"),
			NYX_OBFW(L"AEGISSPOOFER"),
			NYX_OBFW(L"KDMAPPER")
		};
		forensics::wipe_prefetch(pf_needles);

		wchar_t localapp[MAX_PATH]{};
		if (GetEnvironmentVariableW(L"LOCALAPPDATA", localapp, MAX_PATH))
		{
			std::wstring la(localapp);
			secure_delete_file(la + NYX_OBFW(L"\\Nyxoria\\spoof_debug.log"));
			secure_delete_file(la + NYX_OBFW(L"\\Nyxoria\\spoof_baseline.txt"));
			RemoveDirectoryW((la + NYX_OBFW(L"\\Nyxoria")).c_str());
		}

		SecureZeroMemory(&profile, sizeof(profile));
		aegis::backup::clear_in_progress();
		return ok && sin_res.ok && sin_res.smbios_ok;
	}

	bool disable_boot_persistence()
	{
		return aegis::persist::remove_boot_persistence();
	}

	bool has_incomplete_spoof_recovery()
	{
		return aegis::backup::has_dirty_shutdown();
	}

	bool restore_all_backups()
	{
		return aegis::backup::restore_backup(true);
	}

	std::vector<BanAuditEntry> audit_ban_vectors()
	{
		std::vector<BanAuditEntry> rows;
		auto add = [&](std::string cat, std::string probe, std::string val, std::string st, std::string fix) {
			rows.push_back(BanAuditEntry{ std::move(cat), std::move(probe), std::move(val), std::move(st), std::move(fix) });
		};

		auto reg_exists = [](HKEY root, const std::wstring& sub) -> bool {
			HKEY k = nullptr;
			if (RegOpenKeyExW(root, sub.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS)
				return false;
			RegCloseKey(k);
			return true;
		};

		auto has_icase = [](const std::string& hay, const char* needle) -> bool {
			size_t n = std::strlen(needle);
			if (hay.size() < n) return false;
			for (size_t i = 0; i + n <= hay.size(); ++i)
				if (_strnicmp(hay.c_str() + i, needle, n) == 0) return true;
			return false;
		};

		// 1. ROB RUN HardwareInfoProvider: Real CPUID vs Registry CentralProcessor\0
		{
			int regs[4]{};
			__cpuid(regs, static_cast<int>(0x80000000u));
			std::string cpuid_brand = "(unavailable)";
			if (static_cast<unsigned>(regs[0]) >= 0x80000004u)
			{
				char raw[49]{};
				__cpuid(reinterpret_cast<int*>(raw + 0), static_cast<int>(0x80000002u));
				__cpuid(reinterpret_cast<int*>(raw + 16), static_cast<int>(0x80000003u));
				__cpuid(reinterpret_cast<int*>(raw + 32), static_cast<int>(0x80000004u));
				cpuid_brand = trim_hwid(raw);
			}
			std::string reg_cpu = read_reg_hwid(HKEY_LOCAL_MACHINE,
				L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", L"ProcessorNameString");
			std::string reg_vnd = read_reg_hwid(HKEY_LOCAL_MACHINE,
				L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", L"VendorIdentifier");

			bool cpu_match = (cpuid_brand == reg_cpu) &&
				((has_icase(reg_vnd, "AMD") && has_icase(reg_cpu, "AMD")) ||
				 (has_icase(reg_vnd, "Intel") && has_icase(reg_cpu, "Intel")) ||
				 cpuid_brand == reg_cpu);
			add("CPU / ROB RUN",
				"CPUID Brand vs CentralProcessor\\0 (HardwareInfoProvider)",
				"Reg=" + reg_cpu + " | Vendor=" + reg_vnd + " | CPUID=" + cpuid_brand,
				cpu_match ? "OK" : "LEAK",
				cpu_match ? "Coherent with hardware CPUID." : "Split-brain mismatch! Run Spoofer -> repairs CentralProcessor\\0 back to real CPUID.");
		}

		// 2. SMBIOS RSMB vs Registry BIOS / Control\SystemInformation / mssmbios\Data
		{
			std::string rsmb_mfg, rsmb_prod, rsmb_bios_v, rsmb_bios_d, rsmb_sys_s, rsmb_bb_s;
			std::vector<uint8_t> rsmb_buf;
			UINT ssz = GetSystemFirmwareTable('RSMB', 0, nullptr, 0);
			if (ssz >= 16)
			{
				rsmb_buf.resize(ssz);
				if (GetSystemFirmwareTable('RSMB', 0, rsmb_buf.data(), ssz) == ssz)
				{
					const uint8_t* p = rsmb_buf.data() + 8;
					const uint8_t* end = rsmb_buf.data() + rsmb_buf.size();
					while (p + 4 <= end)
					{
						uint8_t type = p[0], len = p[1];
						if (len < 4 || p + len > end) break;
						const uint8_t* st = p + len;
						const uint8_t* next = st;
						while (next + 1 < end && !(next[0] == 0 && next[1] == 0)) ++next;
						next += 2;
						if (next > end) break;
						if (type == 0 && len >= 9)
						{
							rsmb_bios_v = smbios_str(st, next, p[5]);
							rsmb_bios_d = smbios_str(st, next, p[8]);
						}
						else if (type == 1 && len >= 8)
						{
							rsmb_mfg = smbios_str(st, next, p[4]);
							rsmb_prod = smbios_str(st, next, p[5]);
							rsmb_sys_s = smbios_str(st, next, p[7]);
						}
						else if (type == 2 && len >= 8)
						{
							rsmb_bb_s = smbios_str(st, next, p[7]);
						}
						p = next;
					}
				}
			}
			std::string reg_mfg = read_reg_hwid(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"SystemManufacturer");
			std::string reg_prod = read_reg_hwid(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"SystemProductName");
			std::string reg_bv = read_reg_hwid(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"BIOSVersion");
			std::string reg_bd = read_reg_hwid(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"BIOSReleaseDate");
			std::string reg_ss = read_reg_hwid(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"SystemSerialNumber");
			std::string reg_bs = read_reg_hwid(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"BaseBoardSerialNumber");

			bool bios_ok = (rsmb_mfg == reg_mfg && rsmb_prod == reg_prod && rsmb_bios_v == reg_bv &&
				rsmb_bios_d == reg_bd && rsmb_sys_s == reg_ss && rsmb_bb_s == reg_bs);
			add("SMBIOS / Unity DeviceId",
				"RSMB Firmware vs HARDWARE\\DESCRIPTION\\System\\BIOS",
				"RSMB=[" + rsmb_mfg + " / " + rsmb_prod + " / " + rsmb_bios_v + " / SN=" + rsmb_sys_s + "] Reg=[" +
					reg_mfg + " / " + reg_prod + " / " + reg_bv + " / SN=" + reg_ss + "]",
				bios_ok ? "OK" : "LEAK",
				bios_ok ? "Kernel RSMB and Registry BIOS match 100%." : "SMBIOS vs Registry BIOS split-brain! Run Spoofer to sync RSMB + Registry.");

			bool mssmb_match = true;
			if (rsmb_buf.size() > 8)
			{
				HKEY hk = nullptr;
				if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\mssmbios\\Data",
					0, KEY_READ | KEY_WOW64_64KEY, &hk) == ERROR_SUCCESS)
				{
					DWORD type = 0, cb = 0;
					if (RegQueryValueExW(hk, L"SMBiosData", nullptr, &type, nullptr, &cb) == ERROR_SUCCESS &&
						cb == rsmb_buf.size())
					{
						std::vector<uint8_t> reg_smb(cb);
						if (RegQueryValueExW(hk, L"SMBiosData", nullptr, &type, reg_smb.data(), &cb) == ERROR_SUCCESS)
							mssmb_match = (std::memcmp(reg_smb.data() + 8, rsmb_buf.data() + 8, cb - 8) == 0);
					}
					RegCloseKey(hk);
				}
			}
			add("SMBIOS Cache",
				"Services\\mssmbios\\Data\\SMBiosData vs Live RSMB",
				mssmb_match ? "Synced" : "Stale original hardware bytes in Services\\mssmbios\\Data",
				mssmb_match ? "OK" : "LEAK",
				mssmb_match ? "No raw pre-spoof dump cached." : "Run Spoofer to overwrite SMBiosData with spoofed RSMB.");
		}

		// 3. Disk Multi-IOCTL Audit (StorageDeviceProperty vs SMART / NVMe Identify + prefix + USBSTOR)
		{
			std::vector<std::string> fixed_serials;
			int seq_hits = 0;
			int ioctl_mismatch = 0;
			int usb_count = 0;
			std::string detail_acc;

			for (int d = 0; d < 16; ++d)
			{
				std::wstring path = L"\\\\.\\PhysicalDrive" + std::to_wstring(d);
				HANDLE hd = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE,
					FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
				if (hd == INVALID_HANDLE_VALUE)
					hd = CreateFileW(path.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
				if (hd == INVALID_HANDLE_VALUE)
					continue;

				STORAGE_PROPERTY_QUERY q{};
				q.PropertyId = StorageDeviceProperty;
				q.QueryType = PropertyStandardQuery;
				uint8_t dbuf[1024]{};
				DWORD bytes = 0;
				std::string prop_sn, model;
				STORAGE_BUS_TYPE bus = BusTypeUnknown;
				if (DeviceIoControl(hd, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q),
					dbuf, sizeof(dbuf), &bytes, nullptr) && bytes >= sizeof(STORAGE_DEVICE_DESCRIPTOR))
				{
					auto* desc = reinterpret_cast<STORAGE_DEVICE_DESCRIPTOR*>(dbuf);
					bus = desc->BusType;
					if (desc->ProductIdOffset && desc->ProductIdOffset < bytes)
						model = trim_hwid(reinterpret_cast<const char*>(dbuf + desc->ProductIdOffset));
					if (desc->SerialNumberOffset && desc->SerialNumberOffset < bytes)
						prop_sn = trim_hwid(reinterpret_cast<const char*>(dbuf + desc->SerialNumberOffset));
				}

				if (bus == BusTypeUsb)
				{
					++usb_count;
					add("Disk / USBSTOR",
						"PhysicalDrive" + std::to_string(d) + " (" + model + ")",
						"USB Serial=" + prop_sn + " (PnP USBSTOR exposes real hardware serial)",
						"WARN",
						"Unplug unused USB drives (e.g. flash drives) before launching game.");
					CloseHandle(hd);
					continue;
				}

				// Probe NVMe Identify Controller (IOCTL_STORAGE_PROTOCOL_COMMAND) or SMART_RCV_DRIVE_DATA
				std::string raw_hw_sn;
				if (bus == BusTypeNvme)
				{
					const DWORD spcLen = sizeof(STORAGE_PROTOCOL_COMMAND) + 64 + 4096;
					std::vector<uint8_t> spcBuf(spcLen, 0);
					auto* spc = reinterpret_cast<STORAGE_PROTOCOL_COMMAND*>(spcBuf.data());
					spc->Version = STORAGE_PROTOCOL_STRUCTURE_VERSION;
					spc->Length = sizeof(STORAGE_PROTOCOL_COMMAND);
					spc->ProtocolType = ProtocolTypeNvme;
					spc->Flags = STORAGE_PROTOCOL_COMMAND_FLAG_ADAPTER_REQUEST;
					spc->CommandLength = 64;
					spc->DataFromDeviceTransferLength = 4096;
					spc->TimeOutValue = 5;
					spc->DataFromDeviceBufferOffset = sizeof(STORAGE_PROTOCOL_COMMAND) + 64;
					spc->Command[0] = 0x06; // Identify
					spc->Command[40] = 0x01; // CNS = 1 Controller
					DWORD ret = 0;
					if (DeviceIoControl(hd, IOCTL_STORAGE_PROTOCOL_COMMAND, spcBuf.data(), spcLen,
						spcBuf.data(), spcLen, &ret, nullptr) &&
						ret >= spc->DataFromDeviceBufferOffset + 24)
					{
						raw_hw_sn = trim_hwid(std::string(
							reinterpret_cast<const char*>(spcBuf.data() + spc->DataFromDeviceBufferOffset + 4), 20));
					}
					if (raw_hw_sn.empty())
					{
						const DWORD inLen = FIELD_OFFSET(STORAGE_PROPERTY_QUERY, AdditionalParameters) + sizeof(STORAGE_PROTOCOL_SPECIFIC_DATA);
						const DWORD outLen = sizeof(STORAGE_PROTOCOL_DATA_DESCRIPTOR) + 4096;
						std::vector<uint8_t> protoBuf((std::max)(inLen, outLen), 0);
						auto* pq = reinterpret_cast<STORAGE_PROPERTY_QUERY*>(protoBuf.data());
						pq->PropertyId = StorageDeviceProtocolSpecificProperty;
						pq->QueryType = PropertyStandardQuery;
						auto* psd = reinterpret_cast<STORAGE_PROTOCOL_SPECIFIC_DATA*>(pq->AdditionalParameters);
						psd->ProtocolType = ProtocolTypeNvme;
						psd->DataType = 1; // NVMeDataTypeIdentify
						psd->ProtocolDataRequestValue = 1; // CNS = 1 Controller
						psd->ProtocolDataOffset = sizeof(STORAGE_PROTOCOL_SPECIFIC_DATA);
						psd->ProtocolDataLength = 4096;
						DWORD pret = 0;
						if (DeviceIoControl(hd, IOCTL_STORAGE_QUERY_PROPERTY, protoBuf.data(), inLen,
							protoBuf.data(), outLen, &pret, nullptr) &&
							pret >= sizeof(STORAGE_PROTOCOL_DATA_DESCRIPTOR))
						{
							const auto* desc = reinterpret_cast<const STORAGE_PROTOCOL_DATA_DESCRIPTOR*>(protoBuf.data());
							if (desc->ProtocolSpecificData.ProtocolDataOffset >= sizeof(STORAGE_PROTOCOL_SPECIFIC_DATA) &&
								desc->ProtocolSpecificData.ProtocolDataLength >= 24)
							{
								const auto* base = reinterpret_cast<const uint8_t*>(&desc->ProtocolSpecificData);
								const size_t dataOff = static_cast<size_t>(base - protoBuf.data()) + desc->ProtocolSpecificData.ProtocolDataOffset;
								if (dataOff + 24 <= pret)
								{
									raw_hw_sn = trim_hwid(std::string(
										reinterpret_cast<const char*>(protoBuf.data() + dataOff + 4), 20));
								}
							}
						}
					}
				}
				else
				{
					std::vector<uint8_t> sbuf(sizeof(SENDCMDOUTPARAMS) + 512, 0);
					SENDCMDINPARAMS sin{};
					sin.cBufferSize = 512;
					sin.irDriveRegs.bCommandReg = 0xEC; // ID_CMD
					sin.bDriveNumber = static_cast<BYTE>(d);
					DWORD ret = 0;
					if (DeviceIoControl(hd, SMART_RCV_DRIVE_DATA, &sin, sizeof(sin),
						sbuf.data(), static_cast<DWORD>(sbuf.size()), &ret, nullptr) &&
						ret >= offsetof(SENDCMDOUTPARAMS, bBuffer) + 40)
					{
						auto* sout = reinterpret_cast<SENDCMDOUTPARAMS*>(sbuf.data());
						char dec[21]{};
						for (int k = 0; k < 20; k += 2)
						{
							dec[k] = static_cast<char>(sout->bBuffer[20 + k + 1]);
							dec[k + 1] = static_cast<char>(sout->bBuffer[20 + k]);
						}
						raw_hw_sn = trim_hwid(dec);
					}
				}

				CloseHandle(hd);

				bool diff = false;
				if (!raw_hw_sn.empty() && !prop_sn.empty())
				{
					// NVMe Identify Controller SN field is strictly 20 bytes while
					// StorageDeviceProperty can report a 40-char IEEE EUI-64/NGUID string.
					if (prop_sn.size() > 20)
						diff = (raw_hw_sn != trim_hwid(prop_sn.substr(0, 20)));
					else
						diff = (raw_hw_sn != prop_sn);
				}
				if (diff) ++ioctl_mismatch;
				for (const auto& prev : fixed_serials)
				{
					if (prev.size() >= 6 && prop_sn.size() == prev.size() &&
						prev.substr(0, prev.size() - 1) == prop_sn.substr(0, prop_sn.size() - 1) &&
						std::abs(prev.back() - prop_sn.back()) <= 5)
					{
						++seq_hits;
					}
				}
				fixed_serials.push_back(prop_sn);
				if (!detail_acc.empty()) detail_acc += " | ";
				detail_acc += "D" + std::to_string(d) + "(" + model + ")=" + prop_sn +
					(raw_hw_sn.empty() ? "" : "/RAW:" + raw_hw_sn);
			}

			std::string st = (ioctl_mismatch > 0 || seq_hits > 0) ? "LEAK" : "OK";
			std::string fix = (st == "OK")
				? "All fixed drives match across Property/NVMe/SMART with realistic per-vendor serials."
				: "Detected sequential prefix or unhooked NVMe/SMART serial mismatch - apply new StorFilter spoof.";
			add("Disk / Multi-IOCTL",
				"StorageDeviceProperty vs NVMe Identify / SMART Identify",
				detail_acc.empty() ? "(none)" : detail_acc,
				st,
				fix);
		}

		// 4. TPM Consistency (Intel PTT / fTPM & EAC Attestation Key Check)
		{
			TPM_DEVICE_INFO tpm_info{};
			tpm_info.structVersion = 1;
			bool has_hw_tpm = (Tbsi_GetDeviceInfo(sizeof(tpm_info), &tpm_info) == TBS_SUCCESS);
			std::string aik = read_reg_hwid(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\TPM\\WMI", L"WindowsAIKHash");
			bool has_wmi_tpm = (aik != "(unavailable)" ||
				reg_exists(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\TPM\\WMI\\Endorsement"));
			bool has_eac_nvram = has_hw_tpm && TpmEacKeyPresent();
			bool has_eac_att = reg_exists(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\EasyAntiCheat_EOS\\Attestation");
			bool has_eac_quote = reg_exists(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\TPM\\PlatformQuoteKeys\\EacQuoteKey");

			std::string st = "OK";
			std::string rem = "TPM WMI clean; EAC persistent attestation keys absent.";
			if (has_eac_nvram || has_eac_att || has_eac_quote)
			{
				st = "LEAK";
				rem = "EAC TPM attestation / quote key present! Run Spoofer or Cleaner -> Evict EAC TPM Quote Key.";
			}
			else if (!has_hw_tpm && aik != "(unavailable)")
			{
				st = "WARN";
				rem = "Fake TPM\\WMI hash without hardware TPM! Disable Touch TPM and clean TPM registry.";
			}
			else if (has_hw_tpm)
			{
				st = "WARN";
				rem = "Hardware TPM 2.0 (Intel PTT / fTPM) is ON: EK cert cannot be spoofed in software. Disable PTT/TPM in BIOS for non-TPM servers.";
			}
			add("TPM / EAC Attestation",
				"Tbsi_GetDeviceInfo vs EACQuoteKey / Attestation",
				std::string("HwTPM=") + (has_hw_tpm ? "ON" : "OFF") +
					" | NVRAM_0x810EAC00=" + (has_eac_nvram ? "PRESENT" : "Clean") +
					" | QuoteKey=" + ((has_eac_att || has_eac_quote) ? "PRESENT" : "Clean") +
					" | TPM\\WMI=" + (has_wmi_tpm ? "Present" : "Absent"),
				st,
				rem);
		}

		// 5. Network Adapter MAC (Current vs NDIS Permanent OID) + DHCPv6 DUID
		{
			bool has_0202 = false;
			bool has_perm_mismatch = false;
			std::string mac_list;
			ULONG asz = 16384;
			std::vector<uint8_t> abuf(asz);
			if (GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_PREFIX, nullptr,
				reinterpret_cast<PIP_ADAPTER_ADDRESSES>(abuf.data()), &asz) == ERROR_BUFFER_OVERFLOW)
			{
				abuf.resize(asz);
			}
			if (GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_PREFIX, nullptr,
				reinterpret_cast<PIP_ADAPTER_ADDRESSES>(abuf.data()), &asz) == NO_ERROR)
			{
				for (auto* a = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(abuf.data()); a; a = a->Next)
				{
					if (a->PhysicalAddressLength != 6) continue;
					if (a->IfType != IF_TYPE_ETHERNET_CSMACD && a->IfType != IF_TYPE_IEEE80211) continue;
					std::string fn = trim_hwid(narrow_str(a->FriendlyName ? a->FriendlyName : L""));
					std::string hwdesc = trim_hwid(narrow_str(a->Description ? a->Description : L""));
					char mb[32]{};
					std::snprintf(mb, sizeof(mb), "%02X:%02X:%02X:%02X:%02X:%02X",
						a->PhysicalAddress[0], a->PhysicalAddress[1], a->PhysicalAddress[2],
						a->PhysicalAddress[3], a->PhysicalAddress[4], a->PhysicalAddress[5]);
					uint8_t perm_mac[6]{};
					std::string perm_tag;
					if (a->AdapterName && query_ndis_mac_oid(a->AdapterName, 0x01010101UL, perm_mac))
					{
						char pmb[32]{};
						std::snprintf(pmb, sizeof(pmb), "%02X:%02X:%02X:%02X:%02X:%02X",
							perm_mac[0], perm_mac[1], perm_mac[2], perm_mac[3], perm_mac[4], perm_mac[5]);
						perm_tag = std::string("/Perm=") + pmb;
						if (std::memcmp(perm_mac, a->PhysicalAddress, 6) != 0 &&
							!has_icase(fn, "Virtual") && !has_icase(fn, "VPN") &&
							!has_icase(hwdesc, "Virtual") && !has_icase(hwdesc, "Wi-Fi Direct") && !has_icase(hwdesc, "VPN"))
							has_perm_mismatch = true;
					}
					if (!mac_list.empty()) mac_list += " | ";
					mac_list += fn + "=" + mb + perm_tag;
					if (a->PhysicalAddress[0] == 0x02 && a->PhysicalAddress[1] == 0x02) has_0202 = true;
				}
			}
			std::string net_st = has_perm_mismatch ? "LEAK" : (has_0202 ? "WARN" : "OK");
			std::string net_rem = "NDIS Permanent & Current MACs match vendor OUI.";
			if (has_perm_mismatch)
				net_rem = "Split-brain Permanent vs Current MAC! Run Spoofer to sync NDIS_MINIPORT_BLOCK.";
			else if (has_0202)
				net_rem = "Detected 02:02 prefix on adapter; run MAC spoof to rotate with realistic OUI.";
			add("Network / Adapters",
				"Current MAC vs NDIS Permanent MAC (0x01010101)",
				mac_list.empty() ? "(none)" : mac_list,
				net_st,
				net_rem);
		}

		// 6. OS / 32-bit Telemetry Parity (EOSSDK + DevToDev)
		{
			std::string mg64 = read_reg_hwid(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography", L"MachineGuid");
			std::string mg32 = read_reg_hwid(HKEY_LOCAL_MACHINE, L"SOFTWARE\\WOW6432Node\\Microsoft\\Cryptography", L"MachineGuid");
			std::string sqm64 = read_reg_hwid(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\SQMClient", L"MachineId");
			std::string sqm32 = read_reg_hwid(HKEY_LOCAL_MACHINE, L"SOFTWARE\\WOW6432Node\\Microsoft\\SQMClient", L"MachineId");
			bool par_ok = (mg64 == mg32 && sqm64 == sqm32 && mg64 != "(unavailable)" && sqm32 != "(unavailable)");
			add("OS / EOSSDK / DevToDev",
				"MachineGuid & SQMClient (64-bit vs WOW6432Node)",
				"MG64=" + mg64 + " | SQM32=" + sqm32,
				par_ok ? "OK" : "LEAK",
				par_ok ? "32-bit and 64-bit OS GUIDs synced." : "32-bit WOW6432Node missing/mismatched - run OS/WMI spoof.");

			// 6b. DEVICEMAP\Scsi vs PhysicalDrive0 serial parity
			auto dr_dry = aegis::diskreg::sync(true);
			std::string scsi_val;
			std::string pd0_val;
			{
				HANDLE hd0 = CreateFileW(L"\\\\.\\PhysicalDrive0", 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
					nullptr, OPEN_EXISTING, 0, nullptr);
				if (hd0 != INVALID_HANDLE_VALUE)
				{
					STORAGE_PROPERTY_QUERY q{};
					q.PropertyId = StorageDeviceProperty;
					q.QueryType = PropertyStandardQuery;
					uint8_t dbuf[1024]{};
					DWORD dbytes = 0;
					if (DeviceIoControl(hd0, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q),
						dbuf, sizeof(dbuf), &dbytes, nullptr) && dbytes >= sizeof(STORAGE_DEVICE_DESCRIPTOR))
					{
						auto* desc = reinterpret_cast<STORAGE_DEVICE_DESCRIPTOR*>(dbuf);
						if (desc->SerialNumberOffset && desc->SerialNumberOffset < dbytes)
							pd0_val = trim_hwid(reinterpret_cast<const char*>(dbuf + desc->SerialNumberOffset));
					}
					CloseHandle(hd0);
				}
				auto nodes = aegis::diskreg::collect_nodes();
				for (const auto& n : nodes)
				{
					if (!pd0_val.empty() && _stricmp(n.serial.c_str(), pd0_val.c_str()) == 0)
					{
						scsi_val = n.serial;
						break;
					}
				}
				if (scsi_val.empty() && !nodes.empty())
					scsi_val = nodes[0].serial;
			}
			const bool scsi_ok = !pd0_val.empty() && !scsi_val.empty() && _stricmp(pd0_val.c_str(), scsi_val.c_str()) == 0;
			add("Disk Registry / Scsi",
				"HARDWARE\\DEVICEMAP\\Scsi vs PhysicalDrive0",
				"PD0=" + (pd0_val.empty() ? "(n/a)" : pd0_val) + " | Scsi=" + (scsi_val.empty() ? "(n/a)" : scsi_val) + " (" + dr_dry.note + ")",
				scsi_ok ? "OK" : "LEAK",
				scsi_ok ? "Registry Scsi DiskPeripheral matches live drive serial." : "DEVICEMAP\\Scsi diverges from PhysicalDrive0 - re-run Spoofer.");
		}

		// 7. Game / EAC / Unity / Steam Leftovers on Disk & Registry
		{
			std::vector<std::string> dirty;
			wchar_t* prof = nullptr;
			if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_Profile, 0, nullptr, &prof)) && prof)
			{
				std::wstring p(prof);
				CoTaskMemFree(prof);
				if (GetFileAttributesW((p + L"\\AppData\\LocalLow\\Kefir\\Rob Run").c_str()) != INVALID_FILE_ATTRIBUTES)
					dirty.push_back("LocalLow\\Kefir\\Rob Run");
				if (GetFileAttributesW((p + L"\\AppData\\LocalLow\\Unity\\Kefir_ROB RUN").c_str()) != INVALID_FILE_ATTRIBUTES)
					dirty.push_back("LocalLow\\Unity\\Kefir_ROB RUN");
			}
			if (reg_exists(HKEY_CURRENT_USER, L"SOFTWARE\\Kefir")) dirty.push_back("HKCU\\SOFTWARE\\Kefir");
			if (reg_exists(HKEY_CURRENT_USER, L"SOFTWARE\\Unity Technologies")) dirty.push_back("HKCU\\SOFTWARE\\Unity Technologies");

			wchar_t* roam = nullptr;
			if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_RoamingAppData, 0, nullptr, &roam)) && roam)
			{
				std::wstring r(roam);
				CoTaskMemFree(roam);
				if (GetFileAttributesW((r + L"\\EasyAntiCheat").c_str()) != INVALID_FILE_ATTRIBUTES)
					dirty.push_back("AppData\\Roaming\\EasyAntiCheat");
			}
			for (const auto& sr : SteamRoots())
			{
				if (GetFileAttributesW((sr + L"\\config\\loginusers.vdf").c_str()) != INVALID_FILE_ATTRIBUTES)
					dirty.push_back("Steam\\config\\loginusers.vdf");
			}
			wchar_t* la_ptr = nullptr;
			if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &la_ptr)) && la_ptr)
			{
				std::wstring la(la_ptr);
				CoTaskMemFree(la_ptr);
				if (GetFileAttributesW((la + L"\\Nyxoria\\spoof_debug.log").c_str()) != INVALID_FILE_ATTRIBUTES)
					dirty.push_back("LocalAppData\\Nyxoria\\spoof_debug.log");
			}

			std::string joined;
			for (size_t i = 0; i < dirty.size(); ++i)
			{
				if (i) joined += ", ";
				joined += dirty[i];
			}
			add("Leftover Traces",
				"Kefir / Sentry / DevToDev / Unity / EAC / Steam loginusers",
				dirty.empty() ? "Clean (0 leftover tracks)" : ("FOUND: " + joined),
				dirty.empty() ? "OK" : "LEAK",
				dirty.empty() ? "Ready for fresh Steam account." : "Run Full Spoof / Deep Cleaner BEFORE launching Steam & ROB RUN.");
		}

		// 8. Legacy Named Filter Device Check (must be absent in stealth mode)
		{
			HANDLE hOld = CreateFileW(L"\\\\.\\NyxoriaFilter", 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
				nullptr, OPEN_EXISTING, 0, nullptr);
			bool old_loaded = (hOld != INVALID_HANDLE_VALUE);
			if (old_loaded) CloseHandle(hOld);

			HANDLE hLegacyCtl = CreateFileW(L"\\\\.\\StorFilterCtl", 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
				nullptr, OPEN_EXISTING, 0, nullptr);
			bool ctl_loaded = (hLegacyCtl != INVALID_HANDLE_VALUE);
			if (ctl_loaded) CloseHandle(hLegacyCtl);

			bool any_legacy = old_loaded || ctl_loaded;
			add("Kernel Filter Signature",
				"Legacy \\Device\\NyxoriaFilter / \\Device\\StorFilterCtl check",
				any_legacy ? "LEGACY named device object active in kernel!" : "Clean (zero \\Driver\\ or \\Device\\ objects; stealth DispatchTable hook)",
				any_legacy ? "LEAK" : "OK",
				any_legacy ? "REBOOT PC to clear old named driver/device objects before running NyxoriaSpoofer."
					: "Uses stealth ClassPNP DispatchTable hook with W^X independent pages.");
		}

		return rows;
	}
}
