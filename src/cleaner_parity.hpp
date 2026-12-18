#pragma once

#include <Windows.h>
#include <shlobj.h>
#include <bcrypt.h>
#include <tlhelp32.h>
#include <aclapi.h>
#include <sddl.h>
#include <setupapi.h>
#include <cfgmgr32.h>
#include <devguid.h>
// NOTE: <initguid.h> removed deliberately. It turns every DEFINE_GUID into a
// definition, so any second storage header (winioctl/ntddstor/ntddscsi) that
// carries the same DEVINTERFACE GUIDs collides with C2374. GUID definitions are
// now supplied by guid.lib at link time instead.

#include <algorithm>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <random>
#include <string>
#include <vector>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "setupapi.lib")
#pragma comment(lib, "cfgmgr32.lib")

#include "obf.hpp"

namespace aegis::spoofer::parity
{
	inline void fill_rand(void* buf, size_t len)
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

	inline uint32_t rand_u32()
	{
		uint32_t v = 0;
		fill_rand(&v, sizeof(v));
		return v;
	}

	inline std::wstring make_guid_str(bool braces, bool upper)
	{
		GUID g{};
		fill_rand(&g, sizeof(g));
		g.Data3 = static_cast<unsigned short>((g.Data3 & 0x0FFF) | 0x4000);
		g.Data4[0] = static_cast<unsigned char>((g.Data4[0] & 0x3F) | 0x80);

		wchar_t buf[64]{};
		const wchar_t* fmt = braces
			? (upper ? L"{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}"
			         : L"{%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}")
			: (upper ? L"%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X"
			         : L"%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x");

		swprintf_s(buf, fmt,
			g.Data1, g.Data2, g.Data3,
			g.Data4[0], g.Data4[1], g.Data4[2], g.Data4[3],
			g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7]);
		return buf;
	}

	inline std::wstring make_product_id()
	{
		wchar_t buf[40]{};
		swprintf_s(buf, L"%05u-%05u-%05u-AA%03u",
			rand_u32() % 100000u,
			rand_u32() % 100000u,
			rand_u32() % 100000u,
			rand_u32() % 1000u);
		return buf;
	}

	inline std::wstring make_product_key()
	{
		static constexpr wchar_t kChars[] = L"BCDFGHJKMPQRTVWXY2346789";
		std::wstring key;
		key.reserve(29);
		for (int g = 0; g < 5; ++g)
		{
			if (g > 0) key.push_back(L'-');
			for (int c = 0; c < 5; ++c)
				key.push_back(kChars[rand_u32() % (sizeof(kChars) / sizeof(kChars[0]) - 1)]);
		}
		return key;
	}

	inline bool reg_set_sz(HKEY root, const std::wstring& subkey, const std::wstring& val, const std::wstring& data)
	{
		HKEY hk = nullptr;
		LSTATUS st = RegOpenKeyExW(root, subkey.c_str(), 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &hk);
		if (st != ERROR_SUCCESS)
		{
			DWORD disp = 0;
			st = RegCreateKeyExW(root, subkey.c_str(), 0, nullptr, 0,
				KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &hk, &disp);
		}
		if (st != ERROR_SUCCESS || !hk)
			return false;
		st = RegSetValueExW(hk, val.c_str(), 0, REG_SZ,
			reinterpret_cast<const BYTE*>(data.c_str()),
			static_cast<DWORD>((data.size() + 1) * sizeof(wchar_t)));
		RegCloseKey(hk);
		return st == ERROR_SUCCESS;
	}

	inline bool reg_set_dword(HKEY root, const std::wstring& subkey, const std::wstring& val, DWORD data)
	{
		HKEY hk = nullptr;
		if (RegOpenKeyExW(root, subkey.c_str(), 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
			return false;
		LSTATUS st = RegSetValueExW(hk, val.c_str(), 0, REG_DWORD,
			reinterpret_cast<const BYTE*>(&data), sizeof(data));
		RegCloseKey(hk);
		return st == ERROR_SUCCESS;
	}

	inline bool reg_set_qword(HKEY root, const std::wstring& subkey, const std::wstring& val, uint64_t data)
	{
		HKEY hk = nullptr;
		if (RegOpenKeyExW(root, subkey.c_str(), 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
			return false;
		LSTATUS st = RegSetValueExW(hk, val.c_str(), 0, REG_QWORD,
			reinterpret_cast<const BYTE*>(&data), sizeof(data));
		RegCloseKey(hk);
		return st == ERROR_SUCCESS;
	}

	inline void reg_randomize_bin_if_exists(HKEY root, const std::wstring& subkey, const std::wstring& val, size_t fallback_len = 0)
	{
		HKEY hk = nullptr;
		if (RegOpenKeyExW(root, subkey.c_str(), 0, KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
			return;
		DWORD type = 0;
		DWORD sz = 0;
		if (RegQueryValueExW(hk, val.c_str(), nullptr, &type, nullptr, &sz) == ERROR_SUCCESS && sz > 0 && sz <= 4096)
		{
			std::vector<uint8_t> buf(sz);
			fill_rand(buf.data(), buf.size());
			RegSetValueExW(hk, val.c_str(), 0, type, buf.data(), sz);
		}
		else if (fallback_len > 0)
		{
			std::vector<uint8_t> buf(fallback_len);
			fill_rand(buf.data(), buf.size());
			RegSetValueExW(hk, val.c_str(), 0, REG_BINARY, buf.data(), static_cast<DWORD>(buf.size()));
		}
		RegCloseKey(hk);
	}

	struct DeepCleanReport
	{
		int processes_killed = 0;
		int services_stopped = 0;
		int files_removed = 0;
		int files_failed = 0;
		int files_scheduled_reboot = 0;
		int reg_deleted = 0;
		int reg_failed = 0;
		std::vector<std::string> warnings;

		void add_warning(const std::string& w)
		{
			if (warnings.size() < 48)
				warnings.push_back(w);
		}
	};

	inline std::string narrow_utf8(const std::wstring& w)
	{
		if (w.empty()) return {};
		int sz = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
		if (sz <= 0) return {};
		std::string out(static_cast<size_t>(sz), '\0');
		WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), sz, nullptr, nullptr);
		return out;
	}

	inline bool enable_cleaner_privilege(const wchar_t* priv_name)
	{
		HANDLE tok = nullptr;
		if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok))
			return false;
		TOKEN_PRIVILEGES tp{};
		tp.PrivilegeCount = 1;
		tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
		bool ok = false;
		if (LookupPrivilegeValueW(nullptr, priv_name, &tp.Privileges[0].Luid))
		{
			BOOL adj = AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), nullptr, nullptr);
			ok = (adj != FALSE && GetLastError() == ERROR_SUCCESS);
		}
		CloseHandle(tok);
		return ok;
	}

	inline void enable_all_cleaner_privileges()
	{
		enable_cleaner_privilege(L"SeDebugPrivilege");
		enable_cleaner_privilege(L"SeBackupPrivilege");
		enable_cleaner_privilege(L"SeRestorePrivilege");
	}

	inline void reg_del_val(HKEY root, const std::wstring& subkey, const std::wstring& val)
	{
		HKEY hk = nullptr;
		if (RegOpenKeyExW(root, subkey.c_str(), 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &hk) == ERROR_SUCCESS)
		{
			RegDeleteValueW(hk, val.c_str());
			RegCloseKey(hk);
		}
	}

	inline bool reg_del_tree(HKEY root, const std::wstring& subkey, DeepCleanReport* rep = nullptr)
	{
		HKEY probe = nullptr;
		LSTATUS pst = RegOpenKeyExW(root, subkey.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &probe);
		if (pst == ERROR_FILE_NOT_FOUND || pst == ERROR_PATH_NOT_FOUND)
			return true;
		if (pst == ERROR_SUCCESS && probe)
			RegCloseKey(probe);

		LSTATUS st = RegDeleteTreeW(root, subkey.c_str());
		if (st == ERROR_SUCCESS || st == ERROR_FILE_NOT_FOUND || st == ERROR_PATH_NOT_FOUND)
		{
			if (st == ERROR_SUCCESS && rep)
				rep->reg_deleted++;
			return true;
		}
		if (rep)
		{
			rep->reg_failed++;
			rep->add_warning("RegDeleteTree failed (" + std::to_string(static_cast<long>(st)) + "): " + narrow_utf8(subkey));
		}
		return false;
	}

	inline std::vector<std::wstring> enum_subkeys(HKEY root, const std::wstring& subkey)
	{
		std::vector<std::wstring> out;
		HKEY hk = nullptr;
		if (RegOpenKeyExW(root, subkey.c_str(), 0, KEY_ENUMERATE_SUB_KEYS | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
			return out;
		wchar_t name[256]{};
		for (DWORD i = 0; ; ++i)
		{
			DWORD len = 256;
			if (RegEnumKeyExW(hk, i, name, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
				break;
			out.emplace_back(name, len);
		}
		RegCloseKey(hk);
		return out;
	}

	inline std::wstring get_env_var(const wchar_t* name)
	{
		DWORD needed = GetEnvironmentVariableW(name, nullptr, 0);
		if (needed == 0 || needed > 32767)
			return {};
		std::wstring buf(needed, L'\0');
		DWORD got = GetEnvironmentVariableW(name, buf.data(), needed);
		if (got == 0 || got >= needed)
			return {};
		buf.resize(got);
		while (buf.size() > 3 && buf.back() == L'\\')
			buf.pop_back();
		return buf;
	}

	inline void add_unique_dir(std::vector<std::wstring>& dirs, std::wstring raw)
	{
		while (raw.size() > 3 && raw.back() == L'\\')
			raw.pop_back();
		if (raw.empty())
			return;
		for (const auto& d : dirs)
		{
			if (_wcsicmp(d.c_str(), raw.c_str()) == 0)
				return;
		}
		dirs.push_back(std::move(raw));
	}

	inline std::vector<std::wstring> get_all_user_profile_dirs()
	{
		std::vector<std::wstring> profiles;

		wchar_t* cur_prof = nullptr;
		if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_Profile, 0, nullptr, &cur_prof)) && cur_prof)
		{
			add_unique_dir(profiles, cur_prof);
			CoTaskMemFree(cur_prof);
		}
		add_unique_dir(profiles, get_env_var(L"USERPROFILE"));

		HKEY hList = nullptr;
		if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
			L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList",
			0, KEY_READ | KEY_WOW64_64KEY, &hList) == ERROR_SUCCESS)
		{
			wchar_t sid[256]{};
			for (DWORD i = 0; ; ++i)
			{
				DWORD slen = 256;
				if (RegEnumKeyExW(hList, i, sid, &slen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
					break;
				if (wcsncmp(sid, L"S-1-5-21-", 9) != 0 && wcsncmp(sid, L"S-1-12-1-", 9) != 0)
					continue;
				HKEY hProf = nullptr;
				if (RegOpenKeyExW(hList, sid, 0, KEY_READ | KEY_WOW64_64KEY, &hProf) == ERROR_SUCCESS)
				{
					wchar_t raw[1024]{};
					DWORD cb = sizeof(raw) - sizeof(wchar_t);
					DWORD type = 0;
					if (RegQueryValueExW(hProf, L"ProfileImagePath", nullptr, &type,
							reinterpret_cast<LPBYTE>(raw), &cb) == ERROR_SUCCESS &&
						(type == REG_SZ || type == REG_EXPAND_SZ))
					{
						wchar_t exp[1024]{};
						DWORD en = ExpandEnvironmentStringsW(raw, exp, 1024);
						std::wstring p = (en > 0 && en < 1024) ? exp : raw;
						if (GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES)
							add_unique_dir(profiles, std::move(p));
					}
					RegCloseKey(hProf);
				}
			}
			RegCloseKey(hList);
		}
		return profiles;
	}

	inline void purge_dir_contents(const std::wstring& dir, const wchar_t* mask = nullptr, int depth = 0, DeepCleanReport* rep = nullptr)
	{
		if (dir.empty() || depth > 24)
			return;
		std::wstring clean_dir = dir;
		while (clean_dir.size() > 3 && clean_dir.back() == L'\\')
			clean_dir.pop_back();
		DWORD dir_attrs = GetFileAttributesW(clean_dir.c_str());
		if (dir_attrs == INVALID_FILE_ATTRIBUTES || (dir_attrs & FILE_ATTRIBUTE_REPARSE_POINT))
			return;

		WIN32_FIND_DATAW fd{};
		std::wstring pat = mask ? (clean_dir + L"\\" + mask) : (clean_dir + L"\\*");
		HANDLE h = FindFirstFileW(pat.c_str(), &fd);
		if (h == INVALID_HANDLE_VALUE)
			return;
		do
		{
			if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
				continue;
			std::wstring full = clean_dir + L"\\" + fd.cFileName;
			if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
			{
				BOOL ok = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
					? RemoveDirectoryW(full.c_str())
					: DeleteFileW(full.c_str());
				if (rep) (ok ? rep->files_removed : rep->files_failed)++;
				continue;
			}
			if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
			{
				purge_dir_contents(full, nullptr, depth + 1, rep);
				SetFileAttributesW(full.c_str(), FILE_ATTRIBUTE_NORMAL);
				RemoveDirectoryW(full.c_str());
			}
			else
			{
				SetFileAttributesW(full.c_str(), FILE_ATTRIBUTE_NORMAL);
				if (DeleteFileW(full.c_str()))
				{
					if (rep) rep->files_removed++;
				}
				else
				{
					if (rep) rep->files_failed++;
				}
			}
		} while (FindNextFileW(h, &fd));
		FindClose(h);
	}

	inline bool delete_path_quiet(const std::wstring& path, DeepCleanReport* rep = nullptr, bool reboot_fallback_file = false)
	{
		if (path.empty())
			return true;
		DWORD attrs = GetFileAttributesW(path.c_str());
		if (attrs == INVALID_FILE_ATTRIBUTES)
			return true;
		if (attrs & FILE_ATTRIBUTE_REPARSE_POINT)
		{
			BOOL ok = (attrs & FILE_ATTRIBUTE_DIRECTORY)
				? RemoveDirectoryW(path.c_str())
				: DeleteFileW(path.c_str());
			if (rep) (ok ? rep->files_removed : rep->files_failed)++;
			return ok != FALSE;
		}
		if (attrs & FILE_ATTRIBUTE_DIRECTORY)
		{
			purge_dir_contents(path, nullptr, 0, rep);
			SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL);
			if (RemoveDirectoryW(path.c_str()))
				return true;
			DWORD err = GetLastError();
			if (err == ERROR_ACCESS_DENIED && rep)
				rep->add_warning("Directory access denied: " + narrow_utf8(path));
			return false;
		}
		else
		{
			SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL);
			if (DeleteFileW(path.c_str()))
			{
				if (rep) rep->files_removed++;
				return true;
			}
			DWORD err = GetLastError();
			if (err == ERROR_SHARING_VIOLATION || err == ERROR_ACCESS_DENIED || err == ERROR_LOCK_VIOLATION)
			{
				Sleep(100);
				if (DeleteFileW(path.c_str()))
				{
					if (rep) rep->files_removed++;
					return true;
				}
				err = GetLastError();
			}
			if (reboot_fallback_file && MoveFileExW(path.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT))
			{
				if (rep) rep->files_scheduled_reboot++;
				return true;
			}
			if (rep)
			{
				rep->files_failed++;
				rep->add_warning("File delete failed (" + std::to_string(err) + "): " + narrow_utf8(path));
			}
			return false;
		}
	}

	inline std::vector<wchar_t> get_fixed_drives()
	{
		std::vector<wchar_t> drives;
		DWORD mask = GetLogicalDrives();
		for (int i = 0; i < 26; ++i)
		{
			if (!(mask & (1u << i)))
				continue;
			wchar_t root[] = { static_cast<wchar_t>(L'A' + i), L':', L'\\', L'\0' };
			if (GetDriveTypeW(root) == DRIVE_FIXED)
				drives.push_back(root[0]);
		}
		return drives;
	}

	inline void spoof_os_and_telemetry_ids(const std::wstring& machine_guid)
	{
		// 32-bit + 64-bit MachineGuid
		reg_set_sz(HKEY_LOCAL_MACHINE, NYX_OBFW(L"SOFTWARE\\WOW6432Node\\Microsoft\\Cryptography"),
			NYX_OBFW(L"MachineGuid"), machine_guid);

		// Windows NT CurrentVersion identifiers (64-bit + 32-bit WOW6432Node parity)
		const std::wstring nt_cv = NYX_OBFW(L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion");
		const std::wstring nt_cv32 = NYX_OBFW(L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion");
		const std::wstring build_guid = make_guid_str(false, false);
		reg_set_sz(HKEY_LOCAL_MACHINE, nt_cv, NYX_OBFW(L"BuildGUID"), build_guid);
		reg_del_val(HKEY_LOCAL_MACHINE, nt_cv, NYX_OBFW(L"BuildGUIDEx"));
		reg_set_sz(HKEY_LOCAL_MACHINE, nt_cv32, NYX_OBFW(L"BuildGUID"), build_guid);
		reg_del_val(HKEY_LOCAL_MACHINE, nt_cv32, NYX_OBFW(L"BuildGUIDEx"));

		// Realistic randomized InstallDate (2023-2025) & matching InstallTime FILETIME
		const DWORD install_date = 1672531200u + (rand_u32() % 63072000u);
		const uint64_t install_time = (static_cast<uint64_t>(install_date) + 11644473600ULL) * 10000000ULL +
			(rand_u32() % 10000000ULL);
		reg_set_dword(HKEY_LOCAL_MACHINE, nt_cv, NYX_OBFW(L"InstallDate"), install_date);
		reg_set_qword(HKEY_LOCAL_MACHINE, nt_cv, NYX_OBFW(L"InstallTime"), install_time);
		reg_set_dword(HKEY_LOCAL_MACHINE, nt_cv32, NYX_OBFW(L"InstallDate"), install_date);
		reg_set_qword(HKEY_LOCAL_MACHINE, nt_cv32, NYX_OBFW(L"InstallTime"), install_time);

		reg_randomize_bin_if_exists(HKEY_LOCAL_MACHINE, nt_cv, NYX_OBFW(L"DigitalProductId"), 164);
		reg_randomize_bin_if_exists(HKEY_LOCAL_MACHINE, nt_cv, NYX_OBFW(L"DigitalProductId4"), 1272);
		reg_randomize_bin_if_exists(HKEY_LOCAL_MACHINE, nt_cv32, NYX_OBFW(L"DigitalProductId"));
		reg_randomize_bin_if_exists(HKEY_LOCAL_MACHINE, nt_cv32, NYX_OBFW(L"DigitalProductId4"));

		const std::wstring dpk1 = nt_cv + NYX_OBFW(L"\\DefaultProductKey");
		const std::wstring dpk2 = nt_cv + NYX_OBFW(L"\\DefaultProductKey2");
		reg_set_sz(HKEY_LOCAL_MACHINE, dpk1, NYX_OBFW(L"ProductId"), make_product_id());
		reg_randomize_bin_if_exists(HKEY_LOCAL_MACHINE, dpk1, NYX_OBFW(L"DigitalProductId"));
		reg_randomize_bin_if_exists(HKEY_LOCAL_MACHINE, dpk1, NYX_OBFW(L"DigitalProductId4"));
		reg_set_sz(HKEY_LOCAL_MACHINE, dpk2, NYX_OBFW(L"ProductId"), make_product_id());
		reg_set_sz(HKEY_LOCAL_MACHINE, dpk2, NYX_OBFW(L"OSProductContentId"), make_guid_str(false, false));
		reg_randomize_bin_if_exists(HKEY_LOCAL_MACHINE, dpk2, NYX_OBFW(L"DigitalProductId"));
		reg_randomize_bin_if_exists(HKEY_LOCAL_MACHINE, dpk2, NYX_OBFW(L"DigitalProductId4"));

		// SoftwareProtectionPlatform & ClipSVC
		const std::wstring spp = nt_cv + NYX_OBFW(L"\\SoftwareProtectionPlatform");
		reg_set_sz(HKEY_LOCAL_MACHINE, spp, NYX_OBFW(L"BackupProductKeyDefault"), make_product_key());
		reg_set_qword(HKEY_LOCAL_MACHINE, spp + NYX_OBFW(L"\\Activation"), NYX_OBFW(L"ProductActivationTime"), install_time);
		reg_del_val(HKEY_LOCAL_MACHINE, spp, NYX_OBFW(L"actionlist"));
		reg_del_val(HKEY_LOCAL_MACHINE, spp, NYX_OBFW(L"ServiceSessionId"));
		reg_randomize_bin_if_exists(HKEY_LOCAL_MACHINE, nt_cv + NYX_OBFW(L"\\ClipSVC\\Diagnostics"), NYX_OBFW(L"PreviousHwid"));

		// SQMClient (64-bit + 32-bit WOW6432Node parity)
		const std::wstring sqm = NYX_OBFW(L"SOFTWARE\\Microsoft\\SQMClient");
		const std::wstring sqm32 = NYX_OBFW(L"SOFTWARE\\WOW6432Node\\Microsoft\\SQMClient");
		const std::wstring sqm_id = make_guid_str(true, true);
		reg_set_sz(HKEY_LOCAL_MACHINE, sqm, NYX_OBFW(L"MachineId"), sqm_id);
		reg_set_qword(HKEY_LOCAL_MACHINE, sqm, NYX_OBFW(L"WinSqmFirstSessionStartTime"), install_time);
		reg_del_val(HKEY_LOCAL_MACHINE, sqm, NYX_OBFW(L"SusClientIdValidation"));
		reg_set_sz(HKEY_LOCAL_MACHINE, sqm32, NYX_OBFW(L"MachineId"), sqm_id);
		reg_set_qword(HKEY_LOCAL_MACHINE, sqm32, NYX_OBFW(L"WinSqmFirstSessionStartTime"), install_time);
		reg_del_val(HKEY_LOCAL_MACHINE, sqm32, NYX_OBFW(L"SusClientIdValidation"));
		reg_set_sz(HKEY_CURRENT_USER, sqm, NYX_OBFW(L"UserId"), make_guid_str(true, true));

		// Advertising ID & DiagTrack MachineId
		const std::wstring adv = NYX_OBFW(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\AdvertisingInfo");
		reg_set_sz(HKEY_CURRENT_USER, adv, NYX_OBFW(L"Id"), make_guid_str(false, false));
		reg_set_sz(HKEY_LOCAL_MACHINE, adv, NYX_OBFW(L"Id"), make_guid_str(false, false));
		reg_set_sz(HKEY_LOCAL_MACHINE,
			NYX_OBFW(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Diagnostics\\DiagTrack"),
			NYX_OBFW(L"MachineId"), make_guid_str(false, false));

		// WindowsUpdate & Telemetry timestamps
		const std::wstring wu = NYX_OBFW(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate");
		reg_set_sz(HKEY_LOCAL_MACHINE, wu, NYX_OBFW(L"SusClientId"), make_guid_str(false, false));
		reg_del_val(HKEY_LOCAL_MACHINE, wu, NYX_OBFW(L"AccountDomainSid"));
		reg_del_val(HKEY_LOCAL_MACHINE, wu, NYX_OBFW(L"PingID"));
		reg_del_val(HKEY_LOCAL_MACHINE, wu, NYX_OBFW(L"SusClientIdValidation"));

		reg_set_sz(HKEY_LOCAL_MACHINE,
			NYX_OBFW(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\OneSettings\\WSD\\UpdateAgent\\QueryParameters"),
			NYX_OBFW(L"deviceId"), make_guid_str(false, false));
		reg_set_qword(HKEY_LOCAL_MACHINE,
			NYX_OBFW(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Diagnostics\\DiagTrack\\SevilleEventlogManager"),
			NYX_OBFW(L"LastEventlogWrittenTime"), install_time);
		reg_set_qword(HKEY_LOCAL_MACHINE,
			NYX_OBFW(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\VFUProvider"),
			NYX_OBFW(L"StartTime"), install_time);
		reg_randomize_bin_if_exists(HKEY_LOCAL_MACHINE,
			NYX_OBFW(L"SOFTWARE\\Microsoft\\Internet Explorer\\Migration"),
			NYX_OBFW(L"IE Installed Date"), 8);

		// Power & WPP Trace Guids
		reg_set_dword(HKEY_LOCAL_MACHINE,
			NYX_OBFW(L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power"),
			NYX_OBFW(L"HiberbootEnabled"), 0);

		const std::wstring wpp_val = NYX_OBFW(L"WppRecorder_TraceGuid");
		reg_set_sz(HKEY_LOCAL_MACHINE,
			NYX_OBFW(L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows\\Win32kWPP\\Parameters"),
			wpp_val, make_guid_str(true, true));
		for (const wchar_t* svc : { L"kbdclass", L"kbdhid", L"mouhid" })
		{
			std::wstring path = std::wstring(L"SYSTEM\\CurrentControlSet\\Services\\") + svc + L"\\Parameters";
			reg_set_sz(HKEY_LOCAL_MACHINE, path, wpp_val, make_guid_str(true, true));
		}

		// Windows Activation Technologies MachineId
		const std::wstring wat_id = make_guid_str(false, true);
		reg_set_sz(HKEY_LOCAL_MACHINE,
			NYX_OBFW(L"SOFTWARE\\Microsoft\\Windows Activation Technologies\\AdminObject\\Store"),
			NYX_OBFW(L"MachineId"), wat_id);
		reg_set_sz(HKEY_LOCAL_MACHINE,
			NYX_OBFW(L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows Activation Technologies\\AdminObject\\Store"),
			NYX_OBFW(L"MachineId"), wat_id);

		// Office Common\ClientTelemetry MotherboardUUID
		const std::wstring office_tel = NYX_OBFW(L"Software\\Microsoft\\Office\\Common\\ClientTelemetry");
		const std::wstring mobo_uuid = make_guid_str(false, true);
		reg_set_sz(HKEY_CURRENT_USER, office_tel, NYX_OBFW(L"MotherboardUUID"), mobo_uuid);
		for (const auto& sid : enum_subkeys(HKEY_USERS, L""))
		{
			if (sid.ends_with(L"_Classes"))
				continue;
			HKEY hk_off = nullptr;
			std::wstring p = sid + L"\\" + office_tel;
			if (RegOpenKeyExW(HKEY_USERS, p.c_str(), 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &hk_off) == ERROR_SUCCESS)
			{
				RegSetValueExW(hk_off, L"MotherboardUUID", 0, REG_SZ,
					reinterpret_cast<const BYTE*>(mobo_uuid.c_str()),
					static_cast<DWORD>((mobo_uuid.size() + 1) * sizeof(wchar_t)));
				RegCloseKey(hk_off);
			}
		}

		// System32 / SysWOW64 restore\MachineGuid.txt
		const std::wstring windir = get_env_var(L"WINDIR");
		if (!windir.empty())
		{
			std::string mg_utf8 = narrow_utf8(machine_guid) + "\r\n";
			for (const wchar_t* rel : { L"\\System32\\restore\\MachineGuid.txt", L"\\SysWOW64\\restore\\MachineGuid.txt" })
			{
				std::wstring fpath = windir + rel;
				if (GetFileAttributesW(fpath.c_str()) != INVALID_FILE_ATTRIBUTES)
				{
					SetFileAttributesW(fpath.c_str(), FILE_ATTRIBUTE_NORMAL);
					HANDLE hf = CreateFileW(fpath.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
						CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
					if (hf != INVALID_HANDLE_VALUE)
					{
						DWORD bw = 0;
						WriteFile(hf, mg_utf8.data(), static_cast<DWORD>(mg_utf8.size()), &bw, nullptr);
						CloseHandle(hf);
					}
				}
			}
		}
	}

	inline void spoof_hardware_registry_parity(bool touch_tpm = false)
	{
		// BIOS values in HARDWARE\DESCRIPTION\System\BIOS are populated coherently
		// by WmiIdentityApply (consistent vendor/board/BIOS version/date).

		// HardwareConfig cached IDs
		const std::wstring hwcfg = NYX_OBFW(L"SYSTEM\\HardwareConfig");
		for (const auto& sub : enum_subkeys(HKEY_LOCAL_MACHINE, hwcfg))
		{
			if (sub.empty() || sub[0] != L'{')
				continue;
			std::wstring full = hwcfg + L"\\" + sub;
			reg_del_tree(HKEY_LOCAL_MACHINE, full + L"\\ComputerIds");
			reg_del_tree(HKEY_LOCAL_MACHINE, full + L"\\ProductIds");
			for (const wchar_t* v : {
				L"LastUse", L"Id", L"EnclosureType", L"SystemProductName",
				L"SystemManufacturer", L"SystemFamily", L"BIOSVersion",
				L"SystemVersion", L"SystemSKU", L"SystemBiosVersion" })
			{
				reg_del_val(HKEY_LOCAL_MACHINE, full, v);
			}
		}

		// MultifunctionAdapter DiskPeripheral identifiers
		const std::wstring disk_periph = NYX_OBFW(L"HARDWARE\\DESCRIPTION\\System\\MultifunctionAdapter\\0\\DiskController\\0\\DiskPeripheral");
		for (const auto& idx : enum_subkeys(HKEY_LOCAL_MACHINE, disk_periph))
		{
			wchar_t id_buf[32]{};
			swprintf_s(id_buf, L"%08x-%08x-A", rand_u32(), rand_u32());
			reg_set_sz(HKEY_LOCAL_MACHINE, disk_periph + L"\\" + idx, L"Identifier", id_buf);
		}

		// Enum\{SCSI,NVME,IDE,RAID}\...\Device Parameters\Partmgr\DiskId
		for (const wchar_t* bus_type : { L"SCSI", L"NVME", L"IDE", L"RAID" })
		{
			const std::wstring bus_root = std::wstring(NYX_OBFW(L"SYSTEM\\CurrentControlSet\\Enum\\")) + bus_type;
			for (const auto& dev : enum_subkeys(HKEY_LOCAL_MACHINE, bus_root))
			{
				for (const auto& inst : enum_subkeys(HKEY_LOCAL_MACHINE, bus_root + L"\\" + dev))
				{
					std::wstring partmgr = bus_root + L"\\" + dev + L"\\" + inst + L"\\Device Parameters\\Partmgr";
					HKEY hk = nullptr;
					if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, partmgr.c_str(), 0, KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY, &hk) == ERROR_SUCCESS)
					{
						DWORD type = 0, sz = 0;
						if (RegQueryValueExW(hk, L"DiskId", nullptr, &type, nullptr, &sz) == ERROR_SUCCESS)
						{
							std::wstring g = make_guid_str(true, false);
							RegSetValueExW(hk, L"DiskId", 0, REG_SZ,
								reinterpret_cast<const BYTE*>(g.c_str()),
								static_cast<DWORD>((g.size() + 1) * sizeof(wchar_t)));
						}
						RegCloseKey(hk);
					}
				}
			}
		}

		// GraphicsDrivers Configuration/Connectivity & PCI VideoID/AOCID are handled
		// safely across all GPUs by aegis::gpu_spoof::spoof_all_gpus().

		// TPM WMI endorsement & state cleanup (strictly opt-in; untouched when TPM is disabled)
		if (touch_tpm)
		{
			const std::wstring tpm_wmi = NYX_OBFW(L"SYSTEM\\CurrentControlSet\\Services\\TPM\\WMI");
			reg_del_tree(HKEY_LOCAL_MACHINE, tpm_wmi + L"\\TaskStates");
			reg_del_tree(HKEY_LOCAL_MACHINE, tpm_wmi + L"\\User");
			reg_del_val(HKEY_LOCAL_MACHINE, tpm_wmi + L"\\Endorsement", L"EKNonce");
			reg_del_val(HKEY_LOCAL_MACHINE, tpm_wmi + L"\\Admin", L"OwnerAuthNew");
			reg_randomize_bin_if_exists(HKEY_LOCAL_MACHINE, tpm_wmi + L"\\Endorsement", L"EkPub");
			reg_randomize_bin_if_exists(HKEY_LOCAL_MACHINE,
				NYX_OBFW(L"SYSTEM\\CurrentControlSet\\Services\\TPM\\ODUID"), L"RandomSeed", 64);
		}
	}

	inline void purge_prefix_dirs(const std::wstring& parent, const std::vector<std::wstring>& prefixes, DeepCleanReport* rep = nullptr)
	{
		std::wstring clean_parent = parent;
		while (clean_parent.size() > 3 && clean_parent.back() == L'\\')
			clean_parent.pop_back();
		if (clean_parent.empty())
			return;
		WIN32_FIND_DATAW fd{};
		HANDLE h = FindFirstFileW((clean_parent + L"\\*").c_str(), &fd);
		if (h == INVALID_HANDLE_VALUE)
			return;
		do
		{
			if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
				continue;
			if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
				continue;
			std::wstring name(fd.cFileName);
			std::wstring lower = name;
			std::transform(lower.begin(), lower.end(), lower.begin(), ::towlower);
			for (const auto& pfx : prefixes)
			{
				std::wstring plow = pfx;
				std::transform(plow.begin(), plow.end(), plow.begin(), ::towlower);
				if (lower.rfind(plow, 0) == 0)
				{
					delete_path_quiet(clean_parent + L"\\" + name, rep);
					break;
				}
			}
		} while (FindNextFileW(h, &fd));
		FindClose(h);
	}

	inline void reg_del_prefix_subkeys(HKEY root, const std::wstring& parent, const std::vector<std::wstring>& prefixes, DeepCleanReport* rep = nullptr)
	{
		for (const auto& sub : enum_subkeys(root, parent))
		{
			std::wstring lower = sub;
			std::transform(lower.begin(), lower.end(), lower.begin(), ::towlower);
			for (const auto& pfx : prefixes)
			{
				std::wstring plow = pfx;
				std::transform(plow.begin(), plow.end(), plow.begin(), ::towlower);
				if (lower.rfind(plow, 0) == 0)
				{
					reg_del_tree(root, parent + L"\\" + sub, rep);
					break;
				}
			}
		}
	}

	// Catches rotated / renamed anticheat + Kefir + Sentry + EOS leftovers:
	// handles EasyAntiCheat, EasyAntiCheat_EOS, EasyAntiCheat_Setup, Kefir,
	// KefirGames, Sentry, Sentry.Native, EpicOnlineServices, Epic Online
	// Services, and future suffix rotations across every known parent folder
	// and registry hive. Backed by the trace_logs observations (EAC product
	// GUID subtrees, Kefir\ROB RUN temp dirs, Sentry crashpad run folders).
	inline void nuke_anticheat_and_vendor_leftovers(DeepCleanReport* rep = nullptr)
	{
		const std::vector<std::wstring> fs_prefixes = {
			L"EasyAntiCheat", L"EAC", L"Kefir", L"KefirGames",
			L"Sentry", L"EpicOnlineServices", L"Epic Online Services",
			L"EpicGamesLauncher", L"DevToDev", L"UnityCrashHandler", L"crashpad", L"ROB RUN"
		};

		std::vector<std::wstring> temp_dirs;
		std::wstring temp_dir = get_env_var(L"TEMP");
		if (temp_dir.empty())
		{
			wchar_t tbuf[MAX_PATH]{};
			DWORD tn = GetTempPathW(MAX_PATH, tbuf);
			if (tn > 0 && tn < MAX_PATH)
				temp_dir.assign(tbuf, tn);
		}
		add_unique_dir(temp_dirs, temp_dir);

		std::vector<std::wstring> scan_dirs;
		auto add_known = [&](const wchar_t* env_name, REFKNOWNFOLDERID fid)
		{
			std::wstring dir;
			wchar_t* known = nullptr;
			if (SUCCEEDED(SHGetKnownFolderPath(fid, 0, nullptr, &known)) && known)
			{
				dir = known;
				CoTaskMemFree(known);
			}
			if (dir.empty())
				dir = get_env_var(env_name);
			add_unique_dir(scan_dirs, std::move(dir));
		};

		add_known(L"APPDATA", FOLDERID_RoamingAppData);
		add_known(L"LOCALAPPDATA", FOLDERID_LocalAppData);

		wchar_t* local_low = nullptr;
		if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppDataLow, 0, nullptr, &local_low)) && local_low)
		{
			add_unique_dir(scan_dirs, local_low);
			CoTaskMemFree(local_low);
		}

		wchar_t* prog_data = nullptr;
		if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramData, 0, nullptr, &prog_data)) && prog_data)
		{
			add_unique_dir(scan_dirs, prog_data);
			CoTaskMemFree(prog_data);
		}

		// Also cover all real user profiles (fixes separate-admin UAC where
		// KnownFolders resolve to the admin account instead of the player account).
		for (const auto& prof : get_all_user_profile_dirs())
		{
			add_unique_dir(scan_dirs, prof + L"\\AppData\\Roaming");
			add_unique_dir(scan_dirs, prof + L"\\AppData\\Local");
			add_unique_dir(scan_dirs, prof + L"\\AppData\\LocalLow");
			add_unique_dir(temp_dirs, prof + L"\\AppData\\Local\\Temp");
		}

		for (const auto& td : temp_dirs)
		{
			purge_prefix_dirs(td, fs_prefixes, rep);
			const wchar_t* vendor_children[] = {
				L"Kefir", L"Unity", L"EasyAntiCheat", L"EasyAntiCheat_EOS",
				L"ROB RUN", L"EpicOnlineServices", L"DevToDev"
			};
			for (const wchar_t* v : vendor_children)
				delete_path_quiet(td + L"\\" + v, rep);
		}

		for (const auto& dir : scan_dirs)
			purge_prefix_dirs(dir, fs_prefixes, rep);

		// Registry prefix sweep — catches EasyAntiCheat, EasyAntiCheat_EOS,
		// EasyAntiCheat_Setup, Kefir, Epic/EOS, Unity, DevToDev, ROB RUN.
		const std::vector<std::wstring> reg_prefixes = {
			L"EasyAntiCheat", L"EAC", L"Kefir", L"KefirGames",
			L"Sentry", L"Epic Games", L"EpicOnlineServices", L"Epic Online Services",
			L"DevToDev", L"ROB RUN"
		};
		reg_del_prefix_subkeys(HKEY_LOCAL_MACHINE, L"SOFTWARE", reg_prefixes, rep);
		reg_del_prefix_subkeys(HKEY_LOCAL_MACHINE, L"SOFTWARE\\WOW6432Node", reg_prefixes, rep);
		reg_del_prefix_subkeys(HKEY_CURRENT_USER, L"SOFTWARE", reg_prefixes, rep);
		reg_del_prefix_subkeys(HKEY_CURRENT_USER, L"SOFTWARE", { L"Unity" }, rep);
		for (const auto& sid : enum_subkeys(HKEY_USERS, L""))
		{
			const bool is_real_user =
				(sid.rfind(L"S-1-5-21-", 0) == 0) ||
				(sid.rfind(L"S-1-12-1-", 0) == 0);
			if (!is_real_user || sid.ends_with(L"_Classes"))
				continue;
			reg_del_prefix_subkeys(HKEY_USERS, sid + L"\\SOFTWARE", reg_prefixes, rep);
		}

		// Anti-cheat services + their crash telemetry under HKLM\SYSTEM
		const std::wstring svc_root = L"SYSTEM\\CurrentControlSet\\Services";
		for (const auto& svc : enum_subkeys(HKEY_LOCAL_MACHINE, svc_root))
		{
			std::wstring lower = svc;
			std::transform(lower.begin(), lower.end(), lower.begin(), ::towlower);
			if (lower.rfind(L"easyanticheat", 0) == 0 || lower.rfind(L"eac", 0) == 0)
			{
				// Leave service alive (EOS reinstalls it) but drop its telemetry
				reg_del_tree(HKEY_LOCAL_MACHINE, svc_root + L"\\" + svc + L"\\Attestation", rep);
				reg_del_tree(HKEY_LOCAL_MACHINE, svc_root + L"\\" + svc + L"\\Diagnostics", rep);
			}
		}

		// WER crash telemetry for ROB RUN / Rob Run / any Kefir binary
		const wchar_t* wer_roots[] = {
			L"SOFTWARE\\Microsoft\\Windows\\Windows Error Reporting\\LocalDumps",
			L"SOFTWARE\\Microsoft\\Windows\\Windows Error Reporting\\Debug",
		};
		for (const wchar_t* wr : wer_roots)
			reg_del_prefix_subkeys(HKEY_LOCAL_MACHINE, wr, { L"ROB", L"Rob", L"rob", L"Kefir" }, rep);

		// DNS client cache resolver hint (volatile but tracked in dns_cache_after)
		// — the cleaner caller flushes DNS separately; nothing persistent here.
	}

	// Kill any running game / anticheat / crash reporter process so the cleaner
	// isn't fighting live writers. Matches by name, case-insensitive.
	inline int kill_anticheat_processes()
	{
		enable_all_cleaner_privileges();
		static const wchar_t* kTargets[] = {
			L"rob run.exe", L"ROB RUN.exe", L"robrun.exe", L"rob_run.exe",
			L"start_protected_game.exe",
			L"EasyAntiCheat.exe", L"EasyAntiCheat_EOS.exe",
			L"EasyAntiCheat_Setup.exe", L"EasyAntiCheat_EOS_Setup.exe",
			L"EasyAntiCheatLauncher.exe", L"EACLauncher.exe",
			L"steam.exe", L"steamwebhelper.exe", L"steamservice.exe", L"gameoverlayui.exe",
			L"steamerrorreporter.exe", L"steamerrorreporter64.exe",
			L"crashpad_handler.exe", L"CrashReportClient.exe", L"CrashReporter.exe",
			L"UnityCrashHandler64.exe", L"UnityCrashHandler32.exe",
			L"EpicGamesLauncher.exe", L"EpicOnlineServices.exe", L"EpicOnlineServicesInstaller.exe",
			L"EOSOverlayRenderer-Win64-Shipping.exe", L"EOSOverlayRenderer-Win32-Shipping.exe",
			L"UnrealCEFSubProcess.exe"
		};

		int killed = 0;
		const DWORD self_pid = GetCurrentProcessId();
		HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
		if (snap == INVALID_HANDLE_VALUE)
			return 0;

		std::vector<HANDLE> wait_handles;
		PROCESSENTRY32W pe{};
		pe.dwSize = sizeof(pe);
		if (Process32FirstW(snap, &pe))
		{
			do
			{
				if (pe.th32ProcessID == 0 || pe.th32ProcessID == self_pid)
					continue;
				std::wstring name(pe.szExeFile);
				std::wstring lower = name;
				std::transform(lower.begin(), lower.end(), lower.begin(), ::towlower);
				for (const wchar_t* t : kTargets)
				{
					std::wstring tl(t);
					std::transform(tl.begin(), tl.end(), tl.begin(), ::towlower);
					if (lower == tl)
					{
						HANDLE hp = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pe.th32ProcessID);
						if (!hp)
							hp = OpenProcess(PROCESS_TERMINATE, FALSE, pe.th32ProcessID);
						if (hp)
						{
							if (TerminateProcess(hp, 1))
							{
								killed++;
								if (wait_handles.size() < MAXIMUM_WAIT_OBJECTS)
									wait_handles.push_back(hp);
								else
									CloseHandle(hp);
							}
							else
							{
								CloseHandle(hp);
							}
						}
						break;
					}
				}
			} while (Process32NextW(snap, &pe));
		}
		CloseHandle(snap);
		if (!wait_handles.empty())
		{
			WaitForMultipleObjects(static_cast<DWORD>(wait_handles.size()), wait_handles.data(), TRUE, 1500);
			for (HANDLE hp : wait_handles)
				CloseHandle(hp);
		}
		return killed;
	}

	// Stop + demote to Manual start the EAC services (and stop Steam/EOS helper
	// services that hold file locks) so nothing recreates telemetry or holds locks
	// mid-clean. Never touches unrelated boot/system anti-cheats like vgk or BattlEye.
	inline int stop_anticheat_services()
	{
		struct SvcTarget {
			const wchar_t* name;
			bool demote_manual;
		};
		static const SvcTarget kSvcs[] = {
			{ L"EasyAntiCheat",       true },
			{ L"EasyAntiCheat_EOS",   true },
			{ L"EpicOnlineServices",  false },
			{ L"Steam Client Service",false }
		};

		int touched = 0;
		SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
		if (!scm)
			return 0;

		for (const auto& svc : kSvcs)
		{
			bool can_config = svc.demote_manual;
			SC_HANDLE h = OpenServiceW(scm, svc.name,
				SERVICE_STOP | SERVICE_QUERY_STATUS | (svc.demote_manual ? SERVICE_CHANGE_CONFIG : 0));
			if (!h && svc.demote_manual)
			{
				can_config = false;
				h = OpenServiceW(scm, svc.name, SERVICE_STOP | SERVICE_QUERY_STATUS);
			}
			if (!h)
				continue;

			SERVICE_STATUS st{};
			if (QueryServiceStatus(h, &st) && st.dwCurrentState != SERVICE_STOPPED)
			{
				if (ControlService(h, SERVICE_CONTROL_STOP, &st))
				{
					for (int i = 0; i < 40 && st.dwCurrentState != SERVICE_STOPPED; ++i)
					{
						Sleep(100);
						if (!QueryServiceStatus(h, &st))
							break;
					}
					touched++;
				}
			}
			if (can_config)
			{
				// Keep EAC as demand-start so it doesn't auto-run at boot.
				ChangeServiceConfigW(h, SERVICE_NO_CHANGE, SERVICE_DEMAND_START,
					SERVICE_NO_CHANGE, nullptr, nullptr, nullptr,
					nullptr, nullptr, nullptr, nullptr);
			}
			CloseServiceHandle(h);
		}
		CloseServiceHandle(scm);
		return touched;
	}

	// Build a DACL that DENIES Everyone the right to create files/subdirs in
	// a folder, then applies it. Game will see "access denied" when EAC tries
	// to write its telemetry back. WARNING: breaks the game until unlocked.
	inline bool deny_write_acl(const std::wstring& path)
	{
		PSID everyone = nullptr;
		SID_IDENTIFIER_AUTHORITY auth = SECURITY_WORLD_SID_AUTHORITY;
		if (!AllocateAndInitializeSid(&auth, 1, SECURITY_WORLD_RID,
				0, 0, 0, 0, 0, 0, 0, &everyone))
			return false;

		EXPLICIT_ACCESSW ea{};
		ea.grfAccessPermissions = FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY |
			FILE_WRITE_DATA | FILE_APPEND_DATA | DELETE;
		ea.grfAccessMode = DENY_ACCESS;
		ea.grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
		ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
		ea.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
		ea.Trustee.ptstrName = static_cast<LPWSTR>(everyone);

		PACL new_dacl = nullptr;
		DWORD st = SetEntriesInAclW(1, &ea, nullptr, &new_dacl);
		if (st != ERROR_SUCCESS)
		{
			FreeSid(everyone);
			return false;
		}

		DWORD r = SetNamedSecurityInfoW(const_cast<LPWSTR>(path.c_str()),
			SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
			nullptr, nullptr, new_dacl, nullptr);

		LocalFree(new_dacl);
		FreeSid(everyone);
		return r == ERROR_SUCCESS;
	}

	// Lock the EAC + Kefir + Sentry trace folders so they can't be recreated.
	// Called only when the caller passes lock=true — opt-in because it stops
	// the game from launching until unlock is run.
	inline int lock_trace_folders()
	{
		int locked = 0;
		wchar_t* paths_env[] = { nullptr };
		(void)paths_env;

		auto lock_one = [&](const std::wstring& parent, const wchar_t* name)
		{
			std::wstring full = parent + L"\\" + name;
			std::error_code ec;
			std::filesystem::remove_all(full, ec);
			if (CreateDirectoryW(full.c_str(), nullptr) || GetLastError() == ERROR_ALREADY_EXISTS)
			{
				if (deny_write_acl(full))
					locked++;
			}
		};

		wchar_t roam[MAX_PATH]{}, local[MAX_PATH]{}, tmp[MAX_PATH]{};
		GetEnvironmentVariableW(L"APPDATA", roam, MAX_PATH);
		GetEnvironmentVariableW(L"LOCALAPPDATA", local, MAX_PATH);
		GetEnvironmentVariableW(L"TEMP", tmp, MAX_PATH);

		if (*roam)
		{
			lock_one(roam, L"EasyAntiCheat");
			lock_one(roam, L"EasyAntiCheat_EOS");
			lock_one(roam, L"Sentry");
			lock_one(roam, L"Kefir");
		}
		if (*local)
		{
			lock_one(local, L"Sentry");
			lock_one(local, L"Kefir");
		}
		if (*tmp)
		{
			lock_one(tmp, L"Kefir");
			lock_one(tmp, L"EasyAntiCheat_EOS");
			lock_one(tmp, L"Sentry");
		}

		wchar_t* low = nullptr;
		if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppDataLow, 0, nullptr, &low)) && low)
		{
			std::wstring ll(low);
			CoTaskMemFree(low);
			lock_one(ll, L"Kefir");
		}
		return locked;
	}

	// Strip the deny-ACL and remove the empty lock folders, restoring normal
	// behavior so the game can launch and recreate what it needs.
	inline int unlock_trace_folders()
	{
		int unlocked = 0;
		auto unlock_one = [&](const std::wstring& parent, const wchar_t* name)
		{
			std::wstring full = parent + L"\\" + name;
			if (GetFileAttributesW(full.c_str()) == INVALID_FILE_ATTRIBUTES)
				return;
			// Reset ACL to inherit from parent
			SetNamedSecurityInfoW(const_cast<LPWSTR>(full.c_str()),
				SE_FILE_OBJECT, DACL_SECURITY_INFORMATION |
				UNPROTECTED_DACL_SECURITY_INFORMATION,
				nullptr, nullptr, nullptr, nullptr);
			std::error_code ec;
			std::filesystem::remove_all(full, ec);
			unlocked++;
		};

		wchar_t roam[MAX_PATH]{}, local[MAX_PATH]{}, tmp[MAX_PATH]{};
		GetEnvironmentVariableW(L"APPDATA", roam, MAX_PATH);
		GetEnvironmentVariableW(L"LOCALAPPDATA", local, MAX_PATH);
		GetEnvironmentVariableW(L"TEMP", tmp, MAX_PATH);

		for (const wchar_t* n : { L"EasyAntiCheat", L"EasyAntiCheat_EOS", L"Sentry", L"Kefir" })
			if (*roam) unlock_one(roam, n);
		for (const wchar_t* n : { L"Sentry", L"Kefir" })
			if (*local) unlock_one(local, n);
		for (const wchar_t* n : { L"Kefir", L"EasyAntiCheat_EOS", L"Sentry" })
			if (*tmp) unlock_one(tmp, n);

		wchar_t* low = nullptr;
		if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppDataLow, 0, nullptr, &low)) && low)
		{
			std::wstring ll(low);
			CoTaskMemFree(low);
			unlock_one(ll, L"Kefir");
		}
		return unlocked;
	}

	// Clears all classic + service Event Logs (Application, Security, System,
	// Setup, HardwareEvents, Internet Explorer). Other spoofer logs show these
	// being zeroed. Forensic trail of game/EAC crashes gets wiped.
	inline int clear_event_logs()
	{
		static const wchar_t* kLogs[] = {
			L"Application", L"Security", L"System",
			L"Setup", L"HardwareEvents", L"Internet Explorer",
			L"Windows PowerShell"
		};
		int cleared = 0;
		for (const wchar_t* log : kLogs)
		{
			HANDLE h = OpenEventLogW(nullptr, log);
			if (!h)
				continue;
			if (ClearEventLogW(h, nullptr))
				cleared++;
			CloseEventLog(h);
		}
		return cleared;
	}

	// Rewrites the EDID serial bytes stored under
	// HKLM\SYSTEM\CurrentControlSet\Enum\DISPLAY\<MFG>\<INSTANCE>\Device Parameters
	// so EAC's EnumDisplayDevices + EDID parse returns new monitor identity.
	// EDID byte layout: bytes 12-13 = ManufacturerId, 14-15 = ProductCode,
	// 16-19 = SerialNumber (little-endian uint32).
	inline int spoof_monitor_edid()
	{
		int touched = 0;
		const std::wstring display_root = L"SYSTEM\\CurrentControlSet\\Enum\\DISPLAY";
		for (const auto& mfg : enum_subkeys(HKEY_LOCAL_MACHINE, display_root))
		{
			std::wstring mfg_path = display_root + L"\\" + mfg;
			for (const auto& inst : enum_subkeys(HKEY_LOCAL_MACHINE, mfg_path))
			{
				std::wstring dp = mfg_path + L"\\" + inst + L"\\Device Parameters";
				HKEY hk = nullptr;
				if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, dp.c_str(), 0,
						KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
					continue;

				DWORD type = 0, sz = 0;
				if (RegQueryValueExW(hk, L"EDID", nullptr, &type, nullptr, &sz) == ERROR_SUCCESS
					&& type == REG_BINARY && sz >= 128 && sz <= 4096)
				{
					std::vector<uint8_t> edid(sz);
					if (RegQueryValueExW(hk, L"EDID", nullptr, &type, edid.data(), &sz) == ERROR_SUCCESS &&
						edid.size() >= 128 &&
						edid[0] == 0x00 && edid[1] == 0xFF && edid[2] == 0xFF && edid[3] == 0xFF &&
						edid[4] == 0xFF && edid[5] == 0xFF && edid[6] == 0xFF && edid[7] == 0x00)
					{
						// Rewrite only the 32-bit serial number (bytes 12..15) so Week/Year/Version/Revision (16..19) stay valid.
						uint32_t new_serial = rand_u32();
						edid[12] = static_cast<uint8_t>(new_serial & 0xFF);
						edid[13] = static_cast<uint8_t>((new_serial >> 8) & 0xFF);
						edid[14] = static_cast<uint8_t>((new_serial >> 16) & 0xFF);
						edid[15] = static_cast<uint8_t>((new_serial >> 24) & 0xFF);

						// EDID checksum: sum of first 128 bytes mod 256 = 0
						uint8_t sum = 0;
						for (int i = 0; i < 127; ++i) sum += edid[i];
						edid[127] = static_cast<uint8_t>(0x100 - sum);

						// A CEA/CTA extension block carries its own checksum at +127.
						if (edid.size() >= 256)
						{
							uint8_t ext = 0;
							for (size_t i = 128; i < 255; ++i) ext += edid[i];
							edid[255] = static_cast<uint8_t>(0x100 - ext);
						}

						if (RegSetValueExW(hk, L"EDID", 0, REG_BINARY,
								edid.data(), sz) == ERROR_SUCCESS)
							touched++;
					}
				}
				RegCloseKey(hk);
			}
		}
		return touched;
	}

	// Cleans stale non-active DosDevices entries in HKLM\SYSTEM\MountedDevices
	// while preserving all active fixed-drive letters (e.g. C:) and Volume{} GUIDs
	// so Windows MountMgr never loses boot or system volume mappings.
	inline int spoof_mounted_devices()
	{
		int touched = 0;
		HKEY hk = nullptr;
		if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\MountedDevices", 0,
				KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
			return 0;

		DWORD active_drives = GetLogicalDrives();
		std::vector<std::wstring> to_delete;

		wchar_t name[512];
		for (DWORD i = 0; ; ++i)
		{
			DWORD name_len = 512;
			DWORD type = 0, sz = 0;
			LSTATUS st = RegEnumValueW(hk, i, name, &name_len, nullptr, &type, nullptr, &sz);
			if (st == ERROR_MORE_DATA)
				continue;
			if (st != ERROR_SUCCESS)
				break;
			if (type != REG_BINARY || sz == 0 || sz > 4096)
				continue;

			// Never touch \??\Volume{...} or active fixed drive letters (especially boot/system C:)
			std::wstring vn(name, name_len);
			constexpr wchar_t kDosPfx[] = L"\\DosDevices\\";
			if (vn.rfind(kDosPfx, 0) != 0)
				continue;
			if (vn.size() < wcslen(kDosPfx) + 2 || vn[wcslen(kDosPfx) + 1] != L':')
				continue;
			wchar_t letter = static_cast<wchar_t>(towupper(vn[wcslen(kDosPfx)]));
			if (letter < L'A' || letter > L'Z')
				continue;
			if (active_drives & (1u << (letter - L'A')))
				continue;

			to_delete.push_back(vn);
		}

		for (const auto& vn : to_delete)
		{
			if (RegDeleteValueW(hk, vn.c_str()) == ERROR_SUCCESS)
				touched++;
		}
		RegCloseKey(hk);
		return touched;
	}

	// Rewrites the HwProfileGuid under
	// HKLM\SYSTEM\CurrentControlSet\Control\IDConfigDB\Hardware Profiles\0001
	// Added to the fingerprint set by the other spoofer; EAC reads it via
	// GetCurrentHwProfile().
	inline void spoof_hw_profile_guid()
	{
		reg_set_sz(HKEY_LOCAL_MACHINE,
			L"SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001",
			L"HwProfileGuid", make_guid_str(true, false));
	}

	// Resets the USN change journal on C: so file-system history hash changes.
	// Needs admin; failures are silent (journal may not exist on that volume).
	inline bool reset_usn_journal(wchar_t drive_letter)
	{
		wchar_t root[] = L"C:\\";
		root[0] = drive_letter;
		if (GetDriveTypeW(root) != DRIVE_FIXED)
			return false;
		wchar_t fs_name[32]{};
		if (!GetVolumeInformationW(root, nullptr, 0, nullptr, nullptr, nullptr, fs_name, 32) ||
			_wcsicmp(fs_name, L"NTFS") != 0)
			return false;

		wchar_t path[8];
		swprintf_s(path, L"\\\\.\\%c:", drive_letter);
		HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE,
			FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
			OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
		if (h == INVALID_HANDLE_VALUE)
			return false;

		DELETE_USN_JOURNAL_DATA del{};
		del.UsnJournalID = 0; // ignored with DELETE_USN_JOURNAL_DELETE
		del.DeleteFlags = USN_DELETE_FLAG_DELETE | USN_DELETE_FLAG_NOTIFY;
		DWORD ret = 0;
		DeviceIoControl(h, FSCTL_DELETE_USN_JOURNAL, &del, sizeof(del),
			nullptr, 0, &ret, nullptr);

		CREATE_USN_JOURNAL_DATA create{};
		create.MaximumSize = 32 * 1024 * 1024;
		create.AllocationDelta = 8 * 1024 * 1024;
		BOOL ok = DeviceIoControl(h, FSCTL_CREATE_USN_JOURNAL, &create, sizeof(create),
			nullptr, 0, &ret, nullptr);
		CloseHandle(h);
		return ok != FALSE;
	}

	// Covers every extra surface the reference spoofer touches that the
	// PublicSpoofer core chain didn't already: HwProfileGuid, EDID, mounted
	// devices, event logs, USN journal.
	inline void spoof_extended_fingerprints(
		bool spoof_edid = true,
		bool spoof_hwprofile = true,
		bool spoof_mounted = true,
		bool clean_logs_usn = true)
	{
		if (spoof_hwprofile) spoof_hw_profile_guid();
		if (spoof_edid) spoof_monitor_edid();
		if (spoof_mounted) spoof_mounted_devices();
		if (clean_logs_usn)
		{
			clear_event_logs();
			for (wchar_t d : get_fixed_drives())
				reset_usn_journal(d);
		}
	}

	// Scrub game / AC / launcher entries inside BAM/DAM UserSettings by value
	// instead of deleting the <SID> container key itself (which bam.sys often
	// rejects with ERROR_ACCESS_DENIED and would mask spoofer BAM hits).
	inline void scrub_bam_game_traces(DeepCleanReport* rep = nullptr)
	{
		static const wchar_t* kRoots[] = {
			L"SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings",
			L"SYSTEM\\CurrentControlSet\\Services\\bam\\UserSettings",
			L"SYSTEM\\CurrentControlSet\\Services\\dam\\State\\UserSettings"
		};
		static const wchar_t* kNeedles[] = {
			L"ROB RUN", L"ROBRUN", L"ROB_RUN", L"KEFIR",
			L"EASYANTICHEAT", L"START_PROTECTED_GAME",
			L"UNITYCRASHHANDLER", L"CRASHPAD", L"CRASHREPORT",
			L"EPICONLINESERVICES", L"EPICGAMESLAUNCHER",
			L"STEAM.EXE", L"STEAMWEBHELPER", L"GAMEOVERLAYUI"
		};

		for (const wchar_t* root : kRoots)
		{
			for (const auto& sid : enum_subkeys(HKEY_LOCAL_MACHINE, root))
			{
				std::wstring sub = std::wstring(root) + L"\\" + sid;
				HKEY hk = nullptr;
				if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub.c_str(), 0,
						KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
					continue;

				std::vector<wchar_t> name(16384);
				std::vector<std::wstring> kill;
				DWORD vidx = 0;
				for (;;)
				{
					DWORD nlen = static_cast<DWORD>(name.size());
					DWORD type = 0;
					LSTATUS st = RegEnumValueW(hk, vidx, name.data(), &nlen, nullptr, &type, nullptr, nullptr);
					if (st == ERROR_MORE_DATA)
					{
						if (name.size() < 65536) { name.resize(65536); continue; }
						++vidx;
						continue;
					}
					if (st != ERROR_SUCCESS) break;
					++vidx;

					std::wstring w(name.data(), nlen);
					std::wstring up = w;
					for (auto& c : up) c = static_cast<wchar_t>(towupper(c));
					for (const wchar_t* nd : kNeedles)
					{
						if (up.find(nd) != std::wstring::npos)
						{
							kill.push_back(std::move(w));
							break;
						}
					}
				}
				for (const auto& k : kill)
				{
					if (RegDeleteValueW(hk, k.c_str()) == ERROR_SUCCESS)
					{
						if (rep) rep->reg_deleted++;
					}
					else if (rep)
					{
						rep->reg_failed++;
					}
				}
				RegCloseKey(hk);
			}
		}
	}

	inline void run_deep_cleaner_parity(const std::vector<std::wstring>& steam_roots, DeepCleanReport* rep = nullptr)
	{
		enable_all_cleaner_privileges();

		// 0. Freeze the writers before we clean: kill live processes + stop
		//    the EAC/Steam/EOS services so nothing re-seeds telemetry or locks files mid-sweep.
		int killed = kill_anticheat_processes();
		int stopped = stop_anticheat_services();
		if (rep)
		{
			rep->processes_killed += killed;
			rep->services_stopped += stopped;
		}

		// 1. Windows INF setupapi.dev.log, RecentFileCache, EAC sys & safe setup logs
		wchar_t win_dir[MAX_PATH]{};
		if (GetWindowsDirectoryW(win_dir, MAX_PATH) > 0)
		{
			std::wstring w(win_dir);
			delete_path_quiet(w + NYX_OBFW(L"\\INF\\setupapi.dev.log"), rep, true);
			delete_path_quiet(w + NYX_OBFW(L"\\AppCompat\\Programs\\RecentFileCache.bcf"), rep, true);
			delete_path_quiet(w + NYX_OBFW(L"\\System32\\drivers\\EasyAntiCheat.sys"), rep, true);
			delete_path_quiet(w + NYX_OBFW(L"\\System32\\drivers\\EasyAntiCheat_EOS.sys"), rep, true);
			purge_dir_contents(w + L"\\Logs\\NetSetup", nullptr, 0, rep);
		}

		// 2. ProgramData caches, ClipSVC, WER
		wchar_t* prog_data = nullptr;
		if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramData, 0, nullptr, &prog_data)) && prog_data)
		{
			std::wstring pd(prog_data);
			CoTaskMemFree(prog_data);
			purge_dir_contents(pd + NYX_OBFW(L"\\Microsoft\\Windows\\Caches"), nullptr, 0, rep);
			purge_dir_contents(pd + NYX_OBFW(L"\\Microsoft\\Windows\\ClipSVC\\Archive\\Apps"), nullptr, 0, rep);
			purge_dir_contents(pd + NYX_OBFW(L"\\Microsoft\\Windows\\ClipSVC\\Archive\\KeyHolder"), nullptr, 0, rep);
			purge_dir_contents(pd + NYX_OBFW(L"\\Microsoft\\Windows\\WER\\ReportArchive"), nullptr, 0, rep);
			purge_dir_contents(pd + NYX_OBFW(L"\\Microsoft\\Windows\\WER\\ReportQueue"), nullptr, 0, rep);
			purge_dir_contents(pd + NYX_OBFW(L"\\Microsoft\\Windows\\WER\\Temp"), nullptr, 0, rep);
		}

		// 3. User AppData (Local, LocalLow, Roaming) across all real user profiles
		//    (handles separate-admin UAC where KnownFolders point to Admin instead of player).
		std::vector<std::wstring> local_dirs;
		std::vector<std::wstring> roaming_dirs;
		std::vector<std::wstring> locallow_dirs;

		wchar_t* local_app = nullptr;
		if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &local_app)) && local_app)
		{
			add_unique_dir(local_dirs, local_app);
			CoTaskMemFree(local_app);
		}
		wchar_t* roaming_app = nullptr;
		if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_RoamingAppData, 0, nullptr, &roaming_app)) && roaming_app)
		{
			add_unique_dir(roaming_dirs, roaming_app);
			CoTaskMemFree(roaming_app);
		}
		wchar_t* low_app = nullptr;
		if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppDataLow, 0, nullptr, &low_app)) && low_app)
		{
			add_unique_dir(locallow_dirs, low_app);
			CoTaskMemFree(low_app);
		}
		for (const auto& up : get_all_user_profile_dirs())
		{
			add_unique_dir(local_dirs, up + L"\\AppData\\Local");
			add_unique_dir(roaming_dirs, up + L"\\AppData\\Roaming");
			add_unique_dir(locallow_dirs, up + L"\\AppData\\LocalLow");
		}

		for (const auto& la : local_dirs)
		{
			delete_path_quiet(la + NYX_OBFW(L"\\D3DSCache"), rep);
			delete_path_quiet(la + NYX_OBFW(L"\\Steam\\htmlcache"), rep);
			delete_path_quiet(la + NYX_OBFW(L"\\EasyAntiCheat"), rep);
			delete_path_quiet(la + NYX_OBFW(L"\\EasyAntiCheat_EOS"), rep);
			delete_path_quiet(la + NYX_OBFW(L"\\FortniteGame"), rep);
			delete_path_quiet(la + NYX_OBFW(L"\\EpicGamesLauncher"), rep);
			delete_path_quiet(la + NYX_OBFW(L"\\Intel\\ShaderCache"), rep);
			delete_path_quiet(la + NYX_OBFW(L"\\Intel\\DXCache"), rep);
			delete_path_quiet(la + NYX_OBFW(L"\\Intel\\GCC"), rep);
			delete_path_quiet(la + NYX_OBFW(L"\\Intel\\Arc Control"), rep);
			delete_path_quiet(la + NYX_OBFW(L"\\Intel\\GraphicsCommandCenter"), rep);
			purge_dir_contents(la + NYX_OBFW(L"\\Microsoft\\Windows\\Caches"), nullptr, 0, rep);
		}

		for (const auto& ll : locallow_dirs)
		{
			purge_dir_contents(ll + NYX_OBFW(L"\\Microsoft\\CryptnetUrlCache\\Content"), nullptr, 0, rep);
			purge_dir_contents(ll + NYX_OBFW(L"\\Microsoft\\CryptnetUrlCache\\MetaData"), nullptr, 0, rep);
			delete_path_quiet(ll + NYX_OBFW(L"\\AMD\\DxCache"), rep);
			delete_path_quiet(ll + NYX_OBFW(L"\\AMD\\GLCache"), rep);
			delete_path_quiet(ll + NYX_OBFW(L"\\NVIDIA\\PerDriverVersion\\DXCache"), rep);
			delete_path_quiet(ll + NYX_OBFW(L"\\NVIDIA\\PerDriverVersion\\GLCache"), rep);
			delete_path_quiet(ll + NYX_OBFW(L"\\Intel\\ShaderCache"), rep);
			delete_path_quiet(ll + NYX_OBFW(L"\\Intel\\DxCache"), rep);
			delete_path_quiet(ll + NYX_OBFW(L"\\Kefir"), rep);
			delete_path_quiet(ll + NYX_OBFW(L"\\Unity"), rep);
			delete_path_quiet(ll + NYX_OBFW(L"\\Facepunch Studios LTD\\Rust"), rep);
		}

		reg_del_tree(HKEY_CURRENT_USER, NYX_OBFW(L"Software\\Kefir"), rep);
		reg_del_tree(HKEY_CURRENT_USER, NYX_OBFW(L"Software\\Unity"), rep);
		reg_del_tree(HKEY_CURRENT_USER, NYX_OBFW(L"Software\\Unity Technologies"), rep);
		reg_del_tree(HKEY_CURRENT_USER, NYX_OBFW(L"Software\\Facepunch Studios LTD\\Rust"), rep);

		for (const auto& ra : roaming_dirs)
		{
			delete_path_quiet(ra + NYX_OBFW(L"\\EasyAntiCheat"), rep);
			delete_path_quiet(ra + NYX_OBFW(L"\\EasyAntiCheat_EOS"), rep);
			delete_path_quiet(ra + NYX_OBFW(L"\\Sentry"), rep);
			delete_path_quiet(ra + NYX_OBFW(L"\\NVIDIA\\ComputeCache"), rep);
		}

		std::wstring pfx86 = get_env_var(L"ProgramFiles(x86)");
		if (!pfx86.empty())
			delete_path_quiet(pfx86 + NYX_OBFW(L"\\EasyAntiCheat"), rep);

		// 4. Steam config & userdata trace files
		for (const auto& root : steam_roots)
		{
			delete_path_quiet(root + L"\\config\\config.vdf", rep, true);
			delete_path_quiet(root + L"\\config\\DialogConfig.vdf", rep, true);
			delete_path_quiet(root + L"\\config\\virtualgamepadinfo.txt", rep, true);
			purge_dir_contents(root + L"\\config", L"DialogConfigOverlay_*.vdf", 0, rep);

			std::wstring userdata = root + L"\\userdata";
			for (const auto& uid : [&]() {
				std::vector<std::wstring> ids;
				WIN32_FIND_DATAW fd{};
				HANDLE h = FindFirstFileW((userdata + L"\\*").c_str(), &fd);
				if (h != INVALID_HANDLE_VALUE)
				{
					do {
						if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
							wcscmp(fd.cFileName, L".") != 0 && wcscmp(fd.cFileName, L"..") != 0)
							ids.emplace_back(fd.cFileName);
					} while (FindNextFileW(h, &fd));
					FindClose(h);
				}
				return ids;
			}())
			{
				std::wstring ubase = userdata + L"\\" + uid;
				delete_path_quiet(ubase + L"\\config\\localconfig.vdf", rep, true);
				delete_path_quiet(ubase + L"\\config\\shortcuts.vdf", rep, true);
				delete_path_quiet(ubase + L"\\config\\licensecache", rep);
				delete_path_quiet(ubase + L"\\config\\cloudstorage", rep);
				delete_path_quiet(ubase + L"\\config\\librarycache", rep);
				delete_path_quiet(ubase + L"\\querycache", rep);
				delete_path_quiet(ubase + L"\\gamerecordings", rep);
				delete_path_quiet(ubase + L"\\252490", rep);
				delete_path_quiet(ubase + L"\\4262460", rep);
			}
		}

		// 4b. Rotated / renamed anticheat + vendor leftovers (prefix sweep)
		nuke_anticheat_and_vendor_leftovers(rep);

		// 4c. Flush DNS resolver cache (sentry.i.kefir.games, steamserver, etc.)
		if (HMODULE dh = GetModuleHandleW(L"dnsapi.dll"); dh)
		{
			using FnFlush = BOOL(WINAPI*)(void);
			if (auto fn = reinterpret_cast<FnFlush>(GetProcAddress(dh, "DnsFlushResolverCache")))
				fn();
		}
		else if (HMODULE dh2 = LoadLibraryW(L"dnsapi.dll"); dh2)
		{
			using FnFlush = BOOL(WINAPI*)(void);
			if (auto fn = reinterpret_cast<FnFlush>(GetProcAddress(dh2, "DnsFlushResolverCache")))
				fn();
			FreeLibrary(dh2);
		}

		// 5. Machine-wide trace registry keys (scrub BAM/DAM by value safely)
		reg_del_tree(HKEY_LOCAL_MACHINE, NYX_OBFW(L"SOFTWARE\\Microsoft\\Dfrg\\Statistics"), rep);
		scrub_bam_game_traces(rep);
		reg_del_tree(HKEY_LOCAL_MACHINE, NYX_OBFW(L"SYSTEM\\CurrentControlSet\\Services\\RdyBoost\\Parameters"), rep);

		// 6. Per-user HKU trace registry keys (skip .DEFAULT and built-in service SIDs;
		//    preserve OneDrive, IdentityCRL/MSA, and Explorer shell Bags/MRU).
		for (const auto& sid : enum_subkeys(HKEY_USERS, L""))
		{
			const bool is_real_user =
				(sid.rfind(L"S-1-5-21-", 0) == 0) ||
				(sid.rfind(L"S-1-12-1-", 0) == 0);
			if (!is_real_user)
				continue;

			if (sid.ends_with(L"_Classes"))
			{
				reg_del_tree(HKEY_USERS, sid + L"\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache", rep);
				continue;
			}

			reg_del_tree(HKEY_USERS, sid + L"\\Software\\Epic Games", rep);
			reg_del_tree(HKEY_USERS, sid + L"\\Software\\Kefir", rep);
			reg_del_tree(HKEY_USERS, sid + L"\\Software\\Unity", rep);
			reg_del_tree(HKEY_USERS, sid + L"\\Software\\Unity Technologies", rep);
			reg_del_tree(HKEY_USERS, sid + L"\\Software\\Facepunch Studios LTD\\Rust", rep);
			reg_del_tree(HKEY_USERS, sid + L"\\Software\\Valve\\Steam\\ActiveProcess", rep);
			reg_del_tree(HKEY_USERS, sid + L"\\Software\\Valve\\Steam\\Apps", rep);
			reg_del_tree(HKEY_USERS, sid + L"\\Software\\Valve\\Steam\\Users", rep);
			reg_del_tree(HKEY_USERS, sid + L"\\Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Store", rep);
		}
	}

	// Safe opt-out-capable Steam auth & session cache scrub (signs out Steam locally
	// so previous banned SteamID tokens / ssfn sentry files cannot link accounts).
	inline void clean_steam_auth_traces(const std::vector<std::wstring>& steam_roots, DeepCleanReport* rep = nullptr)
	{
		for (const auto& sr : steam_roots)
		{
			delete_path_quiet(sr + L"\\config\\loginusers.vdf", rep, true);
			delete_path_quiet(sr + L"\\config\\avatarcache", rep);
			delete_path_quiet(sr + L"\\logs", rep);
			delete_path_quiet(sr + L"\\dumps", rep);
			delete_path_quiet(sr + L"\\appcache\\httpcache", rep);
			delete_path_quiet(sr + L"\\appcache\\stats", rep);

			WIN32_FIND_DATAW fd{};
			HANDLE hf = FindFirstFileW((sr + L"\\ssfn*").c_str(), &fd);
			if (hf != INVALID_HANDLE_VALUE)
			{
				do
				{
					if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
						delete_path_quiet(sr + L"\\" + fd.cFileName, rep, true);
				} while (FindNextFileW(hf, &fd));
				FindClose(hf);
			}
		}

		reg_del_val(HKEY_CURRENT_USER, L"Software\\Valve\\Steam", L"AutoLoginUser");
		reg_del_val(HKEY_CURRENT_USER, L"Software\\Valve\\Steam", L"LastGameNameUsed");
		reg_del_tree(HKEY_CURRENT_USER, L"Software\\Valve\\Steam\\ActiveProcess", rep);

		for (const auto& sid : enum_subkeys(HKEY_USERS, L""))
		{
			const bool is_real_user =
				(sid.rfind(L"S-1-5-21-", 0) == 0) ||
				(sid.rfind(L"S-1-12-1-", 0) == 0);
			if (!is_real_user || sid.ends_with(L"_Classes"))
				continue;
			reg_del_val(HKEY_USERS, sid + L"\\Software\\Valve\\Steam", L"AutoLoginUser");
			reg_del_val(HKEY_USERS, sid + L"\\Software\\Valve\\Steam", L"LastGameNameUsed");
			reg_del_tree(HKEY_USERS, sid + L"\\Software\\Valve\\Steam\\ActiveProcess", rep);
		}
	}
}
