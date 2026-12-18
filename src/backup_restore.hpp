// src/backup_restore.hpp — Automatic pre-spoof backup, crash recovery, and full revert
#pragma once

#include <Windows.h>
#include <shlobj.h>
#include <setupapi.h>

#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "obf.hpp"
#include "usermode.h"
#include "profile_store.hpp"

#pragma comment(lib, "setupapi.lib")

namespace aegis::backup
{
	namespace detail
	{
		constexpr uint32_t kMagic = 0x424B5031u; // 'BKP1'
		constexpr uint32_t kVersion = 1;

		struct SavedValue
		{
			HKEY root = HKEY_LOCAL_MACHINE;
			std::wstring subkey;
			std::wstring name;
			DWORD type = REG_NONE;
			bool existed = false;
			std::vector<uint8_t> data;
		};

		inline std::filesystem::path backup_dir()
		{
			wchar_t* prog_data = nullptr;
			std::filesystem::path base;
			if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramData, 0, nullptr, &prog_data)) && prog_data)
			{
				base = std::filesystem::path(prog_data);
				CoTaskMemFree(prog_data);
			}
			else
			{
				base = L"C:\\ProgramData";
			}
			return base / L"SysIntegrityBackup";
		}

		inline std::filesystem::path initial_backup_path() { return backup_dir() / L"initial_backup.bin"; }
		inline std::filesystem::path last_backup_path()    { return backup_dir() / L"last_backup.bin"; }
		inline std::filesystem::path in_progress_flag()    { return backup_dir() / L"in_progress.flag"; }

		inline void push_u32(std::vector<uint8_t>& b, uint32_t v)
		{
			for (int i = 0; i < 4; ++i)
				b.push_back(static_cast<uint8_t>((v >> (i * 8)) & 0xFF));
		}

		inline void push_u64(std::vector<uint8_t>& b, uint64_t v)
		{
			for (int i = 0; i < 8; ++i)
				b.push_back(static_cast<uint8_t>((v >> (i * 8)) & 0xFF));
		}

		inline void push_wstr(std::vector<uint8_t>& b, const std::wstring& s)
		{
			push_u32(b, static_cast<uint32_t>(s.size()));
			if (!s.empty())
			{
				const auto* p = reinterpret_cast<const uint8_t*>(s.data());
				b.insert(b.end(), p, p + s.size() * sizeof(wchar_t));
			}
		}

		struct Reader
		{
			const uint8_t* p = nullptr;
			size_t n = 0;
			size_t o = 0;
			bool ok = true;

			uint32_t u32()
			{
				if (!ok || o + 4 > n) { ok = false; return 0; }
				uint32_t v = 0;
				for (int i = 0; i < 4; ++i)
					v |= (static_cast<uint32_t>(p[o + i]) << (i * 8));
				o += 4;
				return v;
			}

			uint64_t u64()
			{
				if (!ok || o + 8 > n) { ok = false; return 0; }
				uint64_t v = 0;
				for (int i = 0; i < 8; ++i)
					v |= (static_cast<uint64_t>(p[o + i]) << (i * 8));
				o += 8;
				return v;
			}

			std::wstring wstr()
			{
				uint32_t len = u32();
				if (!ok || len > 32768 || o + static_cast<size_t>(len) * 2 > n) { ok = false; return L""; }
				std::wstring s(reinterpret_cast<const wchar_t*>(p + o), len);
				o += static_cast<size_t>(len) * 2;
				return s;
			}
		};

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

		inline void capture_value(std::vector<SavedValue>& out, HKEY root, const std::wstring& subkey, const std::wstring& name)
		{
			SavedValue sv;
			sv.root = root;
			sv.subkey = subkey;
			sv.name = name;

			HKEY hk = nullptr;
			if (RegOpenKeyExW(root, subkey.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hk) == ERROR_SUCCESS)
			{
				DWORD type = 0, sz = 0;
				if (RegQueryValueExW(hk, name.c_str(), nullptr, &type, nullptr, &sz) == ERROR_SUCCESS && sz <= 65536)
				{
					sv.data.resize(sz);
					if (RegQueryValueExW(hk, name.c_str(), nullptr, &type, sv.data.data(), &sz) == ERROR_SUCCESS)
					{
						sv.type = type;
						sv.existed = true;
						sv.data.resize(sz);
					}
				}
				RegCloseKey(hk);
			}
			out.push_back(std::move(sv));
		}

		inline void capture_all_values_in_key(std::vector<SavedValue>& out, HKEY root, const std::wstring& subkey)
		{
			HKEY hk = nullptr;
			if (RegOpenKeyExW(root, subkey.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
				return;
			wchar_t name[512]{};
			for (DWORD i = 0; ; ++i)
			{
				DWORD nlen = 512, type = 0, sz = 0;
				if (RegEnumValueW(hk, i, name, &nlen, nullptr, &type, nullptr, &sz) != ERROR_SUCCESS)
					break;
				if (sz <= 65536)
				{
					SavedValue sv;
					sv.root = root;
					sv.subkey = subkey;
					sv.name = std::wstring(name, nlen);
					sv.type = type;
					sv.existed = true;
					sv.data.resize(sz);
					if (RegQueryValueExW(hk, sv.name.c_str(), nullptr, &type, sv.data.data(), &sz) == ERROR_SUCCESS)
					{
						sv.data.resize(sz);
						out.push_back(std::move(sv));
					}
				}
			}
			RegCloseKey(hk);
		}

		inline bool write_backup_file(const std::filesystem::path& path, const std::vector<SavedValue>& items)
		{
			std::error_code ec;
			std::filesystem::create_directories(path.parent_path(), ec);

			std::vector<uint8_t> buf;
			push_u32(buf, kMagic);
			push_u32(buf, kVersion);
			push_u32(buf, static_cast<uint32_t>(items.size()));

			for (const auto& sv : items)
			{
				push_u64(buf, reinterpret_cast<uintptr_t>(sv.root));
				push_wstr(buf, sv.subkey);
				push_wstr(buf, sv.name);
				push_u32(buf, sv.type);
				push_u32(buf, sv.existed ? 1u : 0u);
				push_u32(buf, static_cast<uint32_t>(sv.data.size()));
				buf.insert(buf.end(), sv.data.begin(), sv.data.end());
			}

			std::ofstream os(path, std::ios::binary | std::ios::trunc);
			if (!os) return false;
			os.write(reinterpret_cast<const char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
			return static_cast<bool>(os);
		}

		inline bool read_backup_file(const std::filesystem::path& path, std::vector<SavedValue>& out)
		{
			std::ifstream is(path, std::ios::binary | std::ios::ate);
			if (!is) return false;
			auto sz = is.tellg();
			if (sz < 12) return false;
			std::vector<uint8_t> raw(static_cast<size_t>(sz));
			is.seekg(0);
			if (!is.read(reinterpret_cast<char*>(raw.data()), sz))
				return false;

			Reader r{ raw.data(), raw.size() };
			if (r.u32() != kMagic || r.u32() != kVersion)
				return false;
			uint32_t count = r.u32();
			if (count > 8192)
				return false;

			for (uint32_t i = 0; i < count && r.ok; ++i)
			{
				SavedValue sv;
				uint64_t root_val = r.u64();
				sv.root = (root_val == reinterpret_cast<uintptr_t>(HKEY_CURRENT_USER))
					? HKEY_CURRENT_USER : HKEY_LOCAL_MACHINE;
				sv.subkey = r.wstr();
				sv.name = r.wstr();
				sv.type = r.u32();
				sv.existed = (r.u32() != 0);
				uint32_t dlen = r.u32();
				if (!r.ok || dlen > 65536 || r.o + dlen > r.n) { r.ok = false; break; }
				sv.data.assign(raw.begin() + r.o, raw.begin() + r.o + dlen);
				r.o += dlen;
				out.push_back(std::move(sv));
			}
			return r.ok;
		}
	} // namespace detail

	inline void mark_in_progress()
	{
		std::error_code ec;
		std::filesystem::create_directories(detail::backup_dir(), ec);
		std::ofstream os(detail::in_progress_flag(), std::ios::trunc);
		os << "1";
	}

	inline void clear_in_progress()
	{
		std::error_code ec;
		std::filesystem::remove(detail::in_progress_flag(), ec);
	}

	inline bool has_dirty_shutdown()
	{
		std::error_code ec;
		return std::filesystem::exists(detail::in_progress_flag(), ec);
	}

	inline bool create_backup()
	{
		std::vector<detail::SavedValue> items;

		// Core Windows & hardware identity keys
		detail::capture_value(items, HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography", L"MachineGuid");
		detail::capture_value(items, HKEY_LOCAL_MACHINE, L"SOFTWARE\\WOW6432Node\\Microsoft\\Cryptography", L"MachineGuid");
		detail::capture_value(items, HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"ProductId");
		detail::capture_value(items, HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"BuildGUID");
		detail::capture_value(items, HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"UBR");
		detail::capture_value(items, HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"InstallDate");
		detail::capture_value(items, HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"InstallTime");
		detail::capture_value(items, HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\SQMClient", L"MachineId");
		detail::capture_value(items, HKEY_CURRENT_USER,  L"SOFTWARE\\Microsoft\\SQMClient", L"UserId");
		detail::capture_value(items, HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName", L"ComputerName");
		detail::capture_value(items, HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ActiveComputerName", L"ComputerName");
		detail::capture_value(items, HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", L"Hostname");
		detail::capture_value(items, HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", L"NV Hostname");
		detail::capture_value(items, HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001", L"HwProfileGuid");

		detail::capture_all_values_in_key(items, HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS");
		detail::capture_all_values_in_key(items, HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\SystemInformation");
		detail::capture_all_values_in_key(items, HKEY_LOCAL_MACHINE, L"SYSTEM\\MountedDevices");

		// Display class BiosString backups (all GPUs)
		const std::wstring disp_cls = L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}";
		for (const auto& sub : detail::enum_subkeys(HKEY_LOCAL_MACHINE, disp_cls))
		{
			if (sub.size() == 4 && iswdigit(sub[0]))
				detail::capture_value(items, HKEY_LOCAL_MACHINE, disp_cls + L"\\" + sub, L"HardwareInformation.BiosString");
		}

		// Control\Video mirrors the same VBIOS string and survives a driver
		// uninstall, so the restore path has to carry it too. Without this,
		// reverting after a driver refresh left the spoofed mirror in place.
		const std::wstring video_root = L"SYSTEM\\CurrentControlSet\\Control\\Video";
		for (const auto& vid_guid : detail::enum_subkeys(HKEY_LOCAL_MACHINE, video_root))
		{
			for (const auto& child : detail::enum_subkeys(HKEY_LOCAL_MACHINE, video_root + L"\\" + vid_guid))
			{
				if (child.size() == 4 && iswdigit(child[0]))
					detail::capture_value(items, HKEY_LOCAL_MACHINE,
						video_root + L"\\" + vid_guid + L"\\" + child, L"HardwareInformation.BiosString");
			}
		}

		// Network adapter MAC backups
		const std::wstring net_cls = L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}";
		for (const auto& sub : detail::enum_subkeys(HKEY_LOCAL_MACHINE, net_cls))
		{
			if (sub.size() == 4 && iswdigit(sub[0]))
				detail::capture_value(items, HKEY_LOCAL_MACHINE, net_cls + L"\\" + sub, L"NetworkAddress");
		}

		// Monitor EDID backups
		const std::wstring disp_enum = L"SYSTEM\\CurrentControlSet\\Enum\\DISPLAY";
		for (const auto& mfg : detail::enum_subkeys(HKEY_LOCAL_MACHINE, disp_enum))
		{
			for (const auto& inst : detail::enum_subkeys(HKEY_LOCAL_MACHINE, disp_enum + L"\\" + mfg))
			{
				detail::capture_value(items, HKEY_LOCAL_MACHINE,
					disp_enum + L"\\" + mfg + L"\\" + inst + L"\\Device Parameters", L"EDID");
			}
		}

		bool ok_last = detail::write_backup_file(detail::last_backup_path(), items);
		std::error_code ec;
		if (!std::filesystem::exists(detail::initial_backup_path(), ec))
			detail::write_backup_file(detail::initial_backup_path(), items);

		return ok_last;
	}

	inline bool restore_backup(bool prefer_initial = true)
	{
		std::filesystem::path src = detail::last_backup_path();
		std::error_code ec;
		if (prefer_initial && std::filesystem::exists(detail::initial_backup_path(), ec))
			src = detail::initial_backup_path();

		std::vector<detail::SavedValue> items;
		bool file_ok = detail::read_backup_file(src, items);
		if (file_ok)
		{
			for (const auto& sv : items)
			{
				if (!sv.existed)
				{
					HKEY hk = nullptr;
					if (RegOpenKeyExW(sv.root, sv.subkey.c_str(), 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &hk) == ERROR_SUCCESS)
					{
						RegDeleteValueW(hk, sv.name.c_str());
						RegCloseKey(hk);
					}
					continue;
				}
				HKEY hk = nullptr;
				DWORD disp = 0;
				if (RegCreateKeyExW(sv.root, sv.subkey.c_str(), 0, nullptr, 0,
						KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &hk, &disp) == ERROR_SUCCESS)
				{
					RegSetValueExW(hk, sv.name.c_str(), 0, sv.type,
						sv.data.empty() ? nullptr : sv.data.data(),
						static_cast<DWORD>(sv.data.size()));
					RegCloseKey(hk);
				}
			}
		}

		// Also run the built-in journal restores & remove boot persistence
		std::wstring err;
		WinIdRestore(err);
		WmiIdentityRestore(err);
		SurfacesRestore(err);
		if (JournalExists(L"tpm_quote.dat") || JournalExists(L"tpm_ek.dat") ||
			JournalExists(L"tpm_aik.dat") || JournalExists(L"tpm_clear.dat"))
		{
			TpmIdentityRestore(err);
		}
		ClearMacOverride(err);
		aegis::persist::remove_boot_persistence();
		RestartNetworkAdapters();

		// Display settings remain intact without tearing down WDDM

		clear_in_progress();
		return file_ok;
	}
} // namespace aegis::backup
