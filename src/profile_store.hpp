// src/profile_store.hpp — Encrypted persistent profile store & boot-start persistence
#pragma once

#include <Windows.h>
#include <bcrypt.h>
#include <cstring>
#include <string>
#include <vector>

#include "obf.hpp"
#include "usermode.h"

#pragma comment(lib, "bcrypt.lib")

namespace aegis::persist
{
	namespace detail
	{
		inline std::wstring store_reg_path()
		{
			return NYX_OBFW(L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Accessibility");
		}

		inline std::wstring store_val_name()
		{
			return NYX_OBFW(L"SessionCacheData");
		}

		inline std::wstring task_name()
		{
			return NYX_OBFW(L"\\Microsoft\\Windows\\Diagnosis\\HwIntegritySync");
		}

		inline bool run_silent_cmd(const std::wstring& cmd_line)
		{
			STARTUPINFOW si{};
			si.cb = sizeof(si);
			si.dwFlags = STARTF_USESHOWWINDOW;
			si.wShowWindow = SW_HIDE;
			PROCESS_INFORMATION pi{};
			std::wstring cmd = cmd_line;
			if (!CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE,
					CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi))
				return false;
			WaitForSingleObject(pi.hProcess, 15000);
			DWORD code = 1;
			GetExitCodeProcess(pi.hProcess, &code);
			CloseHandle(pi.hThread);
			CloseHandle(pi.hProcess);
			return code == 0;
		}
	} // namespace detail

	inline bool save_profile(const SPOOF_PROFILE& p)
	{
		struct StoredBlob
		{
			uint32_t magic = 0x53594E43u;
			uint8_t key[32]{};
			uint8_t payload[sizeof(SPOOF_PROFILE)]{};
		} blob{};

		BCryptGenRandom(nullptr, blob.key, sizeof(blob.key), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
		const uint8_t* raw = reinterpret_cast<const uint8_t*>(&p);
		for (size_t i = 0; i < sizeof(SPOOF_PROFILE); ++i)
			blob.payload[i] = raw[i] ^ blob.key[i % sizeof(blob.key)] ^ static_cast<uint8_t>((i * 29u) & 0xFFu);

		HKEY hk = nullptr;
		DWORD disp = 0;
		if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, detail::store_reg_path().c_str(), 0, nullptr, 0,
				KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &hk, &disp) != ERROR_SUCCESS)
			return false;

		LSTATUS st = RegSetValueExW(hk, detail::store_val_name().c_str(), 0, REG_BINARY,
			reinterpret_cast<const BYTE*>(&blob), sizeof(blob));
		RegCloseKey(hk);
		SecureZeroMemory(&blob, sizeof(blob));
		return st == ERROR_SUCCESS;
	}

	inline bool load_profile(SPOOF_PROFILE& out)
	{
		HKEY hk = nullptr;
		if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, detail::store_reg_path().c_str(), 0,
				KEY_READ | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
			return false;

		struct StoredBlob
		{
			uint32_t magic;
			uint8_t key[32];
			uint8_t payload[sizeof(SPOOF_PROFILE)];
		} blob{};

		DWORD type = 0;
		DWORD sz = sizeof(blob);
		LSTATUS st = RegQueryValueExW(hk, detail::store_val_name().c_str(), nullptr, &type,
			reinterpret_cast<BYTE*>(&blob), &sz);
		RegCloseKey(hk);

		if (st != ERROR_SUCCESS || type != REG_BINARY || sz != sizeof(blob) || blob.magic != 0x53594E43u)
		{
			SecureZeroMemory(&blob, sizeof(blob));
			return false;
		}

		uint8_t* dst = reinterpret_cast<uint8_t*>(&out);
		for (size_t i = 0; i < sizeof(SPOOF_PROFILE); ++i)
			dst[i] = blob.payload[i] ^ blob.key[i % sizeof(blob.key)] ^ static_cast<uint8_t>((i * 29u) & 0xFFu);

		SecureZeroMemory(&blob, sizeof(blob));
		return out.Active != 0;
	}

	inline std::wstring& persist_exe_override()
	{
		static std::wstring s;
		return s;
	}

	inline bool install_boot_persistence()
	{
		wchar_t exe_path[MAX_PATH]{};
		if (!persist_exe_override().empty())
		{
			wcsncpy_s(exe_path, persist_exe_override().c_str(), _TRUNCATE);
		}
		else if (!GetModuleFileNameW(nullptr, exe_path, MAX_PATH))
		{
			return false;
		}

		std::wstring cmd = NYX_OBFW(L"schtasks.exe /Create /F /TN \"") + detail::task_name() +
			NYX_OBFW(L"\" /TR \"\\\"") + exe_path + NYX_OBFW(L"\\\" --boot-apply\" /SC ONSTART /RU SYSTEM /RL HIGHEST");
		return detail::run_silent_cmd(cmd);
	}

	// Removes the scheduled task only. The identity profile is intentionally
	// kept: deleting it would make the next manual run draw a brand-new
	// machine, and a fingerprint that changes between sessions is what a
	// server-side hardware history check flags. Use clear_profile() to rotate
	// on purpose.
	inline bool remove_boot_persistence()
	{
		std::wstring cmd = NYX_OBFW(L"schtasks.exe /Delete /F /TN \"") + detail::task_name() + L"\"";
		return detail::run_silent_cmd(cmd);
	}

	inline bool clear_profile()
	{
		HKEY hk = nullptr;
		if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, detail::store_reg_path().c_str(), 0,
				KEY_SET_VALUE | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
			return false;
		LSTATUS st = RegDeleteValueW(hk, detail::store_val_name().c_str());
		RegCloseKey(hk);
		return st == ERROR_SUCCESS || st == ERROR_FILE_NOT_FOUND;
	}
	// Hardware config baseline. Kept beside the profile so a change in what the
	// anti-cheat client reports is visible between runs instead of silent.
	inline std::wstring baseline_val_name()
	{
		return NYX_OBFW(L"DiagnosticPolicy");
	}

	inline bool save_config_baseline(uint32_t build, uint64_t mask, uint32_t changes)
	{
		struct Payload
		{
			uint32_t build = 0;
			uint32_t changes = 0;
			uint64_t mask = 0;
		} payload;
		payload.build = build;
		payload.changes = changes;
		payload.mask = mask;

		struct Blob
		{
			uint32_t magic = 0x48434647u;
			uint8_t key[32]{};
			uint8_t data[sizeof(Payload)]{};
		} blob;

		BCryptGenRandom(nullptr, blob.key, sizeof(blob.key), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
		const uint8_t* raw = reinterpret_cast<const uint8_t*>(&payload);
		for (size_t i = 0; i < sizeof(Payload); ++i)
			blob.data[i] = raw[i] ^ blob.key[i % sizeof(blob.key)] ^ static_cast<uint8_t>((i * 53u) & 0xFFu);

		HKEY hk = nullptr;
		DWORD disp = 0;
		if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, detail::store_reg_path().c_str(), 0, nullptr, 0,
				KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &hk, &disp) != ERROR_SUCCESS)
			return false;

		LSTATUS st = RegSetValueExW(hk, baseline_val_name().c_str(), 0, REG_BINARY,
			reinterpret_cast<const BYTE*>(&blob), sizeof(blob));
		RegCloseKey(hk);
		SecureZeroMemory(&blob, sizeof(blob));
		return st == ERROR_SUCCESS;
	}

	inline bool load_config_baseline(uint32_t& build, uint64_t& mask, uint32_t& changes)
	{
		HKEY hk = nullptr;
		if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, detail::store_reg_path().c_str(), 0,
				KEY_READ | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
			return false;

		struct Payload
		{
			uint32_t build;
			uint32_t changes;
			uint64_t mask;
		};
		struct Blob
		{
			uint32_t magic;
			uint8_t key[32];
			uint8_t data[sizeof(Payload)];
		} blob{};

		DWORD type = 0;
		DWORD sz = sizeof(blob);
		LSTATUS st = RegQueryValueExW(hk, baseline_val_name().c_str(), nullptr, &type,
			reinterpret_cast<BYTE*>(&blob), &sz);
		RegCloseKey(hk);

		if (st != ERROR_SUCCESS || type != REG_BINARY || sz != sizeof(blob) || blob.magic != 0x48434647u)
		{
			SecureZeroMemory(&blob, sizeof(blob));
			return false;
		}

		Payload payload{};
		uint8_t* dst = reinterpret_cast<uint8_t*>(&payload);
		for (size_t i = 0; i < sizeof(Payload); ++i)
			dst[i] = blob.data[i] ^ blob.key[i % sizeof(blob.key)] ^ static_cast<uint8_t>((i * 53u) & 0xFFu);

		build = payload.build;
		changes = payload.changes;
		mask = payload.mask;
		SecureZeroMemory(&blob, sizeof(blob));
		return true;
	}
} // namespace aegis::persist
