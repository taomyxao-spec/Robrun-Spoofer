#pragma once

#include <functional>
#include <string>
#include <vector>

namespace aegis::spoofer
{
	struct HwidCheckEntry
	{
		std::string name;
		std::string before;
		std::string after;
		bool changed = false;
	};

	struct SpoofOptions
	{
		bool permanent_mode = true;
		bool spoof_disk = true;
		bool spoof_smbios = true;
		bool spoof_volume = true;
		bool spoof_mac = true;
		bool spoof_gpu_edid = true;
		bool spoof_os_wmi = true;
		bool spoof_pnp_parity = true;
		bool clean_game_traces = true;
		bool clean_steam_auth = true;
		bool clean_forensics_net = true;
		bool touch_tpm = false; // STRICTLY OFF by default: faking TPM WMI without hardware EK cert triggers anomaly
		bool rotate_identity = true; // true = draw fresh hardware identity on Run Full Spoof; false = reuse saved profile
	};

	struct SpoofResult
	{
		bool ok = false;
		std::string summary;
		std::string error_detail;
		std::vector<std::string> logs;
		std::vector<HwidCheckEntry> checks;
	};

	struct BanAuditEntry
	{
		std::string category;
		std::string probe;
		std::string value;
		std::string status; // "OK", "WARN", "LEAK"
		std::string remediation;
	};

	bool is_elevated();
	std::vector<HwidCheckEntry> snapshot_current_hwids();
	std::vector<BanAuditEntry> audit_ban_vectors();
	SpoofResult run_full_spoof(const SpoofOptions& opts, const std::function<void(const std::string&)>& on_log = {});
	SpoofResult run_full_spoof(const std::function<void(const std::string&)>& on_log = {}, bool permanent_mode = true);
	bool apply_boot_persistence_profile();
	bool disable_boot_persistence();
	bool has_incomplete_spoof_recovery();
	bool restore_all_backups();
}
