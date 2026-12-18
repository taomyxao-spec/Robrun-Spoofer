#include "pdb_resolver.hpp"

#include <Windows.h>
#include <winhttp.h>
#include <shlobj.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <unordered_map>

namespace aegis::mem_pdb
{
	namespace
	{
		struct codeview_info
		{
			std::string pdb_name;
			std::string guid_age;
		};

		bool read_file_bytes(const std::string& path, std::vector<uint8_t>& out)
		{
			std::ifstream f(path, std::ios::binary | std::ios::ate);
			if (!f) return false;
			auto sz = f.tellg();
			if (sz <= 0) return false;
			out.resize(static_cast<size_t>(sz));
			f.seekg(0, std::ios::beg);
			return static_cast<bool>(f.read(reinterpret_cast<char*>(out.data()), sz));
		}

		uint32_t rva_to_raw(uint32_t rva, const std::vector<IMAGE_SECTION_HEADER>& secs)
		{
			for (const auto& s : secs)
			{
				uint32_t span = (std::max)(s.Misc.VirtualSize, s.SizeOfRawData);
				if (rva >= s.VirtualAddress && rva < s.VirtualAddress + span)
					return s.PointerToRawData + (rva - s.VirtualAddress);
			}
			return rva;
		}

		bool extract_pe_info(
			const std::string& pe_path,
			std::vector<IMAGE_SECTION_HEADER>& out_secs,
			codeview_info& out_cv,
			std::string& err
		)
		{
			std::vector<uint8_t> pe;
			if (!read_file_bytes(pe_path, pe))
			{
				err = "failed to read PE: " + pe_path;
				return false;
			}

			if (pe.size() < sizeof(IMAGE_DOS_HEADER))
			{
				err = "invalid DOS header: " + pe_path;
				return false;
			}
			auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(pe.data());
			if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 ||
				static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > pe.size())
			{
				err = "invalid NT headers: " + pe_path;
				return false;
			}

			auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(pe.data() + dos->e_lfanew);
			if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
			{
				err = "unsupported PE format: " + pe_path;
				return false;
			}

			uint16_t num_secs = nt->FileHeader.NumberOfSections;
			size_t sec_off = static_cast<size_t>(dos->e_lfanew) + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) +
				nt->FileHeader.SizeOfOptionalHeader;
			if (sec_off + num_secs * sizeof(IMAGE_SECTION_HEADER) > pe.size())
			{
				err = "truncated section headers: " + pe_path;
				return false;
			}

			out_secs.resize(num_secs);
			std::memcpy(out_secs.data(), pe.data() + sec_off, num_secs * sizeof(IMAGE_SECTION_HEADER));

			const auto& dbg_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG];
			if (dbg_dir.VirtualAddress == 0 || dbg_dir.Size < sizeof(IMAGE_DEBUG_DIRECTORY))
			{
				err = "no debug directory: " + pe_path;
				return false;
			}

			uint32_t dbg_raw = rva_to_raw(dbg_dir.VirtualAddress, out_secs);
			size_t count = dbg_dir.Size / sizeof(IMAGE_DEBUG_DIRECTORY);
			if (dbg_raw + count * sizeof(IMAGE_DEBUG_DIRECTORY) > pe.size())
			{
				err = "truncated debug directory: " + pe_path;
				return false;
			}

			auto* dirs = reinterpret_cast<const IMAGE_DEBUG_DIRECTORY*>(pe.data() + dbg_raw);
			for (size_t i = 0; i < count; ++i)
			{
				if (dirs[i].Type != IMAGE_DEBUG_TYPE_CODEVIEW || dirs[i].SizeOfData < 24)
					continue;
				uint32_t cv_raw = dirs[i].PointerToRawData;
				if (cv_raw + dirs[i].SizeOfData > pe.size())
					continue;

				const uint8_t* cv = pe.data() + cv_raw;
				uint32_t sig = *reinterpret_cast<const uint32_t*>(cv);
				if (sig != 0x53445352) // 'RSDS'
					continue;

				GUID guid{};
				std::memcpy(&guid, cv + 4, sizeof(GUID));
				uint32_t age = *reinterpret_cast<const uint32_t*>(cv + 20);

				size_t max_name = dirs[i].SizeOfData - 24;
				const char* raw_name = reinterpret_cast<const char*>(cv + 24);
				size_t name_len = strnlen(raw_name, max_name);
				std::string full_pdb(raw_name, name_len);
				size_t slash = full_pdb.find_last_of("\\/");
				out_cv.pdb_name = (slash == std::string::npos) ? full_pdb : full_pdb.substr(slash + 1);

				char buf[64]{};
				std::snprintf(
					buf, sizeof(buf),
					"%08X%04X%04X%02X%02X%02X%02X%02X%02X%02X%02X%x",
					guid.Data1, guid.Data2, guid.Data3,
					guid.Data4[0], guid.Data4[1], guid.Data4[2], guid.Data4[3],
					guid.Data4[4], guid.Data4[5], guid.Data4[6], guid.Data4[7],
					age
				);
				out_cv.guid_age = buf;
				return true;
			}

			err = "no RSDS CodeView entry: " + pe_path;
			return false;
		}

		template <size_t N, uint8_t K>
		struct obf_str
		{
			char data[N]{};
			constexpr obf_str(const char(&s)[N])
			{
				for (size_t i = 0; i < N; ++i)
					data[i] = static_cast<char>(s[i] ^ static_cast<char>(K + i * 7));
			}
			std::string str() const
			{
				std::string out(N - 1, '\0');
				for (size_t i = 0; i < N - 1; ++i)
					out[i] = static_cast<char>(data[i] ^ static_cast<char>(K + i * 7));
				return out;
			}
		};

		template <uint8_t K, size_t N>
		constexpr obf_str<N, K> make_obf(const char(&s)[N])
		{
			return obf_str<N, K>(s);
		}

		std::wstring widen_utf8(const std::string& s)
		{
			if (s.empty()) return {};
			int len = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
			if (len <= 0) return {};
			std::wstring out(static_cast<size_t>(len), L'\0');
			MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), out.data(), len);
			return out;
		}

		bool is_transient_winhttp_error(DWORD code)
		{
			return code == ERROR_WINHTTP_NAME_NOT_RESOLVED ||
				code == ERROR_WINHTTP_TIMEOUT ||
				code == ERROR_WINHTTP_CANNOT_CONNECT ||
				code == ERROR_WINHTTP_CONNECTION_ERROR;
		}

		bool download_pdb_once(const std::wstring& whost, const std::wstring& wpath, const std::string& pdb_name,
			DWORD access_type, std::vector<uint8_t>& out_pdb, std::string& err, bool& retryable)
		{
			retryable = false;

			static constexpr auto kAgent = make_obf<0x3D>("Microsoft-Symbol-Server/10.0.0.0");
			std::wstring wagent = widen_utf8(kAgent.str());

			HINTERNET session = WinHttpOpen(
				wagent.c_str(),
				access_type,
				WINHTTP_NO_PROXY_NAME,
				WINHTTP_NO_PROXY_BYPASS,
				0
			);
			if (!session && access_type != WINHTTP_ACCESS_TYPE_DEFAULT_PROXY)
			{
				session = WinHttpOpen(
					wagent.c_str(),
					WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
					WINHTTP_NO_PROXY_NAME,
					WINHTTP_NO_PROXY_BYPASS,
					0
				);
			}
			if (!session)
			{
				err = "WinHttpOpen failed: " + std::to_string(GetLastError());
				return false;
			}

			WinHttpSetTimeouts(session, 10000, 10000, 15000, 30000);

			HINTERNET conn = WinHttpConnect(session, whost.c_str(), INTERNET_DEFAULT_HTTPS_PORT, 0);
			if (!conn)
			{
				DWORD gle = GetLastError();
				retryable = is_transient_winhttp_error(gle);
				err = "WinHttpConnect failed: " + std::to_string(gle);
				WinHttpCloseHandle(session);
				return false;
			}

			HINTERNET req = WinHttpOpenRequest(
				conn,
				L"GET",
				wpath.c_str(),
				nullptr,
				WINHTTP_NO_REFERER,
				WINHTTP_DEFAULT_ACCEPT_TYPES,
				WINHTTP_FLAG_SECURE
			);
			if (!req)
			{
				err = "WinHttpOpenRequest failed: " + std::to_string(GetLastError());
				WinHttpCloseHandle(conn);
				WinHttpCloseHandle(session);
				return false;
			}

			bool ok = false;
			if (WinHttpSendRequest(req, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
				WinHttpReceiveResponse(req, nullptr))
			{
				DWORD status = 0;
				DWORD status_sz = sizeof(status);
				WinHttpQueryHeaders(
					req,
					WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
					WINHTTP_HEADER_NAME_BY_INDEX,
					&status,
					&status_sz,
					WINHTTP_NO_HEADER_INDEX
				);

				if (status == 200)
				{
					out_pdb.clear();
					DWORD avail = 0;
					while (WinHttpQueryDataAvailable(req, &avail) && avail > 0)
					{
						size_t old_sz = out_pdb.size();
						out_pdb.resize(old_sz + avail);
						DWORD read = 0;
						if (!WinHttpReadData(req, out_pdb.data() + old_sz, avail, &read))
						{
							out_pdb.resize(old_sz);
							break;
						}
						out_pdb.resize(old_sz + read);
					}
					ok = !out_pdb.empty();
					if (!ok) err = "empty PDB response for " + pdb_name;
				}
				else
				{
					retryable = (status >= 500 && status < 600);
					err = "HTTP " + std::to_string(status) + " downloading " + pdb_name;
				}
			}
			else
			{
				DWORD gle = GetLastError();
				retryable = is_transient_winhttp_error(gle);
				err = "WinHttpSendRequest failed for " + pdb_name + ": " + std::to_string(gle);
			}

			WinHttpCloseHandle(req);
			WinHttpCloseHandle(conn);
			WinHttpCloseHandle(session);
			return ok;
		}

		std::filesystem::path get_sym_cache_path(const codeview_info& cv)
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
			return base / L"SysIntegrityBackup" / L"sym_cache" /
				widen_utf8(cv.pdb_name + "_" + cv.guid_age + ".pdb");
		}

		bool is_valid_msf(const std::vector<uint8_t>& buf)
		{
			static constexpr char kMagic[32] = "Microsoft C/C++ MSF 7.00\r\n\x1A" "DS\0\0";
			return buf.size() >= 56 && std::memcmp(buf.data(), kMagic, 32) == 0;
		}

		bool download_pdb_memory(const codeview_info& cv, std::vector<uint8_t>& out_pdb, std::string& err)
		{
			// 1. Check local symbol cache & standard C:\Symbols path first
			std::filesystem::path cache_file = get_sym_cache_path(cv);
			if (read_file_bytes(cache_file.string(), out_pdb))
			{
				if (is_valid_msf(out_pdb))
					return true;
				std::error_code ec;
				std::filesystem::remove(cache_file, ec);
				out_pdb.clear();
			}

			std::filesystem::path local_sym = std::filesystem::path(L"C:\\Symbols") /
				widen_utf8(cv.pdb_name) / widen_utf8(cv.guid_age) / widen_utf8(cv.pdb_name);
			if (read_file_bytes(local_sym.string(), out_pdb))
			{
				if (is_valid_msf(out_pdb))
					return true;
				out_pdb.clear();
			}

			static constexpr auto kHost = make_obf<0x51>("msdl.microsoft.com");
			static constexpr auto kPrefix = make_obf<0x2A>("/download/symbols/");

			std::wstring whost = widen_utf8(kHost.str());
			std::wstring wpath = widen_utf8(kPrefix.str() + cv.pdb_name + "/" + cv.guid_age + "/" + cv.pdb_name);

			const DWORD modes[] = { WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_ACCESS_TYPE_NO_PROXY };
			for (int attempt = 0; attempt < 4; ++attempt)
			{
				if (attempt > 0)
					Sleep(static_cast<DWORD>(1000 * attempt));

				bool retryable = false;
				DWORD mode = modes[attempt % 2];
				if (download_pdb_once(whost, wpath, cv.pdb_name, mode, out_pdb, err, retryable))
				{
					if (!is_valid_msf(out_pdb))
					{
						err = "non-MSF response downloading " + cv.pdb_name +
							" (" + std::to_string(out_pdb.size()) + " bytes)";
						out_pdb.clear();
						retryable = true;
						continue;
					}
					std::error_code ec;
					std::filesystem::create_directories(cache_file.parent_path(), ec);
					std::ofstream os(cache_file, std::ios::binary | std::ios::trunc);
					if (os)
						os.write(reinterpret_cast<const char*>(out_pdb.data()), static_cast<std::streamsize>(out_pdb.size()));
					return true;
				}

				if (!retryable)
					break;
			}
			return false;
		}

		struct msf_archive
		{
			const uint8_t* data = nullptr;
			size_t size = 0;
			uint32_t block_size = 0;
			std::vector<uint32_t> stream_sizes;
			std::vector<std::vector<uint32_t>> stream_blocks;

			bool parse(const std::vector<uint8_t>& buf, std::string& err)
			{
				static constexpr char kMagic[32] = "Microsoft C/C++ MSF 7.00\r\n\x1A" "DS\0\0";
				if (buf.size() < 56 || std::memcmp(buf.data(), kMagic, 32) != 0)
				{
					err = "invalid MSF 7.0 header";
					return false;
				}

				data = buf.data();
				size = buf.size();
				block_size = *reinterpret_cast<const uint32_t*>(data + 0x20);
				uint32_t num_blocks = *reinterpret_cast<const uint32_t*>(data + 0x28);
				uint32_t dir_bytes = *reinterpret_cast<const uint32_t*>(data + 0x2C);
				uint32_t block_map_addr = *reinterpret_cast<const uint32_t*>(data + 0x34);

				if (block_size == 0 || static_cast<size_t>(block_map_addr) * block_size >= size)
				{
					err = "invalid MSF block map";
					return false;
				}

				uint32_t dir_blocks = (dir_bytes + block_size - 1) / block_size;
				size_t map_off = static_cast<size_t>(block_map_addr) * block_size;
				if (map_off + dir_blocks * sizeof(uint32_t) > size)
				{
					err = "truncated MSF directory map";
					return false;
				}

				std::vector<uint8_t> dir(dir_bytes);
				const uint32_t* dir_blk_ids = reinterpret_cast<const uint32_t*>(data + map_off);
				size_t copied = 0;
				for (uint32_t i = 0; i < dir_blocks; ++i)
				{
					uint32_t blk = dir_blk_ids[i];
					if (blk >= num_blocks || static_cast<size_t>(blk) * block_size + block_size > size)
					{
						err = "invalid MSF directory block";
						return false;
					}
					size_t chunk = (std::min)(static_cast<size_t>(block_size), dir_bytes - copied);
					std::memcpy(dir.data() + copied, data + static_cast<size_t>(blk) * block_size, chunk);
					copied += chunk;
				}

				if (dir.size() < 4)
				{
					err = "truncated MSF stream directory";
					return false;
				}

				const uint32_t* p = reinterpret_cast<const uint32_t*>(dir.data());
				const uint32_t* end = reinterpret_cast<const uint32_t*>(dir.data() + (dir.size() / 4) * 4);
				uint32_t num_streams = *p++;
				if (p + num_streams > end)
				{
					err = "invalid MSF stream count";
					return false;
				}

				stream_sizes.assign(p, p + num_streams);
				p += num_streams;
				stream_blocks.resize(num_streams);

				for (uint32_t s = 0; s < num_streams; ++s)
				{
					uint32_t s_bytes = stream_sizes[s];
					if (s_bytes == 0 || s_bytes == 0xFFFFFFFF)
						continue;
					uint32_t nblk = (s_bytes + block_size - 1) / block_size;
					if (p + nblk > end)
					{
						err = "truncated MSF stream block list";
						return false;
					}
					stream_blocks[s].assign(p, p + nblk);
					p += nblk;
				}
				return true;
			}

			std::vector<uint8_t> read_stream(uint32_t idx) const
			{
				if (idx >= stream_sizes.size()) return {};
				uint32_t s_bytes = stream_sizes[idx];
				if (s_bytes == 0 || s_bytes == 0xFFFFFFFF) return {};

				std::vector<uint8_t> out(s_bytes);
				size_t copied = 0;
				for (uint32_t blk : stream_blocks[idx])
				{
					size_t blk_off = static_cast<size_t>(blk) * block_size;
					if (blk_off >= size) break;
					size_t avail = (std::min)(static_cast<size_t>(block_size), size - blk_off);
					size_t chunk = (std::min)(avail, static_cast<size_t>(s_bytes) - copied);
					std::memcpy(out.data() + copied, data + blk_off, chunk);
					copied += chunk;
				}
				return out;
			}
		};

		bool read_numeric(const uint8_t*& p, const uint8_t* end, uint64_t& val)
		{
			if (p + 2 > end) return false;
			uint16_t leaf = *reinterpret_cast<const uint16_t*>(p);
			p += 2;
			if (leaf < 0x8000)
			{
				val = leaf;
				return true;
			}
			switch (leaf)
			{
			case 0x8000: if (p + 1 > end) return false; val = static_cast<uint64_t>(*reinterpret_cast<const int8_t*>(p)); p += 1; return true;
			case 0x8001: if (p + 2 > end) return false; val = static_cast<uint64_t>(*reinterpret_cast<const int16_t*>(p)); p += 2; return true;
			case 0x8002: if (p + 2 > end) return false; val = *reinterpret_cast<const uint16_t*>(p); p += 2; return true;
			case 0x8003: if (p + 4 > end) return false; val = static_cast<uint64_t>(*reinterpret_cast<const int32_t*>(p)); p += 4; return true;
			case 0x8004: if (p + 4 > end) return false; val = *reinterpret_cast<const uint32_t*>(p); p += 4; return true;
			case 0x8009: if (p + 8 > end) return false; val = static_cast<uint64_t>(*reinterpret_cast<const int64_t*>(p)); p += 8; return true;
			case 0x800A: if (p + 8 > end) return false; val = *reinterpret_cast<const uint64_t*>(p); p += 8; return true;
			default: return false;
			}
		}

		bool read_cstr(const uint8_t*& p, const uint8_t* end, std::string& out)
		{
			const uint8_t* start = p;
			while (p < end && *p != '\0') ++p;
			if (p >= end) return false;
			out.assign(reinterpret_cast<const char*>(start), static_cast<size_t>(p - start));
			++p;
			return true;
		}

		void scan_symbol_stream(
			const std::vector<uint8_t>& stream,
			const std::vector<IMAGE_SECTION_HEADER>& secs,
			std::unordered_map<std::string, uint32_t*>& pending
		)
		{
			size_t pos = 0;
			while (!pending.empty() && pos + 4 <= stream.size())
			{
				uint16_t reclen = *reinterpret_cast<const uint16_t*>(stream.data() + pos);
				uint16_t rectyp = *reinterpret_cast<const uint16_t*>(stream.data() + pos + 2);
				size_t next = pos + 2 + reclen;
				if (reclen < 2 || next > stream.size()) break;

				const uint8_t* rec = stream.data() + pos + 4;
				const uint8_t* rec_end = stream.data() + next;

				uint32_t off = 0;
				uint16_t seg = 0;
				const char* name_ptr = nullptr;

				if (rectyp == 0x110E && rec + 10 < rec_end) // S_PUB32
				{
					off = *reinterpret_cast<const uint32_t*>(rec + 4);
					seg = *reinterpret_cast<const uint16_t*>(rec + 8);
					name_ptr = reinterpret_cast<const char*>(rec + 10);
				}
				else if ((rectyp == 0x110C || rectyp == 0x110D) && rec + 10 < rec_end) // S_LDATA32 / S_GDATA32
				{
					off = *reinterpret_cast<const uint32_t*>(rec + 4);
					seg = *reinterpret_cast<const uint16_t*>(rec + 8);
					name_ptr = reinterpret_cast<const char*>(rec + 10);
				}
				else if ((rectyp == 0x110F || rectyp == 0x1110) && rec + 35 < rec_end) // S_LPROC32 / S_GPROC32
				{
					off = *reinterpret_cast<const uint32_t*>(rec + 28);
					seg = *reinterpret_cast<const uint16_t*>(rec + 32);
					name_ptr = reinterpret_cast<const char*>(rec + 35);
				}

				if (name_ptr && seg >= 1 && seg <= secs.size())
				{
					size_t maxlen = static_cast<size_t>(rec_end - reinterpret_cast<const uint8_t*>(name_ptr));
					std::string name(name_ptr, strnlen(name_ptr, maxlen));
					auto it = pending.find(name);
					if (it == pending.end() && name.size() > 2 && name[0] == '?')
					{
						size_t at = name.find('@', 1);
						if (at != std::string::npos)
							it = pending.find(name.substr(1, at - 1));
					}
					if (it != pending.end())
					{
						*(it->second) = secs[seg - 1].VirtualAddress + off;
						pending.erase(it);
					}
				}

				pos = next;
			}
		}

		bool resolve_tpi_members(
			const std::vector<uint8_t>& tpi,
			const std::vector<member_req>& members,
			std::string& err
		)
		{
			if (members.empty()) return true;
			if (tpi.size() < 56)
			{
				err = "invalid TPI header";
				return false;
			}

			uint32_t hdr_size = *reinterpret_cast<const uint32_t*>(tpi.data() + 4);
			uint32_t ti_min = *reinterpret_cast<const uint32_t*>(tpi.data() + 8);
			uint32_t ti_max = *reinterpret_cast<const uint32_t*>(tpi.data() + 12);
			uint32_t gp_size = *reinterpret_cast<const uint32_t*>(tpi.data() + 16);

			if (hdr_size + gp_size > tpi.size() || ti_max < ti_min)
			{
				err = "truncated TPI stream";
				return false;
			}

			std::vector<uint32_t> ti_offsets;
			ti_offsets.reserve(ti_max - ti_min);

			size_t pos = hdr_size;
			size_t end_pos = hdr_size + gp_size;
			while (pos + 4 <= end_pos)
			{
				ti_offsets.push_back(static_cast<uint32_t>(pos));
				uint16_t reclen = *reinterpret_cast<const uint16_t*>(tpi.data() + pos);
				pos += 2 + reclen;
			}

			auto get_type_rec = [&](uint32_t ti, const uint8_t*& rec_start, const uint8_t*& rec_end, uint16_t& leaf) -> bool
			{
				if (ti < ti_min || ti - ti_min >= ti_offsets.size()) return false;
				uint32_t off = ti_offsets[ti - ti_min];
				if (off + 4 > tpi.size()) return false;
				uint16_t rlen = *reinterpret_cast<const uint16_t*>(tpi.data() + off);
				leaf = *reinterpret_cast<const uint16_t*>(tpi.data() + off + 2);
				if (rlen < 2 || off + 2 + rlen > tpi.size()) return false;
				rec_start = tpi.data() + off + 4;
				rec_end = tpi.data() + off + 2 + rlen;
				return true;
			};

			std::unordered_map<std::string, uint32_t> type_fieldlist;
			for (uint32_t ti = ti_min; ti < ti_min + static_cast<uint32_t>(ti_offsets.size()); ++ti)
			{
				const uint8_t* p = nullptr;
				const uint8_t* end = nullptr;
				uint16_t leaf = 0;
				if (!get_type_rec(ti, p, end, leaf)) continue;
				if (leaf != 0x1505 && leaf != 0x1504) continue; // LF_STRUCTURE / LF_CLASS
				if (p + 16 > end) continue;

				uint16_t prop = *reinterpret_cast<const uint16_t*>(p + 2);
				uint32_t field_ti = *reinterpret_cast<const uint32_t*>(p + 4);
				if (prop & 0x0080) continue; // forward reference

				const uint8_t* q = p + 16;
				uint64_t sz = 0;
				std::string name;
				if (!read_numeric(q, end, sz) || !read_cstr(q, end, name)) continue;
				type_fieldlist[name] = field_ti;
			}

			// Every member of a type, read once. The old loop re-walked the field
			// list per request and returned on the first miss, which left every
			// later member at its default - that is what silently disabled the
			// whole NDIS MAC walk when one field was renamed in a PDB.
			// Every LF_FIELDLIST entry, decoded in full. A kernel struct's field
			// list interleaves members with base classes, static members, nested
			// types, enumerators and pad bytes; the old loop stopped dead at the
			// first record it did not recognise, so any member that happened to
			// follow a base class (every NDIS block, every _PiDDBCacheEntry) was
			// reported missing even though the PDB had it. Each entry is now
			// consumed by its documented layout, so the walk survives whatever
			// the compiler emitted between the fields we want.
			auto skip_number = [&](const uint8_t*& q, const uint8_t* stop) -> bool
			{
				uint64_t ignored = 0;
				return read_numeric(q, stop, ignored);
			};

			auto collect_fields = [&](uint32_t fl_ti, std::vector<std::pair<std::string, uint64_t>>& out)
			{
				size_t hops = 0;
				while (fl_ti != 0)
				{
					if (++hops > 4096) break; // a self-referential LF_INDEX chain
					const uint8_t* p = nullptr;
					const uint8_t* end = nullptr;
					uint16_t leaf = 0;
					if (!get_type_rec(fl_ti, p, end, leaf) || leaf != 0x1203) break; // LF_FIELDLIST
					fl_ti = 0;

					while (p + 2 <= end)
					{
						if (*p >= 0xF0) // LF_PAD0..LF_PAD15
						{
							const size_t pad = static_cast<size_t>(*p & 0x0F);
							p += pad == 0 ? 1 : pad;
							continue;
						}

						const uint16_t sub_leaf = *reinterpret_cast<const uint16_t*>(p);
						p += 2;

						switch (sub_leaf)
						{
						case 0x150D: // LF_MEMBER: attr(2) type(4) offset(numeric) name(cstr)
						{
							if (p + 6 > end) { p = end; break; }
							p += 6;
							uint64_t offset = 0;
							std::string mname;
							if (!read_numeric(p, end, offset) || !read_cstr(p, end, mname)) { p = end; break; }
							out.emplace_back(std::move(mname), offset);
							break;
						}
						case 0x150E: // LF_STMEMBER: attr(2) type(4) name(cstr)
						{
							if (p + 6 > end) { p = end; break; }
							p += 6;
							std::string ignored_name;
							if (!read_cstr(p, end, ignored_name)) p = end;
							break;
						}
						case 0x150F: // LF_METHOD: count(2) mlist(4) name(cstr)
						{
							if (p + 6 > end) { p = end; break; }
							p += 6;
							std::string ignored_name;
							if (!read_cstr(p, end, ignored_name)) p = end;
							break;
						}
						case 0x1510: // LF_NESTTYPE: pad(2) type(4) name(cstr)
						case 0x1403: // LF_FRIENDFCN: pad(2) type(4) name(cstr)
						{
							if (p + 6 > end) { p = end; break; }
							p += 6;
							std::string ignored_name;
							if (!read_cstr(p, end, ignored_name)) p = end;
							break;
						}
						case 0x1511: // LF_ONEMETHOD: attr(2) type(4) [vbaseoff(4)] name(cstr)
						{
							if (p + 6 > end) { p = end; break; }
							const uint16_t attrs = *reinterpret_cast<const uint16_t*>(p);
							p += 6;
							if (attrs & 0x0004) // mprop contains vbaseoff
							{
								if (p + 4 > end) { p = end; break; }
								p += 4;
							}
							std::string ignored_name;
							if (!read_cstr(p, end, ignored_name)) p = end;
							break;
						}
						case 0x1400: // LF_BCLASS: attr(2) type(4) offset(numeric)
						{
							if (p + 6 > end) { p = end; break; }
							p += 6;
							if (!skip_number(p, end)) p = end;
							break;
						}
						case 0x1401: // LF_VBCLASS
						case 0x1402: // LF_IVBCLASS
						{
							if (p + 10 > end) { p = end; break; }
							p += 10; // attr(2) type(4) vbptr_type(4)
							if (!skip_number(p, end) || !skip_number(p, end)) p = end;
							break;
						}
						case 0x1404: // LF_INDEX: pad(2) type(4) -> continuation
						{
							if (p + 6 > end) { p = end; break; }
							fl_ti = *reinterpret_cast<const uint32_t*>(p + 2);
							p += 6;
							break;
						}
						case 0x1409: // LF_VFUNCTAB: pad(2) type(4)
						{
							if (p + 6 > end) { p = end; break; }
							p += 6;
							break;
						}
						case 0x1502: // LF_ENUMERATE: attr(2) value(numeric) name(cstr)
						{
							if (p + 2 > end) { p = end; break; }
							p += 2;
							if (!skip_number(p, end)) { p = end; break; }
							std::string ignored_name;
							if (!read_cstr(p, end, ignored_name)) p = end;
							break;
						}
						default:
							// Unknown record in a field list cannot be skipped
							// safely - size is not encoded - so stop here rather
							// than read garbage as a leaf.
							p = end;
							break;
						}
					}
				}
			};

			// Builds differ: the same field is renamed or stripped in some PDBs.
			// A rename must not cost us the field, so known spellings are tried.
			auto member_aliases = [](const std::string& want) -> std::vector<std::string>
			{
				if (want == "InterfaceGuid")        return { "if_guid", "Guid" };
				if (want == "ifPhysAddress")        return { "CurrentPhysAddress" };
				if (want == "PermanentPhysAddress") return { "PermPhysAddress" };
				if (want == "PermanentMacAddress")  return { "PermanentPhysicalAddress" };
				if (want == "CurrentMacAddress")    return { "CurrentPhysicalAddress" };
				return {};
			};

			for (const auto& req : members)
			{
				if (!req.out_offset) continue;
				auto it = type_fieldlist.find(req.type_name);
				if (it == type_fieldlist.end())
				{
					// The offset already holds the ABI-stable default the caller
					// seeded (see KernelOffsets/NdisOffsets). A type the public
					// PDB omits is not a failure - the default is the value that
					// ships on every build that lacks the symbol. Record note and
					// continue instead of poisoning the whole module resolve.
					err += "type defaulted: " + req.type_name + "; ";
					continue;
				}

				std::vector<std::pair<std::string, uint64_t>> fields;
				collect_fields(it->second, fields);

				auto lookup = [&](const std::string& name) -> bool
				{
					for (const auto& f : fields)
						if (f.first == name)
						{
							*req.out_offset = static_cast<uint32_t>(f.second);
							return true;
						}
					return false;
				};

				bool found = lookup(req.member_name);
				if (!found)
				{
					for (const std::string& alt : member_aliases(req.member_name))
					{
						if (lookup(alt))
						{
							found = true;
							break;
						}
					}
				}

				// A member that the PDB renamed or stripped keeps its seeded
				// default. Same rule as above: default, note, move on.
				if (!found)
					err += "member defaulted: " + req.type_name + "." + req.member_name + "; ";
			}

			// Structural TPI failures returned earlier; a per-member default is
			// deliberately not a failure.
			return true;
		}
	}

	bool resolve_module(
		const std::string& pe_path,
		const std::vector<symbol_req>& symbols,
		const std::vector<member_req>& members,
		std::string& err
	)
	{
		if (symbols.empty() && members.empty())
			return true;

		std::vector<IMAGE_SECTION_HEADER> secs;
		codeview_info cv;
		if (!extract_pe_info(pe_path, secs, cv, err))
			return false;

		std::vector<uint8_t> pdb_bytes;
		if (!download_pdb_memory(cv, pdb_bytes, err))
			return false;

		struct pdb_wiper
		{
			std::vector<uint8_t>& buf;
			~pdb_wiper()
			{
				if (!buf.empty())
					SecureZeroMemory(buf.data(), buf.size());
			}
		} wiper{pdb_bytes};

		msf_archive msf;
		if (!msf.parse(pdb_bytes, err))
			return false;

		bool tpi_ok = true;
		if (!members.empty())
		{
			auto tpi = msf.read_stream(2);
			tpi_ok = resolve_tpi_members(tpi, members, err);
		}

		if (!symbols.empty())
		{
			std::unordered_map<std::string, uint32_t*> pending;
			for (const auto& s : symbols)
			{
				if (s.out_rva)
					pending[s.name] = s.out_rva;
			}

			auto dbi = msf.read_stream(3);
			if (dbi.size() < 64)
			{
				err = "invalid DBI stream in " + cv.pdb_name;
				return false;
			}

			uint16_t sym_rec_stream = *reinterpret_cast<const uint16_t*>(dbi.data() + 0x14);
			if (sym_rec_stream != 0xFFFF)
			{
				auto sym_stream = msf.read_stream(sym_rec_stream);
				scan_symbol_stream(sym_stream, secs, pending);
			}

			if (!pending.empty())
			{
				uint32_t mod_info_size = *reinterpret_cast<const uint32_t*>(dbi.data() + 0x18);
				size_t mod_pos = 64;
				size_t mod_end = (std::min)(dbi.size(), mod_pos + static_cast<size_t>(mod_info_size));
				while (!pending.empty() && mod_pos + 64 <= mod_end)
				{
					uint16_t mod_sym_stream = *reinterpret_cast<const uint16_t*>(dbi.data() + mod_pos + 26);
					if (mod_sym_stream != 0xFFFF)
					{
						auto mstream = msf.read_stream(mod_sym_stream);
						scan_symbol_stream(mstream, secs, pending);
					}
					size_t p = mod_pos + 64;
					while (p < mod_end && dbi[p] != 0) ++p;
					++p;
					while (p < mod_end && dbi[p] != 0) ++p;
					++p;
					p = (p + 3) & ~static_cast<size_t>(3);
					if (p <= mod_pos) break;
					mod_pos = p;
				}
			}

			if (!pending.empty())
			{
				if (!err.empty()) err += "; ";
				err += "symbol not found in " + cv.pdb_name + ": " + pending.begin()->first;
				return false;
			}
		}

		return tpi_ok;
	}
}
