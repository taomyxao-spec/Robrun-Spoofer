#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace aegis::mem_pdb
{
	struct symbol_req
	{
		std::string name;
		uint32_t* out_rva = nullptr;
	};

	struct member_req
	{
		std::string type_name;
		std::string member_name;
		uint32_t* out_offset = nullptr;
	};

	bool resolve_module(
		const std::string& pe_path,
		const std::vector<symbol_req>& symbols,
		const std::vector<member_req>& members,
		std::string& err
	);
}
