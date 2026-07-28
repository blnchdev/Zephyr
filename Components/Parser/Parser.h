#pragma once
#include <variant>
#include <vector>
#include <Windows.h>

namespace Components::Parser
{
	struct Import
	{
		std::variant<uint32_t, uint16_t> Data;

		bool IsOrdinal() const { return std::holds_alternative<uint16_t>( Data ); }
		bool IsHash() const { return std::holds_alternative<uint32_t>( Data ); }
	};

	struct Export
	{
		uintptr_t                        Address = 0;
		std::variant<uint32_t, uint16_t> Data;

		bool IsOrdinal() const { return std::holds_alternative<uint16_t>( Data ); }
		bool IsHash() const { return std::holds_alternative<uint32_t>( Data ); }
	};

	std::vector<Import> GetImports( PIMAGE_NT_HEADERS Headers, PVOID Allocation );
	std::vector<Export> GetExports( HANDLE hProcess, uint32_t PID, const std::vector<Import>& RequiredExports );

	__forceinline constexpr uint32_t fnv1a( const char* str )
	{
		uint32_t Hash = 0x811C9DC5;

		while ( *str != '\0' )
		{
			const char Current      = *str;
			char       CurrentUpper = Current + 0x20;

			if ( static_cast<uint8_t>( *str - 0x41 ) > 0x19u ) CurrentUpper = Current;

			Hash ^= CurrentUpper;
			Hash *= 0x1000193;
			++str;
		}

		return Hash;
	}
}
