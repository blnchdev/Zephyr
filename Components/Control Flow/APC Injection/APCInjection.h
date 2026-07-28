#pragma once
#include <array>
#include <cstdint>
#include <span>
#include <vector>

#include "Components/Control Flow/ControlFlow.h"

namespace Components::ControlFlow
{
	class APCInjection : public Method
	{
	public:
		size_t GetMaxSubMethods() override { return 4; }

		std::span<const char* const> GetSubMethodsLabels() override
		{
			static constexpr std::array Labels =
			{
				"QueueUserAPC", "NtQueueApcThread", "SpecialUserAPC", "Early Bird APC"
			};

			return Labels;
		}

		bool HasSubMethods() override { return true; }

		NTSTATUS OnReadDLL( const char* PathDLL ) override;
		NTSTATUS OnAllocateMemory( HANDLE hProcess, uintptr_t BaseAddress, uint8_t* DataBuffer, PIMAGE_NT_HEADERS Headers ) override;
		NTSTATUS AllocateAndWriteShellcode() override;
		NTSTATUS OnGetImports( std::vector<Parser::Import>* Imports ) override;
		NTSTATUS OnResolveImports( std::vector<Parser::Export>* Exports ) override;
		NTSTATUS ExecuteHijack() override;
		NTSTATUS CheckStatus() override;
	};
}
