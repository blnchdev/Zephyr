#pragma once
#include <memory>
#include <ntstatus.h>
#include <span>

#include "Components/Parser/Parser.h"

#define DEFAULT_RETURN { return STATUS_SUCCESS; }

namespace Components::ControlFlow
{
	using fnRtlAddFunctionTable = BOOLEAN(*)( PRUNTIME_FUNCTION hWindow, DWORD EntryCount, UINT64 BaseAddress );
	using fnTLSCallback         = void(NTAPI*)( PVOID DllHandle, DWORD dwReason, PVOID Reserved );
	using fnDllMain             = BOOL(WINAPI*)( HINSTANCE hInstance, DWORD dwReason, LPVOID lpReserved );

	struct AllocationData
	{
		uintptr_t Address = 0;
		size_t    Size    = 0;
	};

	struct GeneralData
	{
		struct
		{
			uintptr_t Address = 0;
			size_t    Size    = 0;
		} Image, ExceptionDirectory;

		struct
		{
			bool RunTLS             = true;
			bool RegisterExceptions = true;
		} Config;

		uintptr_t             EntryPoint          = 0;
		uintptr_t             TLSDirectory        = 0;
		fnRtlAddFunctionTable RtlAddFunctionTable = nullptr;
		DWORD                 Result              = 0;
	};

	class Method
	{
	public:
		virtual size_t                       GetMaxSubMethods() = 0;
		virtual std::span<const char* const> GetSubMethodsLabels() = 0;
		virtual bool                         HasSubMethods() = 0;

		// Per-method logic
		virtual NTSTATUS OnReadDLL( const char* PathDLL ) DEFAULT_RETURN
		virtual NTSTATUS OnAllocateMemory( HANDLE hProcess, uintptr_t BaseAddress, uint8_t* DataBuffer, PIMAGE_NT_HEADERS Headers ) DEFAULT_RETURN
		virtual NTSTATUS AllocateAndWriteShellcode() DEFAULT_RETURN
		virtual NTSTATUS OnGetImports( std::vector<Parser::Import>* Imports ) DEFAULT_RETURN
		virtual NTSTATUS OnResolveImports( std::vector<Parser::Export>* Exports ) DEFAULT_RETURN
		virtual NTSTATUS OnWriteDLL() DEFAULT_RETURN
		virtual NTSTATUS OnApplyProtections() DEFAULT_RETURN
		virtual NTSTATUS ExecuteHijack() DEFAULT_RETURN
		virtual NTSTATUS CheckStatus() DEFAULT_RETURN
	};

	inline std::unique_ptr<Method> CurrentMethod = nullptr;
}
