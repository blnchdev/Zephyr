#include "ThreadCreation.h"

#include "Components/Mapper/Mapper.h"
#include "Components/Parser/NtDefs.h"
#include "Libraries/Aether/Aether.h"

namespace Components::ControlFlow
{
	namespace
	{
		struct ExecutionContext
		{
			GeneralData Data = {};
		} CurrentContext;

		using fnRtlCreateUserThread = NTSTATUS (NTAPI*)( HANDLE, PSECURITY_DESCRIPTOR, BOOLEAN, ULONG, SIZE_T, SIZE_T, PUSER_THREAD_START_ROUTINE, PVOID, PHANDLE, PCLIENT_ID );

		size_t         FailureCount    = 0;
		HANDLE         ProcessHandle   = INVALID_HANDLE_VALUE;
		AllocationData RemoteShellcode = {};
		AllocationData RemoteContext   = {};

		DECLSPEC_NOINLINE DWORD WINAPI Shellcode( ExecutionContext* Context )
		{
			if ( Context->Data.Config.RegisterExceptions && Context->Data.ExceptionDirectory.Size != 0 )
			{
				auto*          Functions = reinterpret_cast<PRUNTIME_FUNCTION>( Context->Data.ExceptionDirectory.Address );
				const uint32_t Count     = static_cast<uint32_t>( Context->Data.ExceptionDirectory.Size / sizeof( RUNTIME_FUNCTION ) );

				Context->Data.RtlAddFunctionTable( Functions, Count, Context->Data.Image.Address );
			}

			if ( Context->Data.Config.RunTLS && Context->Data.TLSDirectory != 0 )
			{
				const auto* Directory = reinterpret_cast<IMAGE_TLS_DIRECTORY64*>( Context->Data.Image.Address + Context->Data.TLSDirectory );
				const auto* Callbacks = reinterpret_cast<fnTLSCallback*>( Directory->AddressOfCallBacks );

				if ( Callbacks )
				{
					while ( *Callbacks )
					{
						( *Callbacks )( reinterpret_cast<PVOID>( Context->Data.Image.Address ), DLL_PROCESS_ATTACH, nullptr );

						++Callbacks;
					}
				}
			}

			if ( Context->Data.EntryPoint != 0 )
			{
				const auto DLLMain   = reinterpret_cast<fnDllMain>( Context->Data.EntryPoint );
				Context->Data.Result = DLLMain( reinterpret_cast<HINSTANCE>( Context->Data.Image.Address ), DLL_PROCESS_ATTACH, nullptr );
			}

			return Context->Data.Result;
		}

		DECLSPEC_NOINLINE void ShellcodeEnd()
		{
		}


		NTSTATUS RtlCreateUserThread( const HANDLE ProcessHandle, const PSECURITY_DESCRIPTOR ThreadSecurityDescriptor, const BOOLEAN CreateSuspended, const ULONG ZeroBits, const SIZE_T MaximumStackSize, const SIZE_T CommittedStackSize, const PUSER_THREAD_START_ROUTINE StartAddress, const PVOID Parameter, const PHANDLE ThreadHandle, const PCLIENT_ID ClientId )
		{
			static auto RtlCreateUserThread = reinterpret_cast<fnRtlCreateUserThread>( GetProcAddress( GetModuleHandleW( L"ntdll.dll" ), "RtlCreateUserThread" ) );
			return RtlCreateUserThread( ProcessHandle, ThreadSecurityDescriptor, CreateSuspended, ZeroBits, MaximumStackSize, CommittedStackSize, StartAddress, Parameter, ThreadHandle, ClientId );
		}

		NTSTATUS NtCreateThreadEx( const PHANDLE ThreadHandle, const ACCESS_MASK DesiredAccess, const PCOBJECT_ATTRIBUTES ObjectAttributes, const HANDLE ProcessHandle, const PUSER_THREAD_START_ROUTINE StartRoutine, const PVOID Argument, const ULONG CreateFlags, const SIZE_T ZeroBits, const SIZE_T StackSize, const SIZE_T MaximumStackSize, const PPS_ATTRIBUTE_LIST AttributeList )
		{
			return Aether::Syscall<NTSTATUS>( "NtCreateThreadEx", ThreadHandle, DesiredAccess, ObjectAttributes, ProcessHandle, StartRoutine, Argument, CreateFlags, ZeroBits, StackSize, MaximumStackSize, AttributeList );
		}
	}

	NTSTATUS ThreadCreation::OnReadDLL( const char* PathDLL )
	{
		const auto* State = Mapper::GetState();

		FailureCount               = 0;
		CurrentContext.Data.Config = { .RunTLS = State->RunTLS, .RegisterExceptions = State->RegisterExceptions };

		return STATUS_SUCCESS;
	}

	NTSTATUS ThreadCreation::OnAllocateMemory( const HANDLE hProcess, const uintptr_t BaseAddress, uint8_t* DataBuffer, const PIMAGE_NT_HEADERS Headers )
	{
		ProcessHandle = hProcess;

		RemoteContext.Address   = 0;
		RemoteContext.Size      = 0;
		RemoteShellcode.Address = 0;
		RemoteShellcode.Size    = 0;

		CurrentContext.Data.Image.Address = BaseAddress;
		CurrentContext.Data.Image.Size    = Headers->OptionalHeader.SizeOfImage;

		CurrentContext.Data.EntryPoint = BaseAddress + static_cast<uintptr_t>( Headers->OptionalHeader.AddressOfEntryPoint );

		// EH
		CurrentContext.Data.ExceptionDirectory.Address = BaseAddress + Headers->OptionalHeader.DataDirectory[ IMAGE_DIRECTORY_ENTRY_EXCEPTION ].VirtualAddress;
		CurrentContext.Data.ExceptionDirectory.Size    = Headers->OptionalHeader.DataDirectory[ IMAGE_DIRECTORY_ENTRY_EXCEPTION ].Size;

		// TLS
		CurrentContext.Data.TLSDirectory = Headers->OptionalHeader.DataDirectory[ IMAGE_DIRECTORY_ENTRY_TLS ].VirtualAddress;

		CurrentContext.Data.Result = STATUS_PENDING;

		return STATUS_SUCCESS;
	}

	NTSTATUS ThreadCreation::AllocateAndWriteShellcode()
	{
		auto* State = Mapper::GetState();

		size_t TargetSize     = reinterpret_cast<uintptr_t>( ShellcodeEnd ) - reinterpret_cast<uintptr_t>( Shellcode );
		size_t AllocationSize = TargetSize;

		NTSTATUS Status = Aether::NtAllocateVirtualMemory( ProcessHandle, reinterpret_cast<PVOID*>( &RemoteShellcode.Address ), 0, &AllocationSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE );

		if ( !NT_SUCCESS( Status ) )
		{
			State->LogError( "Couldn't allocate memory for shellcode; NtAllocateVirtualMemory returned 0x{:X}", Status );
			return Status;
		}

		RemoteShellcode.Size = AllocationSize;

		Status = Aether::NtWriteVirtualMemory( ProcessHandle, reinterpret_cast<PVOID>( RemoteShellcode.Address ), Shellcode, TargetSize, nullptr );

		if ( !NT_SUCCESS( Status ) )
		{
			State->LogError( "Couldn't write memory for shellcode; NtWriteVirtualMemory returned 0x{:X}", Status );
			return Status;
		}

		AllocationSize = sizeof( ExecutionContext );
		Status         = Aether::NtAllocateVirtualMemory( ProcessHandle, reinterpret_cast<PVOID*>( &RemoteContext.Address ), 0, &AllocationSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE );

		if ( !NT_SUCCESS( Status ) )
		{
			State->LogError( "Couldn't allocate memory for execution context; NtAllocateVirtualMemory returned 0x{:X}", Status );
			return Status;
		}

		RemoteContext.Size = AllocationSize;

		ULONG OldProtection = 0;
		Status              = Aether::NtProtectVirtualMemory( ProcessHandle, reinterpret_cast<PVOID*>( &RemoteShellcode.Address ), &RemoteShellcode.Size, PAGE_EXECUTE_READ, &OldProtection );

		if ( !NT_SUCCESS( Status ) )
		{
			State->LogError( "Couldn't protect shellcode to R-X; NtProtectVirtualMemory returned 0x{:X}", Status );
			return Status;
		}

		State->LogSuccess( "Allocated shellcode @ 0x{:X} (size {}) and context @ 0x{:X} (size {})", RemoteShellcode.Address, RemoteShellcode.Size, RemoteContext.Address, RemoteContext.Size );

		return STATUS_SUCCESS;
	}

	NTSTATUS ThreadCreation::OnGetImports( std::vector<Parser::Import>* Imports )
	{
		Imports->emplace_back( Parser::fnv1a( "RtlAddFunctionTable" ) );

		return STATUS_SUCCESS;
	}

	NTSTATUS ThreadCreation::OnResolveImports( std::vector<Parser::Export>* Exports )
	{
		constexpr uint32_t TargetHash = Parser::fnv1a( "RtlAddFunctionTable" );

		bool Found = false;

		for ( const auto& Export : *Exports )
		{
			if ( Export.IsHash() && std::get<uint32_t>( Export.Data ) == TargetHash )
			{
				CurrentContext.Data.RtlAddFunctionTable = reinterpret_cast<fnRtlAddFunctionTable>( Export.Address );
				Found                                   = true;
				break;
			}
		}

		return Found ? STATUS_SUCCESS : STATUS_NOT_FOUND;
	}

	NTSTATUS ThreadCreation::ExecuteHijack()
	{
		auto* State = Mapper::GetState();

		NTSTATUS Status = Aether::NtWriteVirtualMemory( ProcessHandle, reinterpret_cast<PVOID>( RemoteContext.Address ), &CurrentContext, sizeof( ExecutionContext ), nullptr );

		if ( !NT_SUCCESS( Status ) )
		{
			State->LogError( "Couldn't write memory for context; NtWriteVirtualMemory returned 0x{:X}", Status );
			return Status;
		}

		HANDLE ThreadHandle = INVALID_HANDLE_VALUE;

		switch ( State->HijackMethod )
		{
		case 0: // CreateRemoteThread
			ThreadHandle = CreateRemoteThread( ProcessHandle, nullptr, 0, reinterpret_cast<LPTHREAD_START_ROUTINE>( RemoteShellcode.Address ), reinterpret_cast<PVOID>( RemoteContext.Address ), 0, nullptr );
			break;
		case 1: // RtlCreateUserThread
			{
				CLIENT_ID CID = {};
				Status        = RtlCreateUserThread( ProcessHandle, nullptr, FALSE, 0, 0, 0, reinterpret_cast<PUSER_THREAD_START_ROUTINE>( RemoteShellcode.Address ), reinterpret_cast<PVOID>( RemoteContext.Address ), &ThreadHandle, &CID );

				if ( !NT_SUCCESS( Status ) )
				{
					State->LogError( "RtlCreateUserThread returned 0x{:X}", Status );
					return Status;
				}
			}
			break;
		case 2:
			{
				Status = NtCreateThreadEx( &ThreadHandle, THREAD_ALL_ACCESS, nullptr, ProcessHandle, reinterpret_cast<PUSER_THREAD_START_ROUTINE>( RemoteShellcode.Address ), reinterpret_cast<PVOID>( RemoteContext.Address ), 0, 0, 0, 0, nullptr );

				if ( !NT_SUCCESS( Status ) )
				{
					State->LogError( "NtCreateThreadEx returned 0x{:X}", Status );
					return Status;
				}
			}
			break;
		}

		if ( ThreadHandle ) Aether::NtClose( ThreadHandle );

		const auto Labels = GetSubMethodsLabels();

		State->LogSuccess( "Ran {}. Waiting on shellcode return...", Labels[ State->HijackMethod ] );

		return STATUS_SUCCESS;
	}

	NTSTATUS ThreadCreation::CheckStatus()
	{
		auto*           State         = Mapper::GetState();
		const uintptr_t TargetAddress = RemoteContext.Address + offsetof( ExecutionContext, Data.Result );

		DWORD    Result = 0;
		NTSTATUS Status = Aether::NtReadVirtualMemory( ProcessHandle, reinterpret_cast<PVOID>( TargetAddress ), &Result, sizeof( DWORD ), nullptr );

		if ( !NT_SUCCESS( Status ) )
		{
			State->LogError( "Couldn't read memory to target, did the process crash?" );
			return STATUS_ABANDONED;
		}

		if ( Result == STATUS_SUCCESS )
		{
			return STATUS_SUCCESS;
		}

		FailureCount++;

		if ( FailureCount >= 5 )
		{
			State->LogError( "Shellcode never returned; if you are spinning the thread this should be discarded." );
			return STATUS_ABANDONED;
		}

		return STATUS_PENDING;
	}
}
