#include "Mapper.h"

#include "Windows.h"
#include "Components/Control Flow/ControlFlow.h"
#include "Components/Parser/NtDefs.h"
#include "Components/Parser/Parser.h"
#include "Libraries/Aether/Aether.h"
#include "Libraries/Wraith/Wraith.hpp"

namespace Components::Mapper
{
	namespace
	{
		State CurrentState = {};

		struct Holder
		{
			Holder()
			{
				CurrentState.Mapping.store( true );
			}

			~Holder()
			{
				CurrentState.Mapping.store( false );
			}
		};

		NTSTATUS ReadDLL( const char* PathDLL, uint8_t*& OutBuffer, const PIMAGE_NT_HEADERS OutHeaders )
		{
			const HANDLE   hFile = CreateFileA( PathDLL, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr );
			const uint32_t szDLL = GetFileSize( hFile, nullptr );
			const auto     pDLL  = new uint8_t[ szDLL ];
			DWORD          dwReadBytes;

			ReadFile( hFile, pDLL, szDLL, &dwReadBytes, nullptr );
			CloseHandle( hFile );

			if ( szDLL == 0 || szDLL != dwReadBytes )
			{
				CurrentState.Log( "Couldn't read DLL properly" );
				return STATUS_PARTIAL_COPY;
			}

			auto HeaderDOS = reinterpret_cast<PIMAGE_DOS_HEADER>( pDLL );
			auto HeadersNT = reinterpret_cast<PIMAGE_NT_HEADERS>( pDLL + HeaderDOS->e_lfanew );

			if ( !CurrentState.BypassIntegrity )
			{
				CurrentState.SetCurrentStep( "Validating DLL..." );

				if ( HeaderDOS->e_magic != IMAGE_DOS_SIGNATURE )
				{
					CurrentState.LogError( "DOS signature missing!" );
					return STATUS_INVALID_IMAGE_NOT_MZ;
				}

				if ( HeadersNT->Signature != IMAGE_NT_SIGNATURE )
				{
					CurrentState.LogError( "NT signature missing!" );
					return STATUS_INVALID_SIGNATURE;
				}

				CurrentState.LogSuccess( "Valid PE file (both signatures match)" );
			}

			CurrentState.SetCurrentStep( "Parsing DLL..." );

			const DWORD szImage = HeadersNT->OptionalHeader.SizeOfImage;
			const auto  pBuffer = new uint8_t[ szImage ];

			CurrentState.LogDebug( "Size of image: {} bytes", szImage );

			memset( pBuffer, 0, szImage );
			memcpy( pBuffer, pDLL, HeadersNT->OptionalHeader.SizeOfHeaders );

			const auto SectionHeader = IMAGE_FIRST_SECTION( HeadersNT );

			for ( uint16_t i = 0; i < HeadersNT->FileHeader.NumberOfSections; ++i )
			{
				const auto Destination = pBuffer + SectionHeader[ i ].VirtualAddress;
				const auto Source      = pDLL + SectionHeader[ i ].PointerToRawData;
				const auto HeaderSize  = SectionHeader[ i ].SizeOfRawData;

				memcpy( Destination, Source, HeaderSize );
			}

			delete[] pDLL;

			HeaderDOS = reinterpret_cast<PIMAGE_DOS_HEADER>( pBuffer );
			HeadersNT = reinterpret_cast<PIMAGE_NT_HEADERS>( pBuffer + HeaderDOS->e_lfanew );

			const NTSTATUS Status = ControlFlow::CurrentMethod->OnReadDLL( PathDLL );

			if ( !NT_SUCCESS( Status ) )
			{
				return STATUS_ABANDONED;
			}

			*OutHeaders = *HeadersNT;
			OutBuffer   = pBuffer;

			return STATUS_SUCCESS;
		}

		NTSTATUS AllocateMemory( const HANDLE hProcess, uintptr_t& BaseAddress, size_t& RegionSize, uint8_t* DataBuffer, const PIMAGE_NT_HEADERS Headers )
		{
			CurrentState.SetCurrentStep( "Allocating Memory..." );

			const auto TargetSize = Headers->OptionalHeader.SizeOfImage;
			RegionSize            = TargetSize;
			NTSTATUS Status       = Aether::NtAllocateVirtualMemory( hProcess, reinterpret_cast<PVOID*>( &BaseAddress ), 0, &RegionSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE );

			if ( !NT_SUCCESS( Status ) )
			{
				CurrentState.LogError( "Could not allocate to target process; NtAllocateVirtualMemory returned 0x{:X}", Status );
				return Status;
			}

			CurrentState.LogDebug( "Allocated {} bytes at 0x{:X}", RegionSize, BaseAddress );

			Status = ControlFlow::CurrentMethod->OnAllocateMemory( hProcess, BaseAddress, DataBuffer, Headers );

			if ( !NT_SUCCESS( Status ) )
			{
				return STATUS_ABANDONED;
			}

			return STATUS_SUCCESS;
		}

		NTSTATUS RelocateImage( const uintptr_t BaseAddress, uint8_t* DataBuffer, const PIMAGE_NT_HEADERS Headers )
		{
			CurrentState.SetCurrentStep( "Performing relocations..." );

			const auto WriteRelocation = [] ( void* Destination, const uint16_t Type, const int64_t Delta )
			{
				switch ( Type )
				{
				case IMAGE_REL_BASED_ABSOLUTE:
					break;
				case IMAGE_REL_BASED_HIGH:
					*static_cast<uint16_t*>( Destination ) += HIWORD( Delta );
					break;
				case IMAGE_REL_BASED_LOW:
					*static_cast<uint16_t*>( Destination ) += LOWORD( Delta & 0xFFFF );
					break;
				case IMAGE_REL_BASED_HIGHLOW:
					*static_cast<uint32_t*>( Destination ) = *static_cast<uint32_t*>( Destination ) + ( Delta & 0xFFFFFFFF );
					break;
				case IMAGE_REL_BASED_DIR64:
					*static_cast<uint64_t*>( Destination ) = *static_cast<uint64_t*>( Destination ) + Delta;
					break;
				default:
					return false;
				}

				return true;
			};

			const bool RelocationNecessary = BaseAddress != Headers->OptionalHeader.ImageBase; // honestly lol.

			if ( RelocationNecessary )
			{
				const IMAGE_DATA_DIRECTORY* RelocationDirectory = &Headers->OptionalHeader.DataDirectory[ IMAGE_DIRECTORY_ENTRY_BASERELOC ];

				if ( RelocationDirectory->VirtualAddress == 0 )
				{
					CurrentState.LogError( "No relocation directory, aborting!" );
					return STATUS_IMAGE_NOT_AT_BASE;
				}

				auto RelocationBlock = reinterpret_cast<IMAGE_BASE_RELOCATION*>( reinterpret_cast<uint64_t>( DataBuffer ) + RelocationDirectory->VirtualAddress );

				if ( !RelocationBlock )
				{
					CurrentState.LogError( "No relocation block, aborting!" );
					return STATUS_IMAGE_NOT_AT_BASE;
				}

				const int64_t                Delta           = static_cast<int64_t>( BaseAddress - Headers->OptionalHeader.ImageBase );
				const IMAGE_BASE_RELOCATION* RelocationsEnd  = reinterpret_cast<IMAGE_BASE_RELOCATION*>( reinterpret_cast<uint64_t>( RelocationBlock ) + RelocationDirectory->Size );
				int64_t                      RelocationCount = 0;

				const auto ImageSize = Headers->OptionalHeader.SizeOfImage;
				const auto ImageEnd  = reinterpret_cast<uint64_t>( DataBuffer ) + ImageSize;

				if ( RelocationDirectory->VirtualAddress + RelocationDirectory->Size > ImageSize )
				{
					CurrentState.LogError( "Relocation directory goes past image bounds... what?" ); // If anyone reaches this I'd be impressed
					return STATUS_INVALID_IMAGE_FORMAT;
				}

				while ( RelocationBlock < RelocationsEnd && RelocationBlock->SizeOfBlock != 0 )
				{
					const auto RelocBlockEnd = reinterpret_cast<uint64_t>( RelocationBlock ) + RelocationBlock->SizeOfBlock;

					if ( RelocBlockEnd > ImageEnd )
					{
						CurrentState.LogError( "Relocation block goes past image bounds... what?" );
						return STATUS_INVALID_IMAGE_FORMAT;
					}

					const uint64_t RelocationEntryCount = ( RelocationBlock->SizeOfBlock - sizeof( IMAGE_BASE_RELOCATION ) ) / sizeof( uint16_t );
					const auto     RelocationEntries    = reinterpret_cast<uint16_t*>( RelocationBlock + 1 );

					for ( uint64_t RelocationEntryIndex = 0; RelocationEntryIndex < RelocationEntryCount; ++RelocationEntryIndex )
					{
						const uint16_t Type   = RelocationEntries[ RelocationEntryIndex ] >> 12;
						const uint64_t Offset = RelocationEntries[ RelocationEntryIndex ] & 0xFFF;

						const auto Destination = reinterpret_cast<void*>( reinterpret_cast<uint64_t>( DataBuffer ) + RelocationBlock->VirtualAddress + Offset );

						if ( !WriteRelocation( Destination, Type, Delta ) )
						{
							CurrentState.LogError( "Unknown relocation encountered" );
							return STATUS_ABANDONED;
						}

						++RelocationCount;
					}

					RelocationBlock = reinterpret_cast<IMAGE_BASE_RELOCATION*>( reinterpret_cast<uint64_t>( RelocationBlock ) + RelocationBlock->SizeOfBlock );
				}

				CurrentState.LogDebug( "Applied {} relocations", RelocationCount );
			}

			return STATUS_SUCCESS;
		}

		NTSTATUS ResolveImports( const HANDLE hProcess, const uint32_t PID, uint8_t* DataBuffer, const PIMAGE_NT_HEADERS Headers )
		{
			CurrentState.SetCurrentStep( "Resolving imports..." );

			auto RequiredImports = Parser::GetImports( Headers, DataBuffer );

			CurrentState.LogDebug( "We have {} required imports", RequiredImports.size() );

			NTSTATUS Status = ControlFlow::CurrentMethod->OnGetImports( &RequiredImports );

			if ( !NT_SUCCESS( Status ) )
			{
				return STATUS_ABANDONED;
			}

			auto Exports = Parser::GetExports( hProcess, PID, RequiredImports );

			CurrentState.LogDebug( "Found {} exports", Exports.size() );

			if ( Exports.size() < RequiredImports.size() )
			{
				CurrentState.LogError( "Not enough exports" );
				return STATUS_INFO_LENGTH_MISMATCH;
			}

			const auto Resolve = [&DataBuffer, &Exports, &Headers, &RequiredImports]()
			{
				const IMAGE_DATA_DIRECTORY* ImportDirectory = &Headers->OptionalHeader.DataDirectory[ IMAGE_DIRECTORY_ENTRY_IMPORT ];

				if ( ImportDirectory->VirtualAddress == 0 )
				{
					CurrentState.LogWarning( "No import directory; this is possible but this might be an error!" );
					return STATUS_SUCCESS;
				}

				const auto FirstDescriptor = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>( reinterpret_cast<uint64_t>( DataBuffer ) + ImportDirectory->VirtualAddress );

				if ( !FirstDescriptor )
				{
					return STATUS_SUCCESS;
				}

				for ( uint64_t DescriptorIndex = 0; FirstDescriptor[ DescriptorIndex ].Name != 0; ++DescriptorIndex )
				{
					const IMAGE_IMPORT_DESCRIPTOR* Descriptor = &FirstDescriptor[ DescriptorIndex ];

					const uint64_t ThunkDisp = Descriptor->OriginalFirstThunk ? Descriptor->OriginalFirstThunk : Descriptor->FirstThunk;

					if ( ThunkDisp == 0 )
					{
						CurrentState.LogError( "No ThunkDisp" );
						return STATUS_ABANDONED;
					}

					const auto FirstThunk    = reinterpret_cast<IMAGE_THUNK_DATA64*>( reinterpret_cast<uint64_t>( DataBuffer ) + ThunkDisp );
					const auto FirstIatThunk = reinterpret_cast<IMAGE_THUNK_DATA64*>( reinterpret_cast<uint64_t>( DataBuffer ) + Descriptor->FirstThunk );

					if ( !FirstThunk || !FirstIatThunk )
					{
						CurrentState.LogError( "Missing one of the thunks; FirstThunk is 0x{:X} / FirstIatThunk is 0x{:X}", reinterpret_cast<uintptr_t>( FirstThunk ), reinterpret_cast<uintptr_t>( FirstIatThunk ) );
						return STATUS_ABANDONED;
					}

					for ( uint64_t ThunkIndex = 0; FirstThunk[ ThunkIndex ].u1.AddressOfData != 0; ++ThunkIndex )
					{
						const auto& [ u1 ] = FirstThunk[ ThunkIndex ];

						const bool IsOrdinalImport = IMAGE_SNAP_BY_ORDINAL64( u1.Ordinal );
						uint64_t   FunctionAddress = 0;

						if ( IsOrdinalImport )
						{
							const uint16_t Ordinal = static_cast<uint16_t>( IMAGE_ORDINAL64( u1.Ordinal ) );

							for ( const auto& Exp : Exports )
							{
								if ( Exp.IsOrdinal() && std::get<uint16_t>( Exp.Data ) == Ordinal )
								{
									FunctionAddress = Exp.Address;
									break;
								}
							}

							if ( !FunctionAddress )
							{
								CurrentState.LogError( "Couldn't resolve import of ordinal {}", Ordinal );
								return STATUS_ABANDONED;
							}
						}
						else
						{
							const auto ImportByName = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>( reinterpret_cast<uint64_t>( DataBuffer ) + u1.AddressOfData );

							if ( !ImportByName )
							{
								CurrentState.LogError( "Null ImportByName Pointer" );
								return STATUS_ABANDONED;
							}

							const auto TargetName = ImportByName->Name;
							const auto TargetHash = Parser::fnv1a( TargetName );

							for ( const auto& Exp : Exports )
							{
								if ( Exp.IsHash() && std::get<uint32_t>( Exp.Data ) == TargetHash )
								{
									FunctionAddress = Exp.Address;
									break;
								}
							}

							if ( !FunctionAddress )
							{
								CurrentState.LogError( "Couldn't resolve import of name {}", TargetName );
								return STATUS_ABANDONED;
							}
						}

						FirstIatThunk[ ThunkIndex ].u1.Function = FunctionAddress;
					}
				}


				CurrentState.LogSuccess( "Resolved {} imports", RequiredImports.size() );
				return STATUS_SUCCESS;
			};

			Status = Resolve();

			if ( !NT_SUCCESS( Status ) )
			{
				CurrentState.LogError( "Failed to resolve imports" );
				return STATUS_ABANDONED;
			}

			Status = ControlFlow::CurrentMethod->OnResolveImports( &Exports );

			if ( !NT_SUCCESS( Status ) )
			{
				return STATUS_ABANDONED;
			}

			return STATUS_SUCCESS;
		}

		NTSTATUS WriteDLL( const HANDLE hProcess, const uintptr_t BaseAddress, const size_t RegionSize, uint8_t* DataBuffer )
		{
			CurrentState.SetCurrentStep( "Writing DLL to target..." );

			SIZE_T   BytesWritten = 0;
			NTSTATUS Status       = Aether::NtWriteVirtualMemory( hProcess, reinterpret_cast<PVOID>( BaseAddress ), DataBuffer, RegionSize, &BytesWritten );

			if ( !NT_SUCCESS( Status ) )
			{
				CurrentState.LogError( "Failed to write DLL; NtWriteVirtualMemory returned 0x{:X}", Status );
				return STATUS_ABANDONED;
			}

			CurrentState.LogDebug( "Wrote DLL ({} bytes) to target", BytesWritten );

			Status = ControlFlow::CurrentMethod->AllocateAndWriteShellcode();

			if ( !NT_SUCCESS( Status ) )
			{
				return STATUS_ABANDONED;
			}

			return STATUS_SUCCESS;
		}

		NTSTATUS ApplyProtections( const HANDLE hProcess, const uintptr_t BaseAddress, uint8_t* DataBuffer )
		{
			CurrentState.SetCurrentStep( "Applying protections to each section..." );

			const auto HeaderDOS = reinterpret_cast<PIMAGE_DOS_HEADER>( DataBuffer );
			auto       Headers   = reinterpret_cast<PIMAGE_NT_HEADERS>( DataBuffer + HeaderDOS->e_lfanew );

			size_t SectionAmount = Headers->FileHeader.NumberOfSections;

			CurrentState.LogDebug( "Found {} sections", SectionAmount );

			const auto GetSections = [&Headers, SectionAmount]()
			{
				const auto FirstSection = IMAGE_FIRST_SECTION( Headers );

				return std::span( FirstSection, SectionAmount );
			};

			const auto ToPageProtection = [] ( const IMAGE_SECTION_HEADER& Header )
			{
				const bool R = Header.Characteristics & IMAGE_SCN_MEM_READ;
				const bool W = Header.Characteristics & IMAGE_SCN_MEM_WRITE;
				const bool X = Header.Characteristics & IMAGE_SCN_MEM_EXECUTE;

				if ( !R && !W && !X ) return PAGE_NOACCESS;

				if ( !X )
				{
					if ( R && !W ) return PAGE_READONLY;
					if ( R && W ) return PAGE_READWRITE;
					if ( !R && W ) return PAGE_WRITECOPY; // lol
				}
				else
				{
					if ( !R && !W ) return PAGE_EXECUTE;
					if ( R && !W ) return PAGE_EXECUTE_READ;
					if ( R && W ) return PAGE_EXECUTE_READWRITE;
					if ( !R && W ) return PAGE_EXECUTE_WRITECOPY; // even bigger lol
				}

				return PAGE_NOACCESS;
			};

			const auto GetRWX = [] ( const IMAGE_SECTION_HEADER& Header )
			{
				std::string Result = {};

				Result += Header.Characteristics & IMAGE_SCN_MEM_READ ? "R" : "-";
				Result += Header.Characteristics & IMAGE_SCN_MEM_WRITE ? "W" : "-";
				Result += Header.Characteristics & IMAGE_SCN_MEM_EXECUTE ? "X" : "-";

				return Result;
			};

			NTSTATUS Status = STATUS_SUCCESS;

			for ( const auto& Section : GetSections() )
			{
				std::string_view Name( reinterpret_cast<const char*>( Section.Name ), strnlen( reinterpret_cast<const char*>( Section.Name ), IMAGE_SIZEOF_SHORT_NAME ) );
				const auto       Protection = ToPageProtection( Section );

				uintptr_t TargetAddress = BaseAddress + Section.VirtualAddress;
				size_t    TargetSize    = Section.Misc.VirtualSize;
				ULONG     OldProtection = 0;

				Status = Aether::NtProtectVirtualMemory( hProcess, reinterpret_cast<PVOID*>( &TargetAddress ), &TargetSize, Protection, &OldProtection );

				if ( !NT_SUCCESS( Status ) )
				{
					CurrentState.LogWarning( "Failed to protect section {} to {}. NtProtectVirtualMemory retured 0x{:X}", Name, GetRWX( Section ), Status );
				}
			}

			CurrentState.LogSuccess( "Protected sections" );

			Status = ControlFlow::CurrentMethod->OnApplyProtections();

			if ( !NT_SUCCESS( Status ) )
			{
				return STATUS_ABANDONED;
			}

			return STATUS_SUCCESS;
		}

		NTSTATUS EraseHeaders( const HANDLE hProcess, const uintptr_t BaseAddress, const PIMAGE_NT_HEADERS Headers )
		{
			CurrentState.SetCurrentStep( "Erasing PE headers..." );

			SIZE_T HeaderSize    = Headers->OptionalHeader.SizeOfHeaders;
			PVOID  TargetAddress = reinterpret_cast<PVOID>( BaseAddress );

			DWORD    OldProtection = 0;
			NTSTATUS Status        = Aether::NtProtectVirtualMemory( hProcess, &TargetAddress, &HeaderSize, PAGE_READWRITE, &OldProtection );

			if ( !NT_SUCCESS( Status ) )
			{
				CurrentState.LogWarning( "Couldn't protect memory to RW- to erase headers. NtProtectVirtualMemory returned 0x{:X}", Status );
				return Status;
			}

			std::vector<std::byte> Zeros( HeaderSize );
			Status = Aether::NtWriteVirtualMemory( hProcess, reinterpret_cast<PVOID>( BaseAddress ), Zeros.data(), HeaderSize, nullptr );

			if ( !NT_SUCCESS( Status ) )
			{
				CurrentState.LogWarning( "Couldn't erase headers from target; NtWriteVirtualMemory returned 0x{:X}", Status );
				return Status;
			}

			Status = Aether::NtProtectVirtualMemory( hProcess, &TargetAddress, &HeaderSize, PAGE_READONLY, &OldProtection );

			if ( !NT_SUCCESS( Status ) )
			{
				CurrentState.LogWarning( "Couldn't protect memory to R-- after erasing headers. NtProtectVirtualMemory returned 0x{:X}", Status );
				CurrentState.Log( "This can be disregarded. Headers are already gone!" );
				return Status;
			}

			CurrentState.LogSuccess( "Erased PE headers ({} bytes zero'd out)", HeaderSize );

			return STATUS_SUCCESS;
		}
	}

	State* GetState()
	{
		return &CurrentState;
	}

	NTSTATUS Execute()
	{
		Holder Guard = {}; // lol

		IMAGE_NT_HEADERS HeadersNT      = {};
		uint8_t*         DataBuffer     = nullptr;
		uintptr_t        BaseAddress    = 0;
		size_t           AllocationSize = 0;

		uint32_t TargetPID = CurrentState.Processes[ CurrentState.SelectedProcess ].PID;

		CurrentState.Log( "Mapper started! Target is PID {}", TargetPID );

		if ( ControlFlow::CurrentMethod->HasSubMethods() )
		{
			const auto SubMethods = ControlFlow::CurrentMethod->GetSubMethodsLabels();
			CurrentState.Log( "Control flow hijack method is {} via {}", Categories[ std::to_underlying( CurrentState.HijackCategory ) ], SubMethods[ CurrentState.HijackMethod ] );
		}
		else
		{
			CurrentState.Log( "Control flow hijack method is {}", Categories[ std::to_underlying( CurrentState.HijackCategory ) ] );
		}

		NTSTATUS Status = ReadDLL( CurrentState.PathToDLL, DataBuffer, &HeadersNT );

		if ( !NT_SUCCESS( Status ) )
		{
			return STATUS_CANCELLED;
		}

		const bool ShouldHijackHandle = CurrentState.HandleMethod == 1;

		HANDLE hProcess = INVALID_HANDLE_VALUE;

		if ( ShouldHijackHandle )
		{
			const auto Result = Wraith::HijackHandle( TargetPID );

			if ( !Result.has_value() )
			{
				CurrentState.LogError( "Could not find a hijackable HANDLE to PID {}", TargetPID );
				CurrentState.Log( "If applicable, change the access to 'OpenProcess'" );
				return STATUS_CANCELLED;
			}

			CurrentState.LogSuccess( "Hijacked a HANDLE to PID {}", TargetPID );
		}
		else
		{
			hProcess = OpenProcess( PROCESS_ALL_ACCESS, FALSE, TargetPID );

			if ( hProcess == INVALID_HANDLE_VALUE )
			{
				CurrentState.LogError( "Could not open a HANDLE to PID {}, are you targetting a protected process?", TargetPID );
				return STATUS_CANCELLED;
			}

			CurrentState.LogSuccess( "Opened a HANDLE to PID {}", TargetPID );
		}

		Status = AllocateMemory( hProcess, BaseAddress, AllocationSize, DataBuffer, &HeadersNT );

		if ( !NT_SUCCESS( Status ) )
		{
			return STATUS_CANCELLED;
		}

		Status = RelocateImage( BaseAddress, DataBuffer, &HeadersNT );

		if ( !NT_SUCCESS( Status ) )
		{
			return STATUS_CANCELLED;
		}

		Status = ResolveImports( hProcess, TargetPID, DataBuffer, &HeadersNT );

		if ( !NT_SUCCESS( Status ) )
		{
			return STATUS_CANCELLED;
		}

		Status = WriteDLL( hProcess, BaseAddress, AllocationSize, DataBuffer );

		if ( !NT_SUCCESS( Status ) )
		{
			// TODO: Free memory
			return STATUS_CANCELLED;
		}

		Status = ApplyProtections( hProcess, BaseAddress, DataBuffer );

		if ( !NT_SUCCESS( Status ) )
		{
			// TODO: Free memory
			return STATUS_CANCELLED;
		}

		Status = ControlFlow::CurrentMethod->ExecuteHijack();

		if ( !NT_SUCCESS( Status ) )
		{
			// TODO: Free memory
			return STATUS_ABANDONED;
		}

		while ( true )
		{
			Status = ControlFlow::CurrentMethod->CheckStatus();

			if ( Status == STATUS_SUCCESS )
			{
				CurrentState.LogSuccess( "Shellcode ran successfully!" );
				CurrentState.LogDebug( "Cleaning up after ourselves..." );
				break;
			}

			if ( Status == STATUS_PENDING )
			{
				std::this_thread::sleep_for( std::chrono::seconds( 2 ) );
			}
			else
			{
				// TODO: Clean?
				return Status;
			}
		}

		if ( CurrentState.EraseHeaders )
		{
			( void )EraseHeaders( hProcess, BaseAddress, &HeadersNT ); // We don't really care about return value tbh.
		}

		return STATUS_SUCCESS;
	}
}
