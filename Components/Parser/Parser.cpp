#include "Parser.h"

#include <span>
#include <string>
#include <tlhelp32.h>

#include "NtDefs.h"
#include "Libraries/Aether/Aether.h"

namespace Components::Parser
{
	namespace
	{
		std::wstring UTF8ToWide( const std::string& Utf8 )
		{
			const int Length = MultiByteToWideChar( CP_UTF8, 0, Utf8.c_str(), -1, nullptr, 0 );
			if ( Length == 0 ) return {};

			std::wstring Wide( Length, L'\0' );
			if ( MultiByteToWideChar( CP_UTF8, 0, Utf8.c_str(), -1, Wide.data(), Length ) == 0 ) return {};

			if ( !Wide.empty() && Wide.back() == L'\0' ) Wide.pop_back();

			return Wide;
		}

		uint8_t* GetModuleBase( const uint32_t PID, const std::string& ModuleName, const ULONG Count = 0 )
		{
			std::wstring Name = UTF8ToWide( ModuleName );
			if ( Name.empty() ) return nullptr;

			if ( ModuleName.contains( "api-" ) || ModuleName.contains( "ext-" ) )
			{
				const auto Peb       = reinterpret_cast<PPEB>( __readgsqword( 0x60 ) );
				const auto ApiSetMap = Peb->ApiSetMap;

				if ( ApiSetMap->Version != 6 ) return nullptr;

				const auto Entries   = reinterpret_cast<PAPI_SET_NAMESPACE_ENTRY>( reinterpret_cast<uintptr_t>( ApiSetMap ) + ApiSetMap->EntryOffset );
				const auto EntrySpan = std::span( Entries, ApiSetMap->Count );

				const auto MatchesName = [ & ] ( const API_SET_NAMESPACE_ENTRY& Entry )
				{
					const auto* EntryName = reinterpret_cast<const wchar_t*>( reinterpret_cast<uintptr_t>( ApiSetMap ) + Entry.NameOffset );
					return _wcsnicmp( Name.c_str(), EntryName, Entry.NameLength / sizeof( wchar_t ) ) == 0;
				};

				if ( const auto Iterator = std::ranges::find_if( EntrySpan, MatchesName ); Iterator != EntrySpan.end() )
				{
					const auto& Entry = *Iterator;
					if ( Count >= Entry.ValueCount ) return nullptr;

					const auto  Values     = reinterpret_cast<PAPI_SET_VALUE_ENTRY>( reinterpret_cast<uintptr_t>( ApiSetMap ) + Entry.ValueOffset );
					const auto& ValueEntry = Values[ Count ];

					if ( ValueEntry.ValueLength )
					{
						Name.assign( reinterpret_cast<const wchar_t*>( reinterpret_cast<uintptr_t>( ApiSetMap ) + ValueEntry.ValueOffset ), ValueEntry.ValueLength / sizeof( wchar_t ) );
					}
				}
			}

			// lol
			if ( _wcsicmp( Name.c_str(), L"api-ms-win-core-synch-l1-2-0" ) == 0 )
			{
				Name = L"kernelbase.dll";
			}

			if ( !Name.contains( L".dll" ) ) Name += L".dll";

			MODULEENTRY32W Entry = { .dwSize = sizeof( MODULEENTRY32W ) };

			const HANDLE Snapshot = CreateToolhelp32Snapshot( TH32CS_SNAPMODULE, PID );
			if ( Snapshot == INVALID_HANDLE_VALUE ) return nullptr;

			BOOL Found = Module32FirstW( Snapshot, &Entry );

			while ( Found )
			{
				if ( _wcsnicmp( Entry.szModule, Name.c_str(), wcslen( Entry.szModule ) ) == 0 )
				{
					( void )Aether::NtClose( Snapshot );
					return Entry.modBaseAddr;
				}

				Found = Module32NextW( Snapshot, &Entry );
			}

			( void )Aether::NtClose( Snapshot );
			return nullptr;
		}

		uint64_t ResolveForwarded( HANDLE hProcess, uint32_t PID, uintptr_t ModuleBase, const char* ExportName )
		{
			IMAGE_DOS_HEADER DosHeader{};
			IMAGE_NT_HEADERS NtHeaders{};

			auto Status = Aether::NtReadVirtualMemory( hProcess, reinterpret_cast<PVOID>( ModuleBase ), &DosHeader, sizeof( DosHeader ), nullptr );

			if ( !NT_SUCCESS( Status ) )
			{
				return 0;
			}

			Status = Aether::NtReadVirtualMemory( hProcess, reinterpret_cast<PVOID>( ModuleBase + DosHeader.e_lfanew ), &NtHeaders, sizeof( NtHeaders ), nullptr );

			if ( !NT_SUCCESS( Status ) )
			{
				return 0;
			}

			UINT32 ExportsRva  = NtHeaders.OptionalHeader.DataDirectory[ IMAGE_DIRECTORY_ENTRY_EXPORT ].VirtualAddress;
			ULONG  ExportsSize = NtHeaders.OptionalHeader.DataDirectory[ IMAGE_DIRECTORY_ENTRY_EXPORT ].Size;

			if ( !ExportsRva )
			{
				return 0;
			}

			IMAGE_EXPORT_DIRECTORY ExportDirectory{};

			Status = Aether::NtReadVirtualMemory( hProcess, reinterpret_cast<PVOID>( ModuleBase + ExportsRva ), &ExportDirectory, sizeof( ExportDirectory ), nullptr );

			if ( !NT_SUCCESS( Status ) )
			{
				return 0;
			}

			std::vector<uint32_t> FuncRVAs( ExportDirectory.NumberOfFunctions );
			std::vector<uint16_t> Ordinals( ExportDirectory.NumberOfNames );
			std::vector<uint32_t> NameRVAs( ExportDirectory.NumberOfNames );

			Status = Aether::NtReadVirtualMemory( hProcess, reinterpret_cast<PVOID>( ModuleBase + ExportDirectory.AddressOfNames ), NameRVAs.data(), ExportDirectory.NumberOfNames * sizeof( UINT32 ), nullptr );

			if ( !NT_SUCCESS( Status ) )
			{
				return 0;
			}

			for ( UINT32 i = 0; i < ExportDirectory.NumberOfNames; ++i )
			{
				char ForwarderFunc[ 1024 ];
				Status = Aether::NtReadVirtualMemory( hProcess, reinterpret_cast<PVOID>( ModuleBase + NameRVAs[ i ] ), ForwarderFunc, sizeof( ForwarderFunc ), nullptr );

				if ( !NT_SUCCESS( Status ) )
				{
					return 0;
				}

				if ( strcmp( ForwarderFunc, ExportName ) == 0 )
				{
					Status = Aether::NtReadVirtualMemory( hProcess, reinterpret_cast<PVOID>( ModuleBase + ExportDirectory.AddressOfFunctions ), FuncRVAs.data(), ExportDirectory.NumberOfFunctions * sizeof( UINT32 ), nullptr );

					if ( !NT_SUCCESS( Status ) )
					{
						return 0;
					}

					Status = Aether::NtReadVirtualMemory( hProcess, reinterpret_cast<PVOID>( ModuleBase + ExportDirectory.AddressOfNameOrdinals ), Ordinals.data(), ExportDirectory.NumberOfNames * sizeof( uint16_t ), nullptr );

					if ( !NT_SUCCESS( Status ) )
					{
						return 0;
					}

					auto Address = ModuleBase + FuncRVAs[ Ordinals[ i ] ];

					if ( Address >= ModuleBase + ExportsRva && Address <= ModuleBase + ExportsRva + ExportsSize )
					{
						char ForwarderName[ 1024 ];
						Status = Aether::NtReadVirtualMemory( hProcess, reinterpret_cast<PVOID>( Address ), ForwarderName, sizeof( ForwarderName ), nullptr );

						if ( !NT_SUCCESS( Status ) )
						{
							return 0;
						}

						auto        ForwarderNameString = std::string( ForwarderName );
						std::string ForwardedExport     = ForwarderNameString.substr( ForwarderNameString.find( '.' ) + 1 );
						std::string ForwardedModule     = ForwarderNameString.substr( 0, ForwarderNameString.find( '.' ) );

						PVOID ForwardBase = GetModuleBase( PID, ForwardedModule );
						ULONG Count2      = 1;

						while ( ForwardBase == reinterpret_cast<PVOID>( ModuleBase ) ) // Bruteforcing this is probably not the best way
						{
							ForwardBase = GetModuleBase( PID, ForwardedModule, Count2 );
							Count2++;
						}

						return ResolveForwarded( hProcess, PID, reinterpret_cast<uintptr_t>( ForwardBase ), ForwardedExport.c_str() );
					}

					return Address;
				}
			}

			return 0;
		}


		std::vector<Export> GetModuleExports( HANDLE hProcess, uint32_t PID, uintptr_t ModuleBase, const std::vector<Import>& RequiredExports )
		{
			std::vector<Export> Exports = {};

			SIZE_T AmountOfBytesWritten = 0;

			IMAGE_DOS_HEADER DOS_Header = {};
			NTSTATUS         Status     = Aether::NtReadVirtualMemory( hProcess, reinterpret_cast<PVOID>( ModuleBase ), &DOS_Header, sizeof( IMAGE_DOS_HEADER ), &AmountOfBytesWritten );

			if ( !NT_SUCCESS( Status ) )
			{
				return Exports;
			}

			if ( DOS_Header.e_magic != IMAGE_DOS_SIGNATURE )
			{
				return Exports;
			}

			IMAGE_NT_HEADERS NT_Headers = {};
			Status                      = Aether::NtReadVirtualMemory( hProcess, reinterpret_cast<PVOID>( ModuleBase + DOS_Header.e_lfanew ), &NT_Headers, sizeof( IMAGE_NT_HEADERS ), &AmountOfBytesWritten );

			if ( !NT_SUCCESS( Status ) )
			{
				return Exports;
			}

			if ( NT_Headers.Signature != IMAGE_NT_SIGNATURE )
			{
				return Exports;
			}

			const auto ExportDirRVA  = NT_Headers.OptionalHeader.DataDirectory[ IMAGE_DIRECTORY_ENTRY_EXPORT ].VirtualAddress;
			const auto ExportDirSize = NT_Headers.OptionalHeader.DataDirectory[ IMAGE_DIRECTORY_ENTRY_EXPORT ].Size;

			IMAGE_EXPORT_DIRECTORY ExportDir = {};
			Status                           = Aether::NtReadVirtualMemory( hProcess, reinterpret_cast<PVOID>( ModuleBase + ExportDirRVA ), &ExportDir, sizeof( ExportDir ), nullptr );
			if ( !NT_SUCCESS( Status ) )
			{
				return Exports;
			}

			std::vector<uint32_t> FuncRVAs( ExportDir.NumberOfFunctions );
			std::vector<uint16_t> Ordinals( ExportDir.NumberOfNames );
			std::vector<uint32_t> NameRVAs( ExportDir.NumberOfNames );

			( void )Aether::NtReadVirtualMemory( hProcess, reinterpret_cast<PVOID>( ModuleBase + ExportDir.AddressOfFunctions ), FuncRVAs.data(), FuncRVAs.size() * sizeof( uint32_t ), nullptr );
			( void )Aether::NtReadVirtualMemory( hProcess, reinterpret_cast<PVOID>( ModuleBase + ExportDir.AddressOfNameOrdinals ), Ordinals.data(), Ordinals.size() * sizeof( uint16_t ), nullptr );
			( void )Aether::NtReadVirtualMemory( hProcess, reinterpret_cast<PVOID>( ModuleBase + ExportDir.AddressOfNames ), NameRVAs.data(), NameRVAs.size() * sizeof( uint32_t ), nullptr );

			for ( uint32_t i = 0; i < ExportDir.NumberOfFunctions; ++i )
			{
				const uintptr_t Address = ModuleBase + FuncRVAs[ i ];

				// Forwarder Check
				if ( Address >= ModuleBase + ExportDirRVA && Address < ModuleBase + ExportDirRVA + ExportDirSize ) continue;

				Exports.emplace_back( Address, static_cast<uint16_t>( i + ExportDir.Base ) );
			}

			for ( uint32_t i = 0; i < ExportDir.NumberOfNames; ++i )
			{
				char Name[ 256 ] = {};
				Status           = Aether::NtReadVirtualMemory( hProcess, reinterpret_cast<PVOID>( ModuleBase + NameRVAs[ i ] ), Name, sizeof( Name ), nullptr );
				if ( NT_SUCCESS( Status ) )
				{
					const uint32_t Hash = fnv1a( Name );
					auto           Copy = std::string( Name );

					bool IsNeeded = false;

					for ( const auto& Import : RequiredExports )
					{
						if ( Import.IsHash() && std::get<uint32_t>( Import.Data ) == Hash )
						{
							IsNeeded = true;
							break;
						}
					}

					if ( !IsNeeded ) continue;

					uintptr_t Address = ModuleBase + FuncRVAs[ Ordinals[ i ] ];

					if ( Address >= ModuleBase + ExportDirRVA && Address <= ModuleBase + ExportDirRVA + ExportDirSize )
					{
						char ForwarderName[ 256 ];
						Status = Aether::NtReadVirtualMemory( hProcess, reinterpret_cast<PVOID>( Address ), &ForwarderName, sizeof( ForwarderName ), nullptr );

						auto        ForwarderNameString = std::string( ForwarderName );
						std::string ForwardedExport     = ForwarderNameString.substr( ForwarderNameString.find( '.' ) + 1 );
						std::string ForwardedModule     = ForwarderNameString.substr( 0, ForwarderNameString.find( '.' ) );

						PVOID ForwardBase      = GetModuleBase( PID, ForwardedModule );
						auto  ForwardedAddress = ResolveForwarded( hProcess, PID, reinterpret_cast<uintptr_t>( ForwardBase ), ForwardedExport.c_str() );

						if ( ForwardedAddress != 0 )
						{
							Exports.emplace_back( ForwardedAddress, Hash );
						}

						continue;
					}

					Exports.emplace_back( Address, Hash );
				}
			}

			return Exports;
		}
	}

	std::vector<Import> GetImports( const PIMAGE_NT_HEADERS Headers, PVOID Allocation )
	{
		std::vector<Import> Result = {};

		const IMAGE_DATA_DIRECTORY* ImportDirectory = &Headers->OptionalHeader.DataDirectory[ IMAGE_DIRECTORY_ENTRY_IMPORT ];

		if ( ImportDirectory->VirtualAddress == 0 )
		{
			return Result;
		}

		const auto FirstDescriptor = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>( reinterpret_cast<uint64_t>( Allocation ) + ImportDirectory->VirtualAddress );

		if ( !FirstDescriptor )
		{
			return Result;
		}

		for ( uint64_t DescriptorIndex = 0; FirstDescriptor[ DescriptorIndex ].Name != 0; ++DescriptorIndex )
		{
			const IMAGE_IMPORT_DESCRIPTOR* Descriptor = &FirstDescriptor[ DescriptorIndex ];

			const uint64_t ThunkDisp = Descriptor->OriginalFirstThunk ? Descriptor->OriginalFirstThunk : Descriptor->FirstThunk;

			if ( ThunkDisp == 0 )
			{
				return Result;
			}

			const auto FirstThunk = reinterpret_cast<IMAGE_THUNK_DATA64*>( reinterpret_cast<uint64_t>( Allocation ) + ThunkDisp );

			if ( !FirstThunk )
			{
				return Result;
			}

			const auto FirstIATThunk = reinterpret_cast<IMAGE_THUNK_DATA64*>( reinterpret_cast<uint64_t>( Allocation ) + Descriptor->FirstThunk );

			if ( !FirstIATThunk )
			{
				return Result;
			}

			for ( uint64_t ThunkIndex = 0; FirstThunk[ ThunkIndex ].u1.AddressOfData != 0; ++ThunkIndex )
			{
				const auto& [ u1 ] = FirstThunk[ ThunkIndex ];

				if ( IMAGE_SNAP_BY_ORDINAL64( u1.Ordinal ) )
				{
					const uint16_t Ordinal = static_cast<uint16_t>( IMAGE_ORDINAL64( u1.Ordinal ) );
					Result.emplace_back( Ordinal );
				}
				else
				{
					const auto ImportByName = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>( reinterpret_cast<uint64_t>( Allocation ) + u1.AddressOfData );

					if ( !ImportByName )
					{
						return Result;
					}

					const auto Hash = fnv1a( ImportByName->Name );
					Result.emplace_back( Hash );
				}
			}
		}

		return Result;
	}

	std::vector<Export> GetExports( const HANDLE hProcess, const uint32_t PID, const std::vector<Import>& RequiredExports )
	{
		std::vector<Export> Exports = {};

		MODULEENTRY32 Entry;
		Entry.dwSize = sizeof( MODULEENTRY32 );

		const HANDLE Snapshot = CreateToolhelp32Snapshot( TH32CS_SNAPMODULE, PID );

		if ( Module32FirstW( Snapshot, &Entry ) )
		{
			while ( Module32NextW( Snapshot, &Entry ) )
			{
				auto ModuleExports = GetModuleExports( hProcess, PID, reinterpret_cast<uintptr_t>( Entry.modBaseAddr ), RequiredExports );
				Exports.insert( Exports.end(), ModuleExports.begin(), ModuleExports.end() );
			}
		}

		CloseHandle( Snapshot );

		return Exports;
	}
}
