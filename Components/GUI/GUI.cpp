#include "GUI.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <format>
#include <shobjidl.h>
#include <string>
#include <utility>
#include <vector>
#include <Windows.h>
#include <tlhelp32.h>

#include "imgui.h"
#include "imgui_internal.h"
#include "Components/Control Flow/ControlFlow.h"
#include "Components/Control Flow/APC Injection/APCInjection.h"
#include "Components/Control Flow/Callback Hijack/CallbackHijack.h"
#include "Components/Control Flow/Fiber Based/FiberBased.h"
#include "Components/Control Flow/Thread Creation/ThreadCreation.h"
#include "Components/Control Flow/Thread Hijack/ThreadHijack.h"
#include "Components/Control Flow/Thread Pool/ThreadPool.h"
#include "Components/Control Flow/Windows Hooks/WindowsHooks.h"
#include "Components/Mapper/Mapper.h"

namespace Components::GUI
{
	namespace
	{
		std::vector<Mapper::LogEntry> LogLines;
		std::string                   CurrentStep = "Waiting on user input...";
		bool                          ScrollLog   = false;

		void EnableDebugPrivilege()
		{
			HANDLE Token{};
			if ( !OpenProcessToken( GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &Token ) ) return;

			LUID LUID{};

			if ( LookupPrivilegeValueW( nullptr, SE_DEBUG_NAME, &LUID ) )
			{
				TOKEN_PRIVILEGES Privs{};
				Privs.PrivilegeCount             = 1;
				Privs.Privileges[ 0 ].Luid       = LUID;
				Privs.Privileges[ 0 ].Attributes = SE_PRIVILEGE_ENABLED;

				AdjustTokenPrivileges( Token, FALSE, &Privs, sizeof( Privs ), nullptr, nullptr );
			}

			CloseHandle( Token );
		}

		void BuildDefaultLayout( const ImGuiID DockID )
		{
			ImGui::DockBuilderRemoveNode( DockID );
			ImGui::DockBuilderAddNode( DockID, ImGuiDockNodeFlags_DockSpace );

			const ImVec2 ViewPortSize = ImGui::GetMainViewport()->WorkSize;
			ImGui::DockBuilderSetNodeSize( DockID, ViewPortSize );

			ImGuiID       RightID;
			const ImGuiID LeftID = ImGui::DockBuilderSplitNode( DockID, ImGuiDir_Left, 0.30f, nullptr, &RightID );

			ImGuiID       LogID;
			const ImGuiID MapperID = ImGui::DockBuilderSplitNode( RightID, ImGuiDir_Up, 0.65f, nullptr, &LogID );

			ImGui::DockBuilderDockWindow( "Process", LeftID );
			ImGui::DockBuilderDockWindow( "Mapper", MapperID );
			ImGui::DockBuilderDockWindow( "Log", LogID );

			ImGui::DockBuilderFinish( DockID );
		}

		std::string OpenFileDialog()
		{
			std::string Result;

			if ( SUCCEEDED( CoInitializeEx( nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE ) ) )
			{
				IFileOpenDialog* pFileOpen = nullptr;

				if ( SUCCEEDED( CoCreateInstance( CLSID_FileOpenDialog, nullptr, CLSCTX_ALL, IID_PPV_ARGS( &pFileOpen ) ) ) )
				{
					COMDLG_FILTERSPEC FilterSpec[ ] =
					{
						{ L"DLL Files (*.dll)", L"*.dll" },
						{ L"All Files (*.*)", L"*.*" }
					};

					( void )pFileOpen->SetFileTypes( ARRAYSIZE( FilterSpec ), FilterSpec );
					( void )pFileOpen->SetTitle( L"Select a DLL" );

					if ( SUCCEEDED( pFileOpen->Show( nullptr ) ) )
					{
						IShellItem* pItem = nullptr;

						if ( SUCCEEDED( pFileOpen->GetResult( &pItem ) ) )
						{
							PWSTR pszFilePath = nullptr;

							if ( SUCCEEDED( pItem->GetDisplayName( SIGDN_FILESYSPATH, &pszFilePath ) ) )
							{
								const int Size = WideCharToMultiByte( CP_UTF8, 0, pszFilePath, -1, nullptr, 0, nullptr, nullptr );
								Result.resize( Size - 1 );
								WideCharToMultiByte( CP_UTF8, 0, pszFilePath, -1, Result.data(), Size, nullptr, nullptr );

								CoTaskMemFree( pszFilePath );
							}

							pItem->Release();
						}
					}

					pFileOpen->Release();
				}

				CoUninitialize();
			}

			return Result;
		}
	}


	void RefreshProcesses()
	{
		std::vector<Mapper::ProcessEntry> NewProcesses = {};
		NewProcesses.reserve( 256 );

		EnableDebugPrivilege();

		const HANDLE Snapshot = CreateToolhelp32Snapshot( TH32CS_SNAPPROCESS, 0 );

		if ( Snapshot != INVALID_HANDLE_VALUE )
		{
			PROCESSENTRY32W Entry{};
			Entry.dwSize = sizeof( Entry );

			if ( Process32FirstW( Snapshot, &Entry ) )
			{
				do
				{
					Mapper::ProcessEntry NewEntry{};
					NewEntry.PID  = Entry.th32ProcessID;
					NewEntry.Arch = "SVC"; // ? I'm unsure this is the issue with no matching arch

					const int Size = WideCharToMultiByte( CP_UTF8, 0, Entry.szExeFile, -1, nullptr, 0, nullptr, nullptr );

					if ( Size > 0 )
					{
						NewEntry.Name.resize( Size - 1 );
						WideCharToMultiByte( CP_UTF8, 0, Entry.szExeFile, -1, NewEntry.Name.data(), Size, nullptr, nullptr );
					}

					const HANDLE ProcessHandle = OpenProcess( PROCESS_QUERY_LIMITED_INFORMATION, FALSE, Entry.th32ProcessID );

					if ( ProcessHandle )
					{
						USHORT ProcessMachine = 0, NativeMachine = 0;

						if ( IsWow64Process2( ProcessHandle, &ProcessMachine, &NativeMachine ) )
						{
							if ( ProcessMachine == IMAGE_FILE_MACHINE_UNKNOWN ) NewEntry.Arch = ( NativeMachine == IMAGE_FILE_MACHINE_AMD64 || NativeMachine == IMAGE_FILE_MACHINE_ARM64 ) ? "x64" : "x86";
							else NewEntry.Arch                                                = "x86";
						}

						CloseHandle( ProcessHandle );
					}

					NewProcesses.push_back( std::move( NewEntry ) );
				} while ( Process32NextW( Snapshot, &Entry ) );
			}

			CloseHandle( Snapshot );
		}

		std::ranges::sort( NewProcesses, {}, &Mapper::ProcessEntry::Name );

		NewProcesses.shrink_to_fit();
		Mapper::GetState()->Processes.swap( NewProcesses );
	}

	void Execute()
	{
		const ImGuiViewport* ViewPort = ImGui::GetMainViewport();
		ImGui::SetNextWindowPos( ViewPort->WorkPos );
		ImGui::SetNextWindowSize( ViewPort->WorkSize );
		ImGui::SetNextWindowViewport( ViewPort->ID );

		constexpr ImGuiWindowFlags Flags = ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoCollapse |
		                                   ImGuiWindowFlags_NoResize | ImGuiWindowFlags_NoMove |
		                                   ImGuiWindowFlags_NoBringToFrontOnFocus | ImGuiWindowFlags_NoNavFocus |
		                                   ImGuiWindowFlags_NoDocking;

		auto* State = Mapper::GetState();

		if ( State->Drain( LogLines, CurrentStep ) ) ScrollLog = true;

		ImGui::PushStyleVar( ImGuiStyleVar_WindowPadding, { 0.f, 0.f } );
		ImGui::Begin( "##host", nullptr, Flags );
		ImGui::PopStyleVar();

		const ImGuiID DockID = ImGui::GetID( "MainDock" );

		if ( !ImGui::DockBuilderGetNode( DockID ) ) BuildDefaultLayout( DockID );

		ImGui::DockSpace( DockID, { 0.f, 0.f }, ImGuiDockNodeFlags_PassthruCentralNode );
		ImGui::End();

		ImGui::Begin( "Process", nullptr, ImGuiWindowFlags_NoCollapse );

		{
			ImGui::SetNextItemWidth( -1.f );
			ImGui::InputTextWithHint( "##filter", "Filter...", State->ProcessFilter, sizeof( State->ProcessFilter ) );
			ImGui::Spacing();

			const float ListHead = ImGui::GetContentRegionAvail().y - 36.f;

			if ( ImGui::BeginChild( "##proclist", { 0.f, ListHead }, true ) )
			{
				for ( int i = 0; std::cmp_less( i, State->Processes.size() ); ++i )
				{
					auto& [ PID, Name, Arch ] = State->Processes[ i ];

					if ( State->ProcessFilter[ 0 ] != '\0' && Name.find( State->ProcessFilter ) == std::string::npos ) continue;

					auto Label = std::format( "{:<28}  [{}]  PID {}", Name, Arch, PID );

					const bool Selected = std::cmp_equal( State->SelectedProcess, i );

					if ( ImGui::Selectable( Label.c_str(), Selected, ImGuiSelectableFlags_SpanAllColumns ) ) State->SelectedProcess = i;
				}
			}

			ImGui::EndChild();
			ImGui::Spacing();

			if ( ImGui::Button( "Refresh", { -1.f, 0.f } ) ) RefreshProcesses();
		}

		ImGui::End();

		ImGui::Begin( "Mapper", nullptr, ImGuiWindowFlags_NoCollapse );

		{
			ImGui::SeparatorText( "DLL" );
			ImGui::SetNextItemWidth( ImGui::GetContentRegionAvail().x - 80.f );
			ImGui::InputTextWithHint( "##dllpath", R"(C:\PathTo\Payload.dll)", State->PathToDLL, sizeof( State->PathToDLL ) );
			ImGui::SameLine();

			if ( ImGui::Button( "Browse", { 72.f, 0.f } ) )
			{
				std::string Path = OpenFileDialog();

				if ( !Path.empty() )
				{
					strncpy_s( State->PathToDLL, Path.c_str(), sizeof( State->PathToDLL ) - 1 );
					State->LogDebug( "Selected file at {}", Path );
				}
			}

			ImGui::Spacing();

			ImGui::SeparatorText( "Target" );
			if ( State->SelectedProcess >= 0 )
			{
				auto& [ PID, Name, Arch ] = State->Processes[ State->SelectedProcess ];
				ImGui::Text( "%-12s", "Process:" );
				ImGui::SameLine( 100.f );
				ImGui::TextColored( { 0.831f, 0.396f, 0.310f, 1.f }, "%s  (PID %u, %s)", Name.c_str(), PID, Arch.c_str() );
			}
			else
			{
				ImGui::TextDisabled( "No process selected" );
			}

			ImGui::Spacing();

			ImGui::SeparatorText( "Options" );
			ImGui::Checkbox( "Bypass DLL Integrity Check", &State->BypassIntegrity );
			ImGui::SameLine( 400.f );
			ImGui::Checkbox( "Erase PE headers", &State->EraseHeaders );

			ImGui::Checkbox( "Run TLS callbacks", &State->RunTLS );
			ImGui::SameLine( 400.f );
			ImGui::Checkbox( "Register exception table", &State->RegisterExceptions );

			constexpr std::array<const char*, 2> HandleMethods = { "OpenProcess", "Handle Hijack" };

			ImGui::Combo( "Process Access Method", &State->HandleMethod, HandleMethods.data(), HandleMethods.size(), 2 );

			ImGui::Spacing();

			ImGui::SeparatorText( "Control flow hijacking method" );
			{
				const bool Changed = ImGui::Combo( "Category", reinterpret_cast<int*>( &State->HijackCategory ), Mapper::Categories.data(), Mapper::Categories.size(), 4 );

				if ( Changed )
				{
					State->HijackMethod = 0;

					using MethodPtr     = std::unique_ptr<ControlFlow::Method>;
					using HijackFactory = MethodPtr(*)();

					constexpr std::array<HijackFactory, 7> HijackFactories =
					{
						[]() -> MethodPtr { return std::make_unique<ControlFlow::ThreadCreation>(); },
						[]() -> MethodPtr { return std::make_unique<ControlFlow::APCInjection>(); },
						[]() -> MethodPtr { return std::make_unique<ControlFlow::ThreadHijack>(); },
						[]() -> MethodPtr { return std::make_unique<ControlFlow::WindowsHooks>(); },
						[]() -> MethodPtr { return std::make_unique<ControlFlow::ThreadPool>(); },
						[]() -> MethodPtr { return std::make_unique<ControlFlow::FiberBased>(); },
						[]() -> MethodPtr { return std::make_unique<ControlFlow::CallbackHijack>(); },
					};

					ControlFlow::CurrentMethod = HijackFactories[ std::to_underlying( State->HijackCategory ) ]();
				}
			}

			const bool HasSubMethods = ControlFlow::CurrentMethod->HasSubMethods();

			if ( !HasSubMethods ) ImGui::BeginDisabled();

			const std::span<const char* const> Labels = ControlFlow::CurrentMethod->GetSubMethodsLabels();
			ImGui::Combo( "Method", &State->HijackMethod, Labels.data(), static_cast<int>( Labels.size() ), 4 );

			if ( !HasSubMethods ) ImGui::EndDisabled();

			ImGui::Spacing();

			const bool CanMap = State->SelectedProcess >= 0 && State->PathToDLL[ 0 ] != '\0' && !State->Mapping;

			if ( !CanMap ) ImGui::BeginDisabled();

			if ( ImGui::Button( "Map", { -1.f, 34.f } ) )
			{
				std::thread Worker( Mapper::Execute );
				Worker.detach();
			}

			if ( !CanMap ) ImGui::EndDisabled();
		}

		ImGui::End();

		ImGui::Begin( "Log", nullptr, ImGuiWindowFlags_NoCollapse );
		{
			if ( ImGui::Button( "Clear", { 60.f, 0.f } ) ) LogLines.clear();

			ImGui::Separator();

			if ( ImGui::BeginChild( "##log", { 0.f, 0.f }, ImGuiChildFlags_AlwaysUseWindowPadding, ImGuiWindowFlags_HorizontalScrollbar ) )
			{
				ImGui::PushStyleVar( ImGuiStyleVar_ItemSpacing, { ImGui::GetStyle().ItemSpacing.x, 2.f } );

				for ( auto& [ Message, Severity ] : LogLines )
				{
					ImGui::PushStyleColor( ImGuiCol_Text, GetSeverityColor( Severity ) );
					ImGui::TextUnformatted( Message.c_str() );
					ImGui::PopStyleColor();
				}

				ImGui::PopStyleVar();

				if ( ScrollLog )
				{
					ImGui::SetScrollHereY( 1.f );
					ScrollLog = false;
				}
			}

			ImGui::EndChild();
		}

		ImGui::End();
	}
}
