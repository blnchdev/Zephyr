#pragma once
#include <array>
#include <cstdint>
#include <format>
#include <memory>
#include <mutex>
#include <span>
#include <Windows.h>

#include "imgui.h"
#include "Components/GUI/GUI.h"

namespace Components::Mapper
{
	enum class HijackMethod : uint32_t
	{
		ThreadCreation,
		APCInjection,
		ThreadHijack,
		WinHook,
		ThreadPool,
		FiberBased,
		CallbackHijack,

		SIZE
	};

	constexpr std::array<const char*, std::to_underlying( HijackMethod::SIZE )> Categories =
	{
		"Thread Creation",
		"APC Injection",
		"Thread Hijack",
		"Windows Hooks",
		"Thread Pool",
		"Fiber Based",
		"Callback Hijack"
	};

	enum class LogSeverity : uint8_t
	{
		Debug,
		Info,
		Warning,
		Error,
		Success
	};

	struct ProcessEntry
	{
		uint32_t    PID;
		std::string Name;
		std::string Arch;
	};

	struct LogEntry
	{
		std::string Message;
		LogSeverity Severity = LogSeverity::Info;
	};

	inline constexpr std::array<ImVec4, 5> kSeverityColors =
	{
		{
			{ 0.55f, 0.55f, 0.55f, 1.f },
			{ 0.85f, 0.85f, 0.85f, 1.f },
			{ 0.95f, 0.75f, 0.15f, 1.f },
			{ 0.90f, 0.25f, 0.25f, 1.f },
			{ 0.25f, 0.85f, 0.35f, 1.f },
		}
	};

	constexpr std::string_view GetSeverityPrefix( const LogSeverity Severity )
	{
		switch ( Severity )
		{
		case LogSeverity::Success:
			return "[+] ";
		case LogSeverity::Error:
			return "[-] ";
		case LogSeverity::Warning:
			return "[!] ";
		case LogSeverity::Debug:
			return "[~] ";
		case LogSeverity::Info:
			return "[*] ";
		default:
			return "";
		}
	}

	constexpr const ImVec4& GetSeverityColor( const LogSeverity Severity )
	{
		return kSeverityColors[ std::to_underlying( Severity ) ];
	}

	struct State
	{
		std::vector<ProcessEntry> Processes = {};

		int64_t SelectedProcess     = -1;
		char    ProcessFilter[ 64 ] = {};

		char PathToDLL[ 512 ] = {};

		bool BypassIntegrity    = false; // Bypass magic check
		bool EraseHeaders       = true;
		bool RunTLS             = true;
		bool RegisterExceptions = true;

		HijackMethod HijackCategory = HijackMethod::ThreadCreation;
		int          HijackMethod   = 0;
		int          HandleMethod   = 0;

		std::atomic<bool> Mapping = false;

		template <typename... Args>
		void Log( const LogSeverity Severity, std::format_string<Args...> Format, Args&&... Values )
		{
			std::string Message{ GetSeverityPrefix( Severity ) };
			Message += std::format( Format, std::forward<Args>( Values )... );

			Push( Severity, std::move( Message ) );
		}

		template <typename... Args>
		void Log( std::format_string<Args...> Format, Args&&... Values )
		{
			Log( LogSeverity::Info, Format, std::forward<Args>( Values )... );
		}

		template <typename... Args>
		void LogWarning( std::format_string<Args...> Format, Args&&... Values )
		{
			Log( LogSeverity::Warning, Format, std::forward<Args>( Values )... );
		}

		template <typename... Args>
		void LogError( std::format_string<Args...> Format, Args&&... Values )
		{
			Log( LogSeverity::Error, Format, std::forward<Args>( Values )... );
		}

		template <typename... Args>
		void LogSuccess( std::format_string<Args...> Format, Args&&... Values )
		{
			Log( LogSeverity::Success, Format, std::forward<Args>( Values )... );
		}

		template <typename... Args>
		void LogDebug( std::format_string<Args...> Format, Args&&... Values )
		{
			Log( LogSeverity::Debug, Format, std::forward<Args>( Values )... );
		}

		void SetCurrentStep( std::string Step )
		{
			std::scoped_lock Lock( Mutex );
			StepPending = std::move( Step );
			StepDirty   = true;
		}

		bool Drain( std::vector<LogEntry>& Out, std::string& StepOut )
		{
			std::scoped_lock Lock( Mutex );

			bool Changed = false;

			if ( !Pending.empty() )
			{
				Out.insert( Out.end(), std::make_move_iterator( Pending.begin() ), std::make_move_iterator( Pending.end() ) );
				Pending.clear();
				Changed = true;
			}

			if ( StepDirty )
			{
				StepOut   = std::move( StepPending );
				StepDirty = false;
				Changed   = true;
			}

			return Changed;
		}

	private:
		void Push( LogSeverity Severity, std::string Message )
		{
			std::scoped_lock Lock( Mutex );
			Pending.emplace_back( std::move( Message ), Severity );
		}

		std::mutex            Mutex;
		std::vector<LogEntry> Pending;
		std::string           StepPending;
		bool                  StepDirty = false;
	};

	State*   GetState();
	NTSTATUS Execute();
}
