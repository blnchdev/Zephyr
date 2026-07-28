#pragma once
#include <array>
#include <cstdint>
#include <span>
#include <vector>

#include "Components/Control Flow/ControlFlow.h"

namespace Components::ControlFlow
{
	class CallbackHijack : public Method
	{
	public:
		size_t GetMaxSubMethods() override { return 5; }

		std::span<const char* const> GetSubMethodsLabels() override
		{
			static constexpr std::array Labels =
			{
				"FLS Callback", "TLS Callback", "LdrRegisterDllNotification", "PEB->PostProcessInitRoutine", "Exception chain"
			};

			return Labels;
		}

		bool HasSubMethods() override { return true; }
	};
}
