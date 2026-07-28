#pragma once
#include <array>
#include <cstdint>
#include <span>
#include <vector>

#include "Components/Control Flow/ControlFlow.h"

namespace Components::ControlFlow
{
	class WindowsHooks : public Method
	{
	public:
		size_t GetMaxSubMethods() override { return 2; }

		std::span<const char* const> GetSubMethodsLabels() override
		{
			static constexpr std::array Labels =
			{
				"SetWindowsHookEx", "SetWinEventHook"
			};

			return Labels;
		}

		bool HasSubMethods() override { return true; }
	};
}
