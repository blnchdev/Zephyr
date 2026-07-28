#pragma once
#include <array>
#include <cstdint>
#include <span>
#include <vector>

#include "Components/Control Flow/ControlFlow.h"

namespace Components::ControlFlow
{
	class ThreadHijack : public Method
	{
	public:
		size_t GetMaxSubMethods() override { return 0; }

		std::span<const char* const> GetSubMethodsLabels() override
		{
			static constexpr std::array Labels =
			{
				"NONE"
			};

			return Labels;
		}

		bool HasSubMethods() override { return false; }
	};
}
