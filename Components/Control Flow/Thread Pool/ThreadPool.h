#pragma once
#include <array>
#include <cstdint>
#include <span>
#include <vector>

#include "Components/Control Flow/ControlFlow.h"

namespace Components::ControlFlow
{
	class ThreadPool : public Method
	{
	public:
		size_t GetMaxSubMethods() override { return 4; }

		std::span<const char* const> GetSubMethodsLabels() override
		{
			static constexpr std::array Labels =
			{
				"RtlQueueWorkItem", "TpAllocWork + TpPostWork", "CreateThreadpoolWork + SubmitThreadpoolWork", "CreateThreadpoolTimer + CreateThreadpoolWait"
			};

			return Labels;
		}

		bool HasSubMethods() override { return true; }
	};
}
