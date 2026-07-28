#include "cstdint"
#include "Components/Control Flow/ControlFlow.h"
#include "Components/Control Flow/Thread Creation/ThreadCreation.h"
#include "Components/GUI/GUI.h"
#include "Components/Renderer/Renderer.h"

int main( const int argc, char** argv )
{
	Components::ControlFlow::CurrentMethod = std::make_unique<Components::ControlFlow::ThreadCreation>();

	if ( !Renderer::Window::Initialize() ) return 1;

	Components::GUI::RefreshProcesses();
	Renderer::Window::Execute();
}
