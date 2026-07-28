#include "Theme.h"

#include "imgui.h"
#include "Components/Renderer/Fonts/GeistMono.h"

namespace Theme
{
	void Apply()
	{
		ImGuiStyle& Style  = ImGui::GetStyle();
		ImVec4*     Colors = Style.Colors;
		ImGuiIO&    IO     = ImGui::GetIO();

		ImFontConfig Config{};
		Config.FontDataOwnedByAtlas = false;

		ImFont* Font = IO.Fonts->AddFontFromMemoryTTF( Font::GeistMono, sizeof( Font::GeistMono ), 16.0f, &Config );

		IO.FontDefault = Font;
		IO.Fonts->Build();

		Style.WindowRounding       = 0.0f;
		Style.ChildRounding        = 0.0f;
		Style.FrameRounding        = 0.0f;
		Style.PopupRounding        = 0.0f;
		Style.ScrollbarRounding    = 0.0f;
		Style.GrabRounding         = 0.0f;
		Style.TabRounding          = 0.0f;
		Style.DockingSeparatorSize = 2.0f;

		Style.WindowBorderSize = 2.0f;
		Style.ChildBorderSize  = 2.0f;
		Style.FrameBorderSize  = 1.0f;
		Style.PopupBorderSize  = 1.0f;
		Style.TabBorderSize    = 0.0f;

		Style.WindowPadding                    = { 14.0f, 12.0f };
		Style.FramePadding                     = { 8.0f, 5.0f };
		Style.ItemSpacing                      = { 10.0f, 7.0f };
		Style.ItemInnerSpacing                 = { 6.0f, 4.0f };
		Style.IndentSpacing                    = 18.0f;
		Style.ScrollbarSize                    = 10.0f;
		Style.GrabMinSize                      = 8.0f;
		Style.TabCloseButtonMinWidthUnselected = 0.0f;

		constexpr ImVec4 Background         = { 0.141f, 0.153f, 0.227f, 1.00f };
		constexpr ImVec4 Card               = { 0.118f, 0.125f, 0.188f, 1.00f };
		constexpr ImVec4 Elevated           = { 0.212f, 0.227f, 0.310f, 1.00f };
		constexpr ImVec4 Border             = { 0.212f, 0.227f, 0.310f, 1.00f };
		constexpr ImVec4 BorderHover        = { 0.357f, 0.376f, 0.471f, 1.00f };
		constexpr ImVec4 Foreground         = { 0.792f, 0.827f, 0.961f, 1.00f };
		constexpr ImVec4 Muted              = { 0.722f, 0.753f, 0.878f, 1.00f };
		constexpr ImVec4 Dim                = { 0.502f, 0.529f, 0.635f, 1.00f };
		constexpr ImVec4 Accent             = { 0.776f, 0.627f, 0.965f, 1.00f };
		constexpr ImVec4 AccentDim          = { 0.776f, 0.627f, 0.965f, 0.45f };
		constexpr ImVec4 AccentFaint        = { 0.776f, 0.627f, 0.965f, 0.08f };
		constexpr ImVec4 AccentHover        = { 0.776f, 0.627f, 0.965f, 0.70f };
		constexpr ImVec4 SelectedBackground = { 0.776f, 0.627f, 0.965f, 0.30f };
		constexpr ImVec4 Transparent        = { 0.00f, 0.00f, 0.00f, 0.00f };

		Colors[ ImGuiCol_Text ]         = Foreground;
		Colors[ ImGuiCol_TextDisabled ] = Dim;

		Colors[ ImGuiCol_WindowBg ] = Background;
		Colors[ ImGuiCol_ChildBg ]  = Card;
		Colors[ ImGuiCol_PopupBg ]  = { Elevated.x, Elevated.y, Elevated.z, 0.97f };

		Colors[ ImGuiCol_Border ]       = Border;
		Colors[ ImGuiCol_BorderShadow ] = Transparent;

		Colors[ ImGuiCol_FrameBg ]        = Background;
		Colors[ ImGuiCol_FrameBgHovered ] = AccentFaint;
		Colors[ ImGuiCol_FrameBgActive ]  = { Accent.x, Accent.y, Accent.z, 0.14f };

		Colors[ ImGuiCol_TitleBg ]          = Background;
		Colors[ ImGuiCol_TitleBgActive ]    = Elevated;
		Colors[ ImGuiCol_TitleBgCollapsed ] = Background;

		Colors[ ImGuiCol_MenuBarBg ] = Elevated;

		Colors[ ImGuiCol_ScrollbarBg ]          = Background;
		Colors[ ImGuiCol_ScrollbarGrab ]        = BorderHover;
		Colors[ ImGuiCol_ScrollbarGrabHovered ] = Muted;
		Colors[ ImGuiCol_ScrollbarGrabActive ]  = Accent;

		Colors[ ImGuiCol_CheckMark ]        = Accent;
		Colors[ ImGuiCol_SliderGrab ]       = AccentDim;
		Colors[ ImGuiCol_SliderGrabActive ] = Accent;

		Colors[ ImGuiCol_Button ]        = AccentFaint;
		Colors[ ImGuiCol_ButtonHovered ] = { Accent.x, Accent.y, Accent.z, 0.22f };
		Colors[ ImGuiCol_ButtonActive ]  = AccentDim;

		Colors[ ImGuiCol_Header ]        = AccentFaint;
		Colors[ ImGuiCol_HeaderHovered ] = { Accent.x, Accent.y, Accent.z, 0.20f };
		Colors[ ImGuiCol_HeaderActive ]  = AccentDim;

		Colors[ ImGuiCol_Separator ]        = Border;
		Colors[ ImGuiCol_SeparatorHovered ] = AccentDim;
		Colors[ ImGuiCol_SeparatorActive ]  = Accent;

		Colors[ ImGuiCol_ResizeGrip ]        = Border;
		Colors[ ImGuiCol_ResizeGripHovered ] = AccentDim;
		Colors[ ImGuiCol_ResizeGripActive ]  = Accent;

		Colors[ ImGuiCol_Tab ]                 = Background;
		Colors[ ImGuiCol_TabHovered ]          = AccentFaint;
		Colors[ ImGuiCol_TabActive ]           = Elevated;
		Colors[ ImGuiCol_TabUnfocused ]        = Card;
		Colors[ ImGuiCol_TabUnfocusedActive ]  = Background;
		Colors[ ImGuiCol_TabSelectedOverline ] = Accent;

		Colors[ ImGuiCol_DockingPreview ] = AccentDim;
		Colors[ ImGuiCol_DockingEmptyBg ] = Background;

		Colors[ ImGuiCol_PlotLines ]            = Muted;
		Colors[ ImGuiCol_PlotLinesHovered ]     = Accent;
		Colors[ ImGuiCol_PlotHistogram ]        = AccentDim;
		Colors[ ImGuiCol_PlotHistogramHovered ] = Accent;

		Colors[ ImGuiCol_TableHeaderBg ]     = Elevated;
		Colors[ ImGuiCol_TableBorderStrong ] = Border;
		Colors[ ImGuiCol_TableBorderLight ]  = BorderHover;
		Colors[ ImGuiCol_TableRowBg ]        = Transparent;
		Colors[ ImGuiCol_TableRowBgAlt ]     = { 1.00f, 1.00f, 1.00f, 0.018f };

		Colors[ ImGuiCol_TextSelectedBg ]        = SelectedBackground;
		Colors[ ImGuiCol_DragDropTarget ]        = Accent;
		Colors[ ImGuiCol_NavHighlight ]          = Accent;
		Colors[ ImGuiCol_NavWindowingHighlight ] = { 1.00f, 1.00f, 1.00f, 0.70f };
		Colors[ ImGuiCol_NavWindowingDimBg ]     = { 0.80f, 0.80f, 0.80f, 0.20f };
		Colors[ ImGuiCol_ModalWindowDimBg ]      = { 0.094f, 0.098f, 0.149f, 0.65f };
	}
}
