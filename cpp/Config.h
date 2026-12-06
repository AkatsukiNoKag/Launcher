#pragma once
#include <cstdint>

namespace launcher::config {
inline constexpr wchar_t ProcessName[] = L"WeChat.exe";
inline constexpr wchar_t ModuleName[] = L"WeChatWin.dll";
inline constexpr std::uint32_t TargetOffset = 0x03020E1C;
inline constexpr std::uint32_t LoginVersion = 0xF254200C;
inline constexpr std::uint32_t OriginalVersion = 0x63090217;
}
