#pragma once
#include "Memory.h"
#include <limits>
#include <string>
#include <vector>

namespace launcher {
// -1 denotes a whole-byte wildcard (??); all other entries are bytes.
using Pattern = std::vector<int>;
Pattern ParsePattern(const std::string& text);
std::vector<std::uintptr_t> ScanProcess(DWORD pid, const std::string& pattern,
    std::uintptr_t start = 0,
    std::uintptr_t end = std::numeric_limits<std::uintptr_t>::max(),
    std::size_t blockSize = 1024 * 1024);
std::vector<std::uintptr_t> ScanByProcessName(const std::wstring& name, const std::string& pattern);
std::vector<std::uintptr_t> ScanInt32Value(DWORD pid, std::uint32_t value,
    std::uintptr_t start = 0,
    std::uintptr_t end = std::numeric_limits<std::uintptr_t>::max(),
    std::size_t blockSize = 16 * 1024 * 1024);
}
