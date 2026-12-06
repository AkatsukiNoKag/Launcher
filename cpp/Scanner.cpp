#include "Scanner.h"
#include <algorithm>
#include <cctype>
#include <cstring>
#include <stdexcept>

namespace launcher {
Pattern ParsePattern(const std::string& text) {
    Pattern result;
    std::size_t pos = 0;
    while (pos < text.size()) {
        if (std::isspace(static_cast<unsigned char>(text[pos]))) { ++pos; continue; }
        if (pos + 1 >= text.size() || std::isspace(static_cast<unsigned char>(text[pos + 1])))
            throw std::invalid_argument("模式中的每个字节必须有两位字符。");
        const auto token = text.substr(pos, 2);
        result.push_back(token == "??" ? -1 : static_cast<int>(ParseHexInt32(token)));
        pos += 2;
    }
    if (result.empty()) throw std::invalid_argument("扫描模式不能为空。");
    return result;
}

namespace {
bool Readable(const MEMORY_BASIC_INFORMATION& info) {
    if (info.State != MEM_COMMIT || (info.Protect & (PAGE_GUARD | PAGE_NOACCESS))) return false;
    switch (info.Protect & 0xFF) {
    case PAGE_READONLY: case PAGE_READWRITE: case PAGE_WRITECOPY:
    case PAGE_EXECUTE_READ: case PAGE_EXECUTE_READWRITE: case PAGE_EXECUTE_WRITECOPY: return true;
    default: return false;
    }
}

std::vector<std::uintptr_t> Scan(DWORD pid, const Pattern& pattern, std::uintptr_t start,
                               std::uintptr_t end, std::size_t blockSize) {
    if (!blockSize || blockSize > 64 * 1024 * 1024)
        throw std::invalid_argument("扫描块大小必须在 1 字节至 64 MiB 之间。");
    if (start >= end) throw std::invalid_argument("扫描起始地址必须小于结束地址。");
    Process process(pid);
    SYSTEM_INFO system{};
    GetNativeSystemInfo(&system);
    const auto maxAddress = reinterpret_cast<std::uintptr_t>(system.lpMaximumApplicationAddress);
    end = std::min(end, maxAddress == std::numeric_limits<std::uintptr_t>::max() ? maxAddress : maxAddress + 1);
    std::vector<std::uintptr_t> matches;
    std::vector<unsigned char> tail;
    std::vector<unsigned char> buffer(blockSize);
    std::vector<unsigned char> combined;
    bool intPattern = pattern.size() == 4 && std::all_of(pattern.begin(), pattern.end(), [](int b) { return b >= 0; });
    std::uint32_t intValue = 0;
    if (intPattern) for (unsigned i = 0; i < 4; ++i) intValue |= static_cast<std::uint32_t>(pattern[i]) << (8 * i);
    for (auto address = start; address < end;) {
        MEMORY_BASIC_INFORMATION info{};
        if (!VirtualQueryEx(process.handle(), reinterpret_cast<void*>(address), &info, sizeof(info))) {
            const auto error = GetLastError();
            if (error == ERROR_INVALID_PARAMETER) break;
            ThrowWindowsError("VirtualQueryEx(scan)", error);
        }
        const auto base = reinterpret_cast<std::uintptr_t>(info.BaseAddress);
        if (!info.RegionSize || info.RegionSize > std::numeric_limits<std::uintptr_t>::max() - base)
            break;
        const auto next = std::min<std::uintptr_t>(end, base + info.RegionSize);
        if (next <= address) break;
        if (!Readable(info)) {
            tail.clear();
            address = next;
            continue;
        }
        while (address < next) {
            const auto requested = std::min<std::size_t>(blockSize, next - address);
            SIZE_T got = 0;
            // Partial reads may contain usable bytes even when the API returns FALSE.
            ReadProcessMemory(process.handle(), reinterpret_cast<void*>(address), buffer.data(), requested, &got);
            if (!got) {
                tail.clear();
                const auto step = static_cast<std::uintptr_t>(system.dwPageSize) - address % system.dwPageSize;
                address += std::min<std::uintptr_t>(step, next - address);
                continue;
            }
            combined.assign(tail.begin(), tail.end());
            combined.insert(combined.end(), buffer.begin(), buffer.begin() + got);
            const auto origin = address - tail.size();
            if (combined.size() >= pattern.size()) {
                const auto limit = combined.size() - pattern.size();
                for (std::size_t i = 0; i <= limit; ++i) {
                    bool match = true;
                    if (intPattern) {
                        std::uint32_t current = 0;
                        std::memcpy(&current, combined.data() + i, sizeof(current));
                        match = current == intValue;
                    } else {
                        for (std::size_t j = 0; j < pattern.size(); ++j)
                            if (pattern[j] >= 0 && combined[i + j] != pattern[j]) { match = false; break; }
                    }
                    if (match) matches.push_back(origin + i);
                }
            }
            const auto keep = std::min(pattern.size() - 1, combined.size());
            tail.assign(combined.end() - keep, combined.end());
            address += got;
        }
    }
    return matches;
}
}

std::vector<std::uintptr_t> ScanProcess(DWORD pid, const std::string& pattern,
    std::uintptr_t start, std::uintptr_t end, std::size_t blockSize) {
    return Scan(pid, ParsePattern(pattern), start, end, blockSize);
}
std::vector<std::uintptr_t> ScanByProcessName(const std::wstring& name, const std::string& pattern) {
    return ScanProcess(FindProcess(name), pattern);
}
std::vector<std::uintptr_t> ScanInt32Value(DWORD pid, std::uint32_t value,
    std::uintptr_t start, std::uintptr_t end, std::size_t blockSize) {
    Pattern pattern;
    for (unsigned i = 0; i < 4; ++i) pattern.push_back((value >> (8 * i)) & 0xFF);
    return Scan(pid, pattern, start, end, blockSize);
}
}
