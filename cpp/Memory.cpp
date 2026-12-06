#include "Memory.h"
#include "Config.h"
#include <tlhelp32.h>
#include <algorithm>
#include <limits>
#include <stdexcept>
#include <utility>
#include <vector>

namespace launcher {
namespace {
std::string Utf8(const std::wstring& value) {
    if (value.empty()) return {};
    const int size = WideCharToMultiByte(CP_UTF8, 0, value.data(),
        static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    std::string result(size, '\0');
    WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()),
        result.data(), size, nullptr, nullptr);
    return result;
}

void ValidateRange(std::uintptr_t address, std::size_t size) {
    if (!address || !size || size > std::numeric_limits<std::uintptr_t>::max() - address)
        throw std::invalid_argument("无效的内存地址或长度。");
}

class ProtectionScope {
public:
    explicit ProtectionScope(HANDLE process) : process_(process) {}
    ~ProtectionScope() { Restore(); }
    void MakeWritable(std::uintptr_t address, std::size_t size) {
        const auto end = address + size;
        while (address < end) {
            MEMORY_BASIC_INFORMATION info{};
            if (!VirtualQueryEx(process_, reinterpret_cast<void*>(address), &info, sizeof(info)))
                ThrowWindowsError("VirtualQueryEx");
            const auto base = reinterpret_cast<std::uintptr_t>(info.BaseAddress);
            if (info.State != MEM_COMMIT || (info.Protect & (PAGE_GUARD | PAGE_NOACCESS)) ||
                info.RegionSize > std::numeric_limits<std::uintptr_t>::max() - base ||
                base + info.RegionSize <= address)
                throw std::runtime_error("目标内存不可访问。");
            const auto bytes = std::min<std::size_t>(end - address, base + info.RegionSize - address);
            const DWORD protection = info.Protect & 0xFF;
            const bool writable = protection == PAGE_READWRITE || protection == PAGE_WRITECOPY ||
                protection == PAGE_EXECUTE_READWRITE || protection == PAGE_EXECUTE_WRITECOPY;
            if (!writable) {
                const bool executable = (protection & 0xF0) != 0;
                // Allocate the record before changing protection, so allocation failure is safe.
                entries_.push_back({reinterpret_cast<void*>(address), bytes, 0});
                auto& entry = entries_.back();
                if (!VirtualProtectEx(process_, entry.address, bytes,
                        executable ? PAGE_EXECUTE_READWRITE : PAGE_READWRITE, &entry.previous)) {
                    const DWORD error = GetLastError();
                    entries_.pop_back();
                    ThrowWindowsError("VirtualProtectEx", error);
                }
            }
            address += bytes;
        }
    }
    DWORD Restore() noexcept {
        DWORD firstError = ERROR_SUCCESS;
        for (auto it = entries_.rbegin(); it != entries_.rend(); ++it) {
            DWORD ignored = 0;
            if (!VirtualProtectEx(process_, it->address, it->size, it->previous, &ignored) && !firstError)
                firstError = GetLastError();
        }
        entries_.clear();
        return firstError;
    }
private:
    struct Entry { void* address; SIZE_T size; DWORD previous; };
    HANDLE process_;
    std::vector<Entry> entries_;
};
}

Handle& Handle::operator=(Handle&& other) noexcept {
    if (this != &other) {
        if (*this) CloseHandle(value_);
        value_ = other.value_;
        other.value_ = nullptr;
    }
    return *this;
}

std::wstring ToWide(const std::string& utf8) {
    if (utf8.empty()) return {};
    const int size = MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    std::wstring result(size, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), result.data(), size);
    return result;
}

void ThrowWindowsError(const char* operation, DWORD error) {
    wchar_t message[1024]{};
    FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr,
        error, 0, message, static_cast<DWORD>(std::size(message)), nullptr);
    throw std::runtime_error(std::string(operation) + " 失败（" + std::to_string(error) + "）：" + Utf8(message));
}

std::uint32_t ParseHexInt32(const std::string& text) {
    const std::size_t start = text.size() >= 2 && text[0] == '0' &&
        (text[1] == 'x' || text[1] == 'X') ? 2 : 0;
    if (text.size() == start || text.size() - start > 8)
        throw std::invalid_argument("十六进制值必须是 1 至 8 位数字。");
    std::uint32_t value = 0;
    for (std::size_t i = start; i < text.size(); ++i) {
        const char c = text[i];
        const int digit = c >= '0' && c <= '9' ? c - '0' :
            c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
        if (digit < 0) throw std::invalid_argument("包含无效的十六进制字符。");
        value = (value << 4) | static_cast<std::uint32_t>(digit);
    }
    return value;
}

DWORD FindProcess(const std::wstring& executable) {
    Handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snapshot) ThrowWindowsError("CreateToolhelp32Snapshot(process)");
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (!Process32FirstW(snapshot.get(), &entry)) ThrowWindowsError("Process32FirstW");
    do {
        if (_wcsicmp(entry.szExeFile, executable.c_str()) == 0) return entry.th32ProcessID;
    } while (Process32NextW(snapshot.get(), &entry));
    const DWORD error = GetLastError();
    if (error != ERROR_NO_MORE_FILES) ThrowWindowsError("Process32NextW", error);
    throw std::runtime_error("进程未启动：" + Utf8(executable));
}

Module FindModule(DWORD pid, const std::wstring& name) {
    Handle snapshot;
    for (int attempt = 0; attempt < 8; ++attempt) {
        snapshot = Handle(CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid));
        if (snapshot) break;
        const DWORD error = GetLastError();
        if (error != ERROR_BAD_LENGTH || attempt == 7) ThrowWindowsError("CreateToolhelp32Snapshot(module)", error);
    }
    MODULEENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (!Module32FirstW(snapshot.get(), &entry)) ThrowWindowsError("Module32FirstW");
    do {
        if (_wcsicmp(entry.szModule, name.c_str()) == 0)
            return {reinterpret_cast<std::uintptr_t>(entry.modBaseAddr), entry.modBaseSize};
    } while (Module32NextW(snapshot.get(), &entry));
    const DWORD error = GetLastError();
    if (error != ERROR_NO_MORE_FILES) ThrowWindowsError("Module32NextW", error);
    throw std::runtime_error("未找到目标模块：" + Utf8(name));
}

Process::Process(DWORD pid, bool editable) : handle_(OpenProcess(
    PROCESS_QUERY_INFORMATION | PROCESS_VM_READ |
        (editable ? PROCESS_VM_WRITE | PROCESS_VM_OPERATION : 0), FALSE, pid)) {
    if (!handle_) ThrowWindowsError("OpenProcess（请确认目标进程权限）");
    if constexpr (sizeof(void*) == 4) {
        BOOL selfWow = FALSE, targetWow = FALSE;
        if (!IsWow64Process(GetCurrentProcess(), &selfWow) || !IsWow64Process(handle(), &targetWow))
            ThrowWindowsError("IsWow64Process");
        if (selfWow && !targetWow) throw std::runtime_error("请使用 x64 版本操作 64 位目标进程。");
    }
}

std::uint32_t Process::ReadInt32(std::uintptr_t address) const {
    ValidateRange(address, sizeof(std::uint32_t));
    std::uint32_t value = 0;
    SIZE_T read = 0;
    if (!ReadProcessMemory(handle(), reinterpret_cast<void*>(address), &value, sizeof(value), &read))
        ThrowWindowsError("ReadProcessMemory");
    if (read != sizeof(value)) ThrowWindowsError("ReadProcessMemory", ERROR_PARTIAL_COPY);
    return value;
}

void Process::WriteBytes(std::uintptr_t address, const void* data, std::size_t size, bool protectIfNeeded) const {
    ValidateRange(address, size);
    if (!data) throw std::invalid_argument("写入数据不能为空。");
    ProtectionScope protection(handle());
    if (protectIfNeeded) protection.MakeWritable(address, size);
    SIZE_T written = 0;
    const BOOL success = WriteProcessMemory(handle(), reinterpret_cast<void*>(address), data, size, &written);
    const DWORD writeError = success ? ERROR_PARTIAL_COPY : GetLastError();
    const DWORD restoreError = protection.Restore();
    if (!success || written != size) ThrowWindowsError("WriteProcessMemory", writeError);
    if (restoreError) ThrowWindowsError("写入已完成，但恢复内存保护", restoreError);
    if (!FlushInstructionCache(handle(), reinterpret_cast<void*>(address), size))
        ThrowWindowsError("写入已完成，但 FlushInstructionCache");
}

void Process::WriteInt32(std::uintptr_t address, std::uint32_t value, bool protectIfNeeded) const {
    WriteBytes(address, &value, sizeof(value), protectIfNeeded);
}

void Process::WriteVerifiedInt32(std::uintptr_t address, std::uint32_t value) const {
    ReadInt32(address); // Validate readability before writing.
    WriteInt32(address, value);
    if (ReadInt32(address) != value) throw std::runtime_error("写入值与读回值不一致。");
}

PatchResult SetVersion(std::uint32_t value) {
    const DWORD pid = FindProcess(config::ProcessName);
    Process process(pid, true);
    const auto module = FindModule(pid, config::ModuleName);
    const auto offset = static_cast<std::uintptr_t>(config::TargetOffset);
    if (module.size < sizeof(value) || offset > module.size - sizeof(value) ||
        module.base > std::numeric_limits<std::uintptr_t>::max() - offset - sizeof(value))
        throw std::runtime_error("配置的 RVA 超出模块范围，请核对微信版本和偏移。");
    const auto address = module.base + offset;
    MEMORY_BASIC_INFORMATION info{};
    if (!VirtualQueryEx(process.handle(), reinterpret_cast<void*>(address), &info, sizeof(info)))
        ThrowWindowsError("VirtualQueryEx");
    if (reinterpret_cast<std::uintptr_t>(info.AllocationBase) != module.base || info.Type != MEM_IMAGE)
        throw std::runtime_error("目标模块已发生变化，请重试。");
    const auto previous = process.ReadInt32(address);
    process.WriteVerifiedInt32(address, value);
    return {pid, module.base, address, previous, value};
}

FrozenInt32::FrozenInt32(HANDLE process, std::uintptr_t address, std::uint32_t value,
                       std::chrono::milliseconds interval) {
    ValidateRange(address, sizeof(value));
    if (interval.count() <= 0) throw std::invalid_argument("冻结间隔必须大于 0。");
    HANDLE duplicate = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), process, GetCurrentProcess(), &duplicate, 0, FALSE, DUPLICATE_SAME_ACCESS))
        ThrowWindowsError("DuplicateHandle");
    process_ = Handle(duplicate);
    worker_ = std::thread([this, address, value, interval] {
        try {
            std::unique_lock<std::mutex> lock(mutex_);
            while (!stopped_) {
                SIZE_T written = 0;
                if (!WriteProcessMemory(process_.get(), reinterpret_cast<void*>(address), &value, sizeof(value), &written))
                    ThrowWindowsError("Freeze WriteProcessMemory");
                if (written != sizeof(value)) ThrowWindowsError("Freeze WriteProcessMemory", ERROR_PARTIAL_COPY);
                wake_.wait_for(lock, interval, [this] { return stopped_; });
            }
        } catch (...) {
            std::lock_guard<std::mutex> lock(mutex_);
            error_ = std::current_exception();
        }
    });
}

FrozenInt32::~FrozenInt32() { Stop(); }
void FrozenInt32::Stop() {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        stopped_ = true;
    }
    wake_.notify_all();
    if (worker_.joinable()) worker_.join();
}
void FrozenInt32::RethrowError() const {
    std::lock_guard<std::mutex> lock(mutex_);
    if (error_) std::rethrow_exception(error_);
}
}
