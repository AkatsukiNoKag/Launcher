#pragma once
#include <windows.h>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <exception>
#include <mutex>
#include <string>
#include <thread>

namespace launcher {

class Handle {
public:
    explicit Handle(HANDLE value = nullptr) noexcept : value_(value) {}
    ~Handle() { if (*this) CloseHandle(value_); }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    Handle(Handle&& other) noexcept : value_(other.value_) { other.value_ = nullptr; }
    Handle& operator=(Handle&& other) noexcept;
    HANDLE get() const noexcept { return value_; }
    explicit operator bool() const noexcept { return value_ && value_ != INVALID_HANDLE_VALUE; }
private:
    HANDLE value_;
};

std::wstring ToWide(const std::string& utf8);
[[noreturn]] void ThrowWindowsError(const char* operation, DWORD error = GetLastError());
std::uint32_t ParseHexInt32(const std::string& text);
DWORD FindProcess(const std::wstring& executable);

struct Module {
    std::uintptr_t base;
    std::size_t size;
};
Module FindModule(DWORD pid, const std::wstring& name);

class Process {
public:
    explicit Process(DWORD pid, bool editable = false);
    HANDLE handle() const noexcept { return handle_.get(); }
    std::uint32_t ReadInt32(std::uintptr_t address) const;
    void WriteBytes(std::uintptr_t address, const void* data, std::size_t size,
                    bool protectIfNeeded = true) const;
    void WriteInt32(std::uintptr_t address, std::uint32_t value,
                    bool protectIfNeeded = true) const;
    void WriteVerifiedInt32(std::uintptr_t address, std::uint32_t value) const;
private:
    Handle handle_;
};

struct PatchResult {
    DWORD pid;
    std::uintptr_t moduleBase;
    std::uintptr_t address;
    std::uint32_t previousValue;
    std::uint32_t value;
};
PatchResult SetVersion(std::uint32_t value);

// Owns a duplicated process handle. Destruction stops and joins the worker.
class FrozenInt32 {
public:
    FrozenInt32(HANDLE process, std::uintptr_t address, std::uint32_t value,
                std::chrono::milliseconds interval = std::chrono::milliseconds(100));
    ~FrozenInt32();
    FrozenInt32(const FrozenInt32&) = delete;
    FrozenInt32& operator=(const FrozenInt32&) = delete;
    void Stop();
    void RethrowError() const;
private:
    Handle process_;
    mutable std::mutex mutex_;
    std::condition_variable wake_;
    bool stopped_ = false;
    std::exception_ptr error_;
    std::thread worker_;
};
}
