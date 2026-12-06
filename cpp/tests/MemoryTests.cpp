#include "Memory.h"
#include "Scanner.h"
#include <algorithm>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <vector>

using namespace launcher;
namespace {
void Check(bool value, const char* message) {
    if (!value) throw std::runtime_error(message);
}
template<class F> void Rejects(F&& action, const char* message) {
    try { action(); } catch (const std::exception&) { return; }
    throw std::runtime_error(message);
}
struct Fixture { std::uintptr_t base; DWORD pageSize; };

int RunFixture(HANDLE stop) {
    SYSTEM_INFO system{};
    GetSystemInfo(&system);
    const auto page = system.dwPageSize;
    auto* memory = static_cast<unsigned char*>(VirtualAlloc(nullptr, 4 * page, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!memory) return 10;
    std::memset(memory, 0xA5, 4 * page);
    const unsigned char marker[] = {0xAB, 0xCD, 0xEF, 0x12};
    std::memcpy(memory + 31, marker, sizeof(marker));
    std::memcpy(memory + page - 2, marker, sizeof(marker));
    const std::uint32_t original = 0x63090217;
    std::memcpy(memory + 16, &original, sizeof(original));
    // These fragments must not form a match across an inaccessible page.
    std::memcpy(memory + 2 * page - 2, marker, 2);
    std::memcpy(memory + 3 * page, marker + 2, 2);
    DWORD old = 0;
    if (!VirtualProtect(memory, page, PAGE_READONLY, &old) ||
        !VirtualProtect(memory + 2 * page, page, PAGE_NOACCESS, &old)) return 11;
    const Fixture fixture{reinterpret_cast<std::uintptr_t>(memory), page};
    DWORD written = 0;
    if (!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), &fixture, sizeof(fixture), &written, nullptr) ||
        written != sizeof(fixture)) return 12;
    const auto result = WaitForSingleObject(stop, 25000);
    VirtualFree(memory, 0, MEM_RELEASE);
    return result == WAIT_OBJECT_0 ? 0 : 13;
}

class Child {
public:
    Child() {
        SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
        stop_ = Handle(CreateEventW(&sa, TRUE, FALSE, nullptr));
        if (!stop_) ThrowWindowsError("CreateEvent");
        HANDLE read = nullptr, write = nullptr;
        if (!CreatePipe(&read, &write, &sa, 0)) ThrowWindowsError("CreatePipe");
        Handle reader(read), writer(write);
        if (!SetHandleInformation(read, HANDLE_FLAG_INHERIT, 0)) ThrowWindowsError("SetHandleInformation");
        Handle nullFile(CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
            &sa, OPEN_EXISTING, 0, nullptr));
        if (!nullFile) ThrowWindowsError("CreateFile(NUL)");
        wchar_t executable[32768]{};
        if (!GetModuleFileNameW(nullptr, executable, static_cast<DWORD>(std::size(executable))))
            ThrowWindowsError("GetModuleFileName");
        auto command = std::wstring(L"\"") + executable + L"\" --fixture " +
            std::to_wstring(reinterpret_cast<std::uintptr_t>(stop_.get()));
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        startup.dwFlags = STARTF_USESTDHANDLES;
        startup.hStdInput = nullFile.get();
        startup.hStdError = nullFile.get();
        startup.hStdOutput = writer.get();
        PROCESS_INFORMATION info{};
        if (!CreateProcessW(executable, command.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW,
                nullptr, nullptr, &startup, &info)) ThrowWindowsError("CreateProcess(test fixture)");
        process_ = Handle(info.hProcess);
        Handle thread(info.hThread);
        pid = info.dwProcessId;
        writer = Handle();
        DWORD got = 0;
        if (!ReadFile(reader.get(), &fixture, sizeof(fixture), &got, nullptr) || got != sizeof(fixture)) {
            SetEvent(stop_.get());
            WaitForSingleObject(process_.get(), 3000);
            throw std::runtime_error("Fixture initialization failed");
        }
    }
    ~Child() {
        SetEvent(stop_.get());
        if (WaitForSingleObject(process_.get(), 3000) == WAIT_TIMEOUT) {
            TerminateProcess(process_.get(), 99);
            WaitForSingleObject(process_.get(), 1000);
        }
    }
    DWORD pid = 0;
    Fixture fixture{};
private:
    Handle stop_, process_;
};

DWORD Protection(HANDLE process, std::uintptr_t address) {
    MEMORY_BASIC_INFORMATION info{};
    Check(VirtualQueryEx(process, reinterpret_cast<void*>(address), &info, sizeof(info)) != 0, "query protection");
    return info.Protect;
}

void Tests() {
    Check(ParseHexInt32("f254200c") == 0xF254200C, "unsigned hex preserves high bit");
    Check(ParseHexInt32("0X63090217") == 0x63090217, "hex prefix");
    Check(ParseHexInt32("FFFFFFFF") == 0xFFFFFFFF, "maximum hex");
    for (const auto* bad : {"", "0x", "123456789", "-1", " GG", "zz", "12 3"})
        Rejects([&] { ParseHexInt32(bad); }, "bad hex accepted");
    Check(ParsePattern("48 8B ??\n45\t89") == Pattern({0x48, 0x8B, -1, 0x45, 0x89}), "spaced wildcard parse");
    Check(ParsePattern("488B??4589") == ParsePattern("48 8B ?? 45 89"), "compact pattern parse");
    for (const auto* bad : {"", "  ", "4", "?", "4?", "?4", "GG", "4 8", "0x"})
        Rejects([&] { ParsePattern(bad); }, "bad pattern accepted");
    Rejects([] { FindProcess(L"LauncherCpp_missing_test_process_583B.exe"); }, "missing process accepted");
    wchar_t path[32768]{};
    GetModuleFileNameW(nullptr, path, static_cast<DWORD>(std::size(path)));
    const auto filename = std::wstring(path).substr(std::wstring(path).find_last_of(L"\\/") + 1);
    Check(FindProcess(filename) != 0, "process enumeration");
    Check(FindModule(GetCurrentProcessId(), filename).base == reinterpret_cast<std::uintptr_t>(GetModuleHandleW(nullptr)),
        "module enumeration");
    Rejects([] { FindModule(GetCurrentProcessId(), L"missing_test_module.dll"); }, "missing module accepted");

    Child child;
    const auto base = child.fixture.base;
    const auto page = child.fixture.pageSize;
    const auto end = base + 4 * page;
    Process process(child.pid, true);
    Check(process.ReadInt32(base + 16) == 0x63090217, "remote initial read");
    const std::vector<std::uintptr_t> expected{base + 31, base + page - 2};
    Check(ScanProcess(child.pid, "AB CD EF 12", base, end, 32) == expected,
        "scan across blocks and protection regions, skip inaccessible gap, preserve full pointer");
    Check(ScanProcess(child.pid, "AB??EF12", base, end, 1) == expected, "pattern larger than block");
    Check(ScanInt32Value(child.pid, 0x12EFCDAB, base, end, 32) == expected, "integer cross-block scan");
    Check(ScanProcess(child.pid, "AB CD EF 12", base + 32, base + page + 2, 7) ==
        std::vector<std::uintptr_t>{base + page - 2}, "range clipping");
    Check(ScanProcess(child.pid, "AB CD EF 12", base + 32, base + page + 1, 7).empty(), "exclusive end boundary");
    Check(ScanProcess(child.pid, "?? ??", base + 8, base + 13, 1).size() == 4, "overlapping wildcard results");
    Rejects([&] { ScanProcess(child.pid, "AA", base, end, 0); }, "zero block accepted");
    Rejects([&] { ScanProcess(child.pid, "AA", end, base); }, "reversed range accepted");
    Rejects([&] { ScanProcess(child.pid, "AA", base, end, 65 * 1024 * 1024); }, "oversized block accepted");

    process.WriteVerifiedInt32(base + 16, 0xF254200C);
    Check(process.ReadInt32(base + 16) == 0xF254200C, "remote verified write");
    Check(Protection(process.handle(), base) == PAGE_READONLY, "restore original protection after write");
    process.WriteVerifiedInt32(base + page - 2, 0x12345678);
    Check(process.ReadInt32(base + page - 2) == 0x12345678, "write across different page protections");
    Check(Protection(process.handle(), base) == PAGE_READONLY &&
        Protection(process.handle(), base + page) == PAGE_READWRITE, "restore independent page protections");
    const std::vector<unsigned char> invalidWrite(2 * page + 1, 0);
    Rejects([&] { process.WriteBytes(base, invalidWrite.data(), invalidWrite.size()); }, "inaccessible range accepted");
    Check(Protection(process.handle(), base) == PAGE_READONLY, "restore protection on preflight failure");
    Check(process.ReadInt32(base + 16) == 0xF254200C, "preflight failure leaves memory intact");
    Process readOnly(child.pid);
    Rejects([&] { readOnly.WriteInt32(base + page + 16, 42); }, "read-only handle wrote memory");
    Rejects([&] { process.ReadInt32(base + 2 * page); }, "inaccessible read accepted");
    Rejects([&] { process.WriteBytes(base, nullptr, 4); }, "null data accepted");
    Rejects([&] { process.WriteInt32(std::numeric_limits<std::uintptr_t>::max() - 1, 42); }, "overflow accepted");
    Rejects([&] { FrozenInt32 freeze(process.handle(), base + page + 16, 42, std::chrono::milliseconds(0)); },
        "invalid freeze interval accepted");
    {
        // The freezer must keep working after the caller closes its own handle.
        Process temporary(child.pid, true);
        FrozenInt32 freeze(temporary.handle(), base + page + 16, 0xDEADBEEF, std::chrono::milliseconds(5));
        temporary = Process(GetCurrentProcessId());
        for (int attempt = 0; attempt < 200 && process.ReadInt32(base + page + 16) != 0xDEADBEEF; ++attempt) Sleep(5);
        freeze.Stop();
        freeze.RethrowError();
        Check(process.ReadInt32(base + page + 16) == 0xDEADBEEF, "freeze updates remote value");
        process.WriteInt32(base + page + 16, 42, false);
        Sleep(20);
        Check(process.ReadInt32(base + page + 16) == 42, "freeze stops completely");
    }
    {
        FrozenInt32 freeze(readOnly.handle(), base + page + 16, 42, std::chrono::milliseconds(1));
        bool reported = false;
        for (int attempt = 0; attempt < 200 && !reported; ++attempt) {
            try { freeze.RethrowError(); } catch (const std::exception&) { reported = true; }
            if (!reported) Sleep(5);
        }
        Check(reported, "freeze exposes background write errors");
    }
}
}

int wmain(int argc, wchar_t** argv) {
    if (argc == 3 && std::wstring(argv[1]) == L"--fixture")
        return RunFixture(reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(_wcstoui64(argv[2], nullptr, 10))));
    try {
        Tests();
        std::cout << "All memory, scanner, lifecycle and validation checks passed (" << sizeof(void*) * 8 << "-bit).\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "FAIL: " << error.what() << '\n';
        return 1;
    }
}
