#include "Config.h"
#include "Memory.h"
#include <commctrl.h>
#include <iomanip>
#include <sstream>

namespace {
constexpr wchar_t WindowClass[] = L"LauncherCppWindow";
constexpr int BeforeLogin = 1001, AfterLogin = 1002;
HWND statusLabel = nullptr;
HWND beforeButton = nullptr, afterButton = nullptr;
HFONT font = nullptr;
int dpi = 96;
int Scale(int value) { return MulDiv(value, dpi, 96); }

void ApplyVersion(HWND window, std::uint32_t value) {
    EnableWindow(beforeButton, FALSE);
    EnableWindow(afterButton, FALSE);
    SetWindowTextW(statusLabel, L"正在修改并验证…");
    SetCursor(LoadCursorW(nullptr, IDC_WAIT));
    try {
        const auto result = launcher::SetVersion(value);
        std::wostringstream log;
        log << L"PID " << result.pid << L", module=0x" << std::hex << result.moduleBase
            << L", address=0x" << result.address << L", old=0x" << result.previousValue
            << L", new=0x" << result.value << L"\n";
        OutputDebugStringW(log.str().c_str());
        SetWindowTextW(statusLabel, value == launcher::config::LoginVersion ?
            L"修改并验证完成，请登录微信。" : L"原版本值已恢复并验证。" );
    } catch (const std::exception& error) {
        const auto message = launcher::ToWide(error.what());
        OutputDebugStringW((message + L"\n").c_str());
        SetWindowTextW(statusLabel, L"操作失败，请查看错误提示后重试。");
        MessageBoxW(window, message.c_str(), L"修改失败", MB_OK | MB_ICONERROR);
    }
    SetCursor(LoadCursorW(nullptr, IDC_ARROW));
    EnableWindow(beforeButton, TRUE);
    EnableWindow(afterButton, TRUE);
}

LRESULT CALLBACK WindowProc(HWND window, UINT message, WPARAM wParam, LPARAM lParam) {
    switch (message) {
    case WM_CREATE: {
        const auto instance = reinterpret_cast<LPCREATESTRUCTW>(lParam)->hInstance;
        font = CreateFontW(-Scale(14), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
            DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
            DEFAULT_PITCH | FF_DONTCARE, L"Microsoft YaHei UI");
        beforeButton = CreateWindowExW(0, L"BUTTON", L"打开微信后点我", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
            Scale(10), Scale(10), Scale(154), Scale(140), window, reinterpret_cast<HMENU>(static_cast<INT_PTR>(BeforeLogin)), instance, nullptr);
        afterButton = CreateWindowExW(0, L"BUTTON", L"登录微信后点我", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
            Scale(176), Scale(10), Scale(154), Scale(140), window, reinterpret_cast<HMENU>(static_cast<INT_PTR>(AfterLogin)), instance, nullptr);
        statusLabel = CreateWindowExW(0, L"STATIC", L"请先打开微信，再点击左侧按钮。", WS_CHILD | WS_VISIBLE | SS_LEFT,
            Scale(10), Scale(163), Scale(320), Scale(44), window, nullptr, instance, nullptr);
        if (!beforeButton || !afterButton || !statusLabel) return -1;
        for (HWND control : {beforeButton, afterButton, statusLabel})
            SendMessageW(control, WM_SETFONT, reinterpret_cast<WPARAM>(font ? font : GetStockObject(DEFAULT_GUI_FONT)), TRUE);
        return 0;
    }
    case WM_COMMAND:
        if (HIWORD(wParam) == BN_CLICKED) {
            if (LOWORD(wParam) == BeforeLogin) ApplyVersion(window, launcher::config::LoginVersion);
            if (LOWORD(wParam) == AfterLogin) ApplyVersion(window, launcher::config::OriginalVersion);
        }
        return 0;
    case WM_DESTROY:
        if (font) DeleteObject(font);
        PostQuitMessage(0);
        return 0;
    default: return DefWindowProcW(window, message, wParam, lParam);
    }
}
}

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR, int show) {
    SetProcessDPIAware();
    const HDC screen = GetDC(nullptr);
    if (screen) { dpi = GetDeviceCaps(screen, LOGPIXELSX); ReleaseDC(nullptr, screen); }
    INITCOMMONCONTROLSEX controls{sizeof(controls), ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&controls);
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = WindowProc;
    wc.hInstance = instance;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hIcon = LoadIconW(instance, MAKEINTRESOURCEW(101));
    wc.hIconSm = wc.hIcon;
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
    wc.lpszClassName = WindowClass;
    if (!RegisterClassExW(&wc)) return 1;
    const DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
    RECT bounds{0, 0, Scale(340), Scale(211)};
    AdjustWindowRectEx(&bounds, style, FALSE, 0);
    const HWND window = CreateWindowExW(0, WindowClass, L"仅供学习与交流", style,
        CW_USEDEFAULT, CW_USEDEFAULT, bounds.right - bounds.left, bounds.bottom - bounds.top,
        nullptr, nullptr, instance, nullptr);
    if (!window) return 1;
    ShowWindow(window, show);
    UpdateWindow(window);
    MSG message{};
    int result = 0;
    while ((result = static_cast<int>(GetMessageW(&message, nullptr, 0, 0))) > 0) {
        if (!IsDialogMessageW(window, &message)) {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }
    return result == -1 ? 1 : static_cast<int>(message.wParam);
}
