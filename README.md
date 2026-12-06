# Launcher

原生 C++17 / Win32 版本位于 `cpp/`，无需 .NET、Qt 或其他第三方运行库。

安装 Visual Studio 2022（勾选“使用 C++ 的桌面开发”和 CMake 工具），在项目目录执行：

```powershell
powershell -ExecutionPolicy Bypass -File .\build-cpp.ps1
```

脚本会编译并运行测试，生成 `out/cpp-x64/Release/LauncherCpp.exe`。也可以在 Visual Studio 中使用“打开文件夹”打开本项目的 CMake 工程。

32 位构建：

```powershell
powershell -ExecutionPolicy Bypass -File .\build-cpp.ps1 -Architecture Win32
```

64 位版本可访问 32 位及 64 位目标；32 位版本仅用于 32 位目标。Release 使用静态 MSVC 运行库，可单独分发 EXE。

使用步骤：

1. 打开微信，点击“打开微信后点我”，向目标地址写入 `0xF254200C`。
2. 登录后，点击“登录微信后点我”，将该地址设置为原代码中的 `0x63090217`。
3. 每次写入都会读回验证；结果显示在窗口底部，失败会显示具体错误。

进程名、模块名、RVA 和两个版本值集中在 [cpp/Config.h](cpp/Config.h)。默认沿用 C# 版本的 `WeChat.exe` / `WeChatWin.dll` / `0x03020E1C`。这些值与具体微信版本相关，其他版本需先核对配置；第二个按钮写入的是配置值，不是自动备份的原值。多个同名进程存在时，沿用原逻辑选择枚举到的第一个。目标进程以管理员运行时，本程序也需相应权限。

对应实现：

| 文件 | 功能 |
| --- | --- |
| `cpp/Main.cpp` | 中文双按钮界面、键盘 Tab 导航、DPI 缩放、状态及错误提示 |
| `cpp/Memory.h/.cpp` | 进程/模块查找、内存读写、写后验证、分页保护恢复、可停止的冻结线程 |
| `cpp/Scanner.h/.cpp` | 十六进制模式及 `??` 通配符扫描、连续或空格分隔格式、Int32 扫描 |
| `cpp/tests/MemoryTests.cpp` | 独立子进程中的读写、保护恢复、跨块/跨页扫描、不可访问页跳过、冻结及输入校验测试 |

扫描使用完整指针宽度，保留块尾以处理跨块匹配；内存写入会恢复每段原有保护；资源及线程由 RAII 管理。诊断信息通过 `OutputDebugStringW` 输出，可在 Visual Studio 调试输出中查看。

也可以手动构建：

```powershell
cmake -S . -B out/cpp-x64 -G "Visual Studio 17 2022" -A x64
cmake --build out/cpp-x64 --config Release --parallel
ctest --test-dir out/cpp-x64 -C Release --output-on-failure
```

GitHub Actions 同时构建、测试并打包 x64 / Win32 C++ 版本；原 C# 工程仍可通过 `Launcher.sln` 构建。
