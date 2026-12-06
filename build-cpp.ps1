param(
    [ValidateSet('x64', 'Win32')][string]$Architecture = 'x64',
    [ValidateSet('Release', 'Debug')][string]$Configuration = 'Release'
)
$ErrorActionPreference = 'Stop'
$cmakeCommand = Get-Command cmake -ErrorAction SilentlyContinue
$generatorArgs = @()
if ($cmakeCommand) {
    $cmakePath = $cmakeCommand.Source
} else {
    $vswherePath = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (!(Test-Path -LiteralPath $vswherePath)) { throw 'Install CMake and Visual Studio with Desktop development with C++.' }
    $vsPath = & $vswherePath -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if (!$vsPath) { throw 'Visual Studio C++ tools were not found.' }
    $cmakePath = Join-Path $vsPath 'Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe'
    if (!(Test-Path -LiteralPath $cmakePath)) { throw 'Install the C++ CMake tools component in Visual Studio Installer.' }
}
# Select an installed Visual Studio generator; avoid relying on CMake's default.
$vswherePath = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (Test-Path -LiteralPath $vswherePath) {
    $vsVersion = & $vswherePath -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationVersion
    switch -Regex ($vsVersion) {
        '^18\.' { $generatorArgs = @('-G', 'Visual Studio 18 2026'); break }
        '^17\.' { $generatorArgs = @('-G', 'Visual Studio 17 2022'); break }
        '^16\.' { $generatorArgs = @('-G', 'Visual Studio 16 2019'); break }
    }
}
$buildDirectory = Join-Path $PSScriptRoot "out\cpp-$Architecture"
& $cmakePath -S $PSScriptRoot -B $buildDirectory @generatorArgs -A $Architecture -DBUILD_TESTING=ON
if ($LASTEXITCODE -ne 0) { throw 'CMake configuration failed.' }
& $cmakePath --build $buildDirectory --config $Configuration --parallel
if ($LASTEXITCODE -ne 0) { throw 'C++ build failed.' }
$ctestPath = Join-Path (Split-Path $cmakePath) 'ctest.exe'
& $ctestPath --test-dir $buildDirectory -C $Configuration --output-on-failure
if ($LASTEXITCODE -ne 0) { throw 'C++ tests failed.' }
Write-Host "Executable: $buildDirectory\$Configuration\LauncherCpp.exe"
