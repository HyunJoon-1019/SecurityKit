# 검증 스위트를 빌드하고 Release·Debug 양쪽에서 돌린다.
#
#   pwsh tests\run_tests.ps1
#   pwsh tests\run_tests.ps1 -Config Release

param(
    [ValidateSet('Both', 'Release', 'Debug')]
    [string]$Config = 'Both'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$tests = @('test_crypto', 'test_password', 'test_misc')

$configs = if ($Config -eq 'Both') { @('Release', 'Debug') } else { @($Config) }

Push-Location $root
try {
    cmake -S . -B build -G "Visual Studio 17 2022" -A x64 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "CMake 구성 실패" }

    $failed = 0

    foreach ($cfg in $configs) {
        Write-Host ""
        Write-Host "══════════════ $cfg ══════════════" -ForegroundColor Cyan

        cmake --build build --config $cfg | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "$cfg 빌드 실패" }

        $dir = Join-Path $root "Output\windows\$($cfg.ToUpper())\tests"
        foreach ($t in $tests) {
            $exe = Join-Path $dir "$t.exe"
            if (-not (Test-Path $exe)) {
                Write-Host "  [없음] $t" -ForegroundColor Red
                $failed++
                continue
            }
            & $exe
            if ($LASTEXITCODE -ne 0) { $failed++ }
        }
    }

    Write-Host ""
    if ($failed -eq 0) {
        Write-Host "전부 통과" -ForegroundColor Green
        exit 0
    }
    Write-Host "실패한 스위트: $failed" -ForegroundColor Red
    exit 1
}
finally {
    Pop-Location
}
