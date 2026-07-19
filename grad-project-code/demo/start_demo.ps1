param(
    [int]$Port = 8787,
    [string]$BuildDir = "",
    [switch]$NoBrowser
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$dashboardScript = Join-Path $PSScriptRoot "dashboard\server.py"
$runtimeRoot = Join-Path $PSScriptRoot "runtime"

function Resolve-PythonLauncher {
    $pythonCandidates = @()
    try {
        $pythonCandidates = @(where.exe python 2>$null) |
            Where-Object {
                $_ -and
                ($_ -notmatch "\\WindowsApps\\")
            }
    } catch {
    }

    foreach ($candidate in $pythonCandidates) {
        try {
            & $candidate --version *> $null
            if ($LASTEXITCODE -eq 0) {
                return [pscustomobject]@{
                    FilePath = $candidate
                    PrefixArgs = @()
                }
            }
        } catch {
        }
    }

    try {
        & py -3 --version *> $null
        if ($LASTEXITCODE -eq 0) {
            return [pscustomobject]@{
                FilePath = "py"
                PrefixArgs = @("-3")
            }
        }
    } catch {
    }

    throw "A usable Python 3 launcher was not found. Install Python 3 or enable the 'py -3' launcher."
}

function Read-LogTail([string]$Path, [int]$MaxLines = 20) {
    if (-not (Test-Path $Path)) {
        return ""
    }
    try {
        return ((Get-Content $Path -Tail $MaxLines) -join [Environment]::NewLine).Trim()
    } catch {
        return ""
    }
}

function Resolve-FreshestSimulatorDll([string]$BuildDir) {
    $candidates = @(
        (Join-Path $BuildDir "Debug\SimulatorDLL.dll"),
        (Join-Path $BuildDir "SimulatorDLL.dll"),
        (Join-Path $BuildDir "Release\SimulatorDLL.dll")
    )

    $existing = foreach ($candidate in $candidates) {
        if (Test-Path $candidate) {
            Get-Item $candidate
        }
    }

    if (-not $existing) {
        throw "SimulatorDLL.dll was not found. Build it first with: cmake --build build --config Debug --target SimulatorDLL or cmake --build build --config Release --target SimulatorDLL"
    }

    return $existing |
        Sort-Object -Property LastWriteTimeUtc -Descending |
        Select-Object -First 1
}

if (-not $BuildDir) {
    $BuildDir = Join-Path $repoRoot "build"
}

$simulatorDll = Resolve-FreshestSimulatorDll -BuildDir $BuildDir

$python = Resolve-PythonLauncher
New-Item -ItemType Directory -Force -Path $runtimeRoot | Out-Null

$stdoutLog = Join-Path $runtimeRoot "dashboard.stdout.log"
$stderrLog = Join-Path $runtimeRoot "dashboard.stderr.log"
Remove-Item $stdoutLog, $stderrLog -Force -ErrorAction SilentlyContinue

$priorServers = Get-CimInstance Win32_Process |
    Where-Object {
        $_.Name -match "^(python|py)" -and
        $_.CommandLine -like "*demo\\dashboard\\server.py*"
    }
foreach ($proc in $priorServers) {
    try {
        & taskkill.exe /PID $proc.ProcessId /T /F *> $null
    } catch {
    }
}
for ($attempt = 0; $attempt -lt 20; $attempt++) {
    $remainingServers = Get-CimInstance Win32_Process |
        Where-Object {
            $_.Name -match "^(python|py)" -and
            $_.CommandLine -like "*demo\\dashboard\\server.py*"
        }
    if (-not $remainingServers) {
        break
    }
    Start-Sleep -Milliseconds 250
}

$serverArgs = @(
    $python.PrefixArgs
    $dashboardScript
    "--build-dir"
    $BuildDir
    "--host"
    "127.0.0.1"
    "--port"
    $Port
)

$serverProcess = Start-Process `
    -FilePath $python.FilePath `
    -ArgumentList $serverArgs `
    -WorkingDirectory $repoRoot `
    -RedirectStandardOutput $stdoutLog `
    -RedirectStandardError $stderrLog `
    -WindowStyle Hidden `
    -PassThru

$dashboardUrl = "http://127.0.0.1:$Port/"
$ready = $false
for ($attempt = 0; $attempt -lt 40; $attempt++) {
    Start-Sleep -Milliseconds 500
    try {
        Invoke-WebRequest -UseBasicParsing -Uri $dashboardUrl -TimeoutSec 2 | Out-Null
        $ready = $true
        break
    } catch {
        if ($serverProcess.HasExited) {
            $stderrTail = Read-LogTail $stderrLog
            $stdoutTail = Read-LogTail $stdoutLog
            $details = @($stderrTail, $stdoutTail) |
                Where-Object { $_ } |
                Select-Object -First 1
            if ($details) {
                throw "Dashboard server exited before becoming ready.`n$details"
            }
            throw "Dashboard server exited before becoming ready."
        }
    }
}

if (-not $ready) {
    throw "Dashboard server did not become ready at $dashboardUrl"
}

if (-not $NoBrowser) {
    Start-Process $dashboardUrl | Out-Null
}

Write-Host "Dashboard ready: $dashboardUrl"
Write-Host "Simulator DLL: $($simulatorDll.FullName)"
Write-Host "Runtime root: $runtimeRoot"
