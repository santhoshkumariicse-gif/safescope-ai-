# SafeScope AI - Phase 1 Environment Verification Script (Windows PowerShell)
$env:Path = [System.Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path","User")

Write-Host "=== SafeScope AI Environment Check ===" -ForegroundColor Cyan

$checks = @(
    @{ Name = "Python 3.12"; Cmd = { python --version } },
    @{ Name = "Node.js LTS"; Cmd = { node --version } },
    @{ Name = "npm (cmd)"; Cmd = { npm.cmd --version } },
    @{ Name = "Git"; Cmd = { git --version } },
    @{ Name = "Docker (optional)"; Cmd = { docker --version } },
    @{ Name = "Semgrep (optional)"; Cmd = { semgrep --version } }
)

foreach ($c in $checks) {
    try {
        $out = & $c.Cmd 2>&1
        if ($LASTEXITCODE -eq 0 -or $out -match "\d+\.\d+") {
            Write-Host "[OK]   $($c.Name): $out" -ForegroundColor Green
        } else {
            Write-Host "[MISS] $($c.Name): $out" -ForegroundColor Yellow
        }
    } catch {
        Write-Host "[MISS] $($c.Name): Not installed or not on PATH" -ForegroundColor Yellow
    }
}

Write-Host "`nVS Code Extensions:" -ForegroundColor Cyan
code --list-extensions 2>&1
