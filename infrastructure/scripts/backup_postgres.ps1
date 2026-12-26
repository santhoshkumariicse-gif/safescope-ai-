# SafeScope AI — Timestamped PostgreSQL Backup & Optional Restore Verification Script
param(
    [switch]$VerifyRestore
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$BackupDir = Join-Path $RepoRoot "backend\data\backups"
New-Item -ItemType Directory -Force -Path $BackupDir | Out-Null

$ts = Get-Date -Format "yyyyMMdd_HHmmss"
$outFile = Join-Path $BackupDir "safescope_pg_$ts.sql"

Push-Location $RepoRoot
try {
    docker compose exec -T postgres sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" --no-owner --no-privileges' > $outFile
    if ($LASTEXITCODE -ne 0 -or !(Test-Path $outFile) -or (Get-Item $outFile).Length -eq 0) {
        throw "PostgreSQL backup failed or produced empty file."
    }
    $size = (Get-Item $outFile).Length
    Write-Host "Backup created: $outFile ($size bytes)"

    if ($VerifyRestore) {
        $tmpDb = "safescope_restore_verify_$ts"
        docker compose exec -T postgres sh -c "createdb -U `"`$POSTGRES_USER`" $tmpDb"
        try {
            Get-Content -Raw $outFile | docker compose exec -T postgres sh -c "psql -v ON_ERROR_STOP=1 -U `"`$POSTGRES_USER`" -d $tmpDb > /dev/null"
            if ($LASTEXITCODE -ne 0) {
                throw "Restore verification failed."
            }
            $findings = docker compose exec -T postgres sh -c "psql -U `"`$POSTGRES_USER`" -d $tmpDb -t -A -c 'SELECT count(*) FROM findings;'"
            Write-Host "Restore verified cleanly. findings_count=$findings"
        } finally {
            docker compose exec -T postgres sh -c "dropdb -U `"`$POSTGRES_USER`" --if-exists $tmpDb"
        }
    }
} finally {
    Pop-Location
}
