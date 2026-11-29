<#
.SYNOPSIS
    Cleanly removes installed junctions/copies and slash commands for security-audit-skill-all.
#>
[CmdletBinding()]
param(
    [string]$HomeDir = $env:USERPROFILE,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$Slug = "security-audit-skill-all"
$RepoRoot = [System.IO.Path]::GetFullPath((Resolve-Path $PSScriptRoot).Path).TrimEnd('\', '/')

function Test-InRepoPath([string]$Candidate) {
    $c = [System.IO.Path]::GetFullPath($Candidate).TrimEnd('\', '/')
    return ($c.Equals($RepoRoot, [System.StringComparison]::OrdinalIgnoreCase) -or $c.StartsWith($RepoRoot + [System.IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase))
}

function Assert-SafeUninstallPath([string]$Candidate) {
    $full = [System.IO.Path]::GetFullPath($Candidate).TrimEnd('\', '/')
    if (Test-InRepoPath $full) {
        throw "Refusing uninstall target inside source repository: $full"
    }
    $probe = Split-Path -Parent $full
    $root = [System.IO.Path]::GetPathRoot($full).TrimEnd('\', '/')
    while ($probe -and ($probe -ne $root)) {
        $item = Get-Item -LiteralPath $probe -Force -ErrorAction SilentlyContinue
        if ($item -and $item.Target) {
            foreach ($tgt in @($item.Target)) {
                $resolvedTgt = if ([System.IO.Path]::IsPathRooted($tgt)) { $tgt } else { Join-Path (Split-Path -Parent $probe) $tgt }
                if (Test-InRepoPath $resolvedTgt) {
                    throw "Ancestor link/junction resolves inside source repository: $probe -> $resolvedTgt"
                }
            }
        }
        $probe = Split-Path -Parent $probe
    }
}

if ([string]::IsNullOrWhiteSpace($HomeDir)) {
    throw "HomeDir must not be empty."
}
$CanonHome = [System.IO.Path]::GetFullPath($HomeDir).TrimEnd('\', '/')
$HomeRoot = [System.IO.Path]::GetPathRoot($CanonHome).TrimEnd('\', '/')
if ($CanonHome -eq $HomeRoot -or (Test-InRepoPath $CanonHome)) {
    throw "HomeDir cannot be filesystem root or reside inside source repository: $HomeDir"
}
Assert-SafeUninstallPath (Join-Path $CanonHome ".probe")

$BundlePaths = @(
    ".agents\skills\$Slug",
    ".gemini\config\plugins\$Slug",
    ".gemini\config\skills\$Slug",
    ".codex\plugins\$Slug",
    ".codex\skills\$Slug",
    ".config\opencode\skills\$Slug",
    ".config\opencode\plugins\$Slug",
    ".claude\plugins\$Slug",
    ".claude\skills\$Slug",
    ".cursor\skills\$Slug"
)

$FilePaths = @(
    ".codex\prompts\$Slug.md",
    ".config\opencode\commands\$Slug.md",
    ".config\opencode\agents\security-auditor.md",
    ".claude\commands\$Slug.md",
    ".claude\agents\security-auditor.md",
    ".cursor\commands\$Slug.md",
    ".gemini\commands\$Slug.toml"
)

foreach ($rel in $BundlePaths) {
    $full = [System.IO.Path]::GetFullPath((Join-Path $CanonHome $rel))
    Assert-SafeUninstallPath $full
    $item = Get-Item -LiteralPath $full -Force -ErrorAction SilentlyContinue
    if ($item) {
        $isReparse = ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0
        Write-Host "$(if ($DryRun) { '[DRY-RUN] ' } else { '[REMOVE] ' })$full" -ForegroundColor Yellow
        if (-not $DryRun) {
            if ($isReparse) {
                if ($item.PSIsContainer) { [System.IO.Directory]::Delete($full) } else { [System.IO.File]::Delete($full) }
            } elseif ($item.PSIsContainer) {
                Remove-Item -LiteralPath $full -Recurse -Force
            } else {
                Remove-Item -LiteralPath $full -Force
            }
        }
    }
}

foreach ($rel in $FilePaths) {
    $full = [System.IO.Path]::GetFullPath((Join-Path $CanonHome $rel))
    Assert-SafeUninstallPath $full
    $item = Get-Item -LiteralPath $full -Force -ErrorAction SilentlyContinue
    if ($item) {
        Write-Host "$(if ($DryRun) { '[DRY-RUN] ' } else { '[REMOVE] ' })$full" -ForegroundColor Yellow
        if (-not $DryRun) {
            Remove-Item -LiteralPath $full -Force
        }
    }
}

Write-Host "Uninstall complete." -ForegroundColor Green
