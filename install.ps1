<#
.SYNOPSIS
    Installs Security-Audit-Skill-All as a cross-agent plugin and /security-audit-skill-all command.
.DESCRIPTION
    Supports Google Antigravity, OpenAI Codex, OpenCode, Claude Code, Cursor, Gemini CLI,
    and the cross-agent ~/.agents/skills standard. Uses NTFS directory junctions by default
    (no Administrator privileges required) or full standalone copy with -Copy.
.EXAMPLE
    .\install.ps1
    .\install.ps1 -Target all
    .\install.ps1 -Target codex -Copy
    .\install.ps1 -DryRun
#>
[CmdletBinding()]
param(
    [ValidateSet("auto", "all", "antigravity", "codex", "opencode", "claude", "agents", "cursor", "gemini")]
    [string]$Target = "auto",
    [string]$HomeDir = $env:USERPROFILE,
    [switch]$Copy,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path $PSScriptRoot).Path
$CanonRepoRoot = [System.IO.Path]::GetFullPath($RepoRoot).TrimEnd('\', '/')
$Slug = "security-audit-skill-all"

function Test-InRepoPath([string]$Candidate) {
    $c = [System.IO.Path]::GetFullPath($Candidate).TrimEnd('\', '/')
    return ($c.Equals($CanonRepoRoot, [System.StringComparison]::OrdinalIgnoreCase) -or $c.StartsWith($CanonRepoRoot + [System.IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase))
}

function Assert-NoAncestorLinkIntoRepo([string]$ProbePath) {
    $probe = [System.IO.Path]::GetFullPath($ProbePath).TrimEnd('\', '/')
    $root = [System.IO.Path]::GetPathRoot($probe).TrimEnd('\', '/')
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
$CanonHomeDir = [System.IO.Path]::GetFullPath($HomeDir).TrimEnd('\', '/')
$HomePathRoot = [System.IO.Path]::GetPathRoot($CanonHomeDir).TrimEnd('\', '/')
if ($CanonHomeDir -eq $HomePathRoot -or (Test-InRepoPath $CanonHomeDir)) {
    throw "HomeDir cannot be filesystem root or reside inside source repository: $HomeDir"
}
Assert-NoAncestorLinkIntoRepo $CanonHomeDir

function Assert-SafeDestination([string]$DestPath) {
    if ([string]::IsNullOrWhiteSpace($DestPath)) {
        throw "Destination path must not be empty."
    }
    $canonDest = [System.IO.Path]::GetFullPath($DestPath).TrimEnd('\', '/')
    $destRoot = [System.IO.Path]::GetPathRoot($canonDest).TrimEnd('\', '/')
    if ($canonDest -eq $destRoot) {
        throw "Refusing filesystem root destination: $DestPath"
    }
    if (Test-InRepoPath $canonDest) {
        throw "Destination cannot equal or reside inside source repository: $DestPath"
    }
    $destParent = Split-Path -Parent $canonDest
    if ($destParent) { Assert-NoAncestorLinkIntoRepo $destParent }
}

function Write-Action([string]$Message) {
    if ($DryRun) {
        Write-Host "[DRY-RUN] $Message" -ForegroundColor Yellow
    } else {
        Write-Host "[INSTALL] $Message" -ForegroundColor Green
    }
}

function Ensure-ParentDir([string]$Path) {
    $parent = Split-Path -Parent $Path
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        Write-Action "Create directory: $parent"
        if (-not $DryRun) {
            New-Item -ItemType Directory -Path $parent -Force | Out-Null
        }
    }
}

function Remove-ExistingTarget([string]$DestPath) {
    Assert-SafeDestination $DestPath
    $item = Get-Item -LiteralPath $DestPath -Force -ErrorAction SilentlyContinue
    if (-not $item) { return }
    $isReparse = ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0
    if ($isReparse) {
        Write-Action "Remove existing link/junction: $DestPath"
        if (-not $DryRun) {
            if ($item.PSIsContainer) {
                [System.IO.Directory]::Delete($DestPath)
            } else {
                [System.IO.File]::Delete($DestPath)
            }
        }
    } elseif ($item.PSIsContainer) {
        Write-Action "Replace existing copied directory: $DestPath"
        if (-not $DryRun) {
            Remove-Item -LiteralPath $DestPath -Recurse -Force
        }
    } else {
        Write-Action "Replace existing file: $DestPath"
        if (-not $DryRun) {
            Remove-Item -LiteralPath $DestPath -Force
        }
    }
}

function Copy-PluginBundle([string]$Source, [string]$Dest) {
    Assert-SafeDestination $Dest
    Write-Action "Copy plugin bundle -> $Dest"
    if ($DryRun) { return }
    New-Item -ItemType Directory -Path $Dest -Force | Out-Null
    $allowEntries = @(
        "plugin.json", "index.js", "package.json", "LICENSE",
        "install.ps1", "install.sh", "uninstall.ps1", "uninstall.sh",
        "assets", "data", "docs", "validators", "scripts", "tests",
        "skills", "commands", "agents", "rules",
        ".codex-plugin", ".claude-plugin", ".agents", ".opencode", ".codex", ".gemini"
    )
    Get-ChildItem -LiteralPath $Source -Force | ForEach-Object {
        $name = $_.Name
        $isAllowedMd = (-not $_.PSIsContainer) -and $name.EndsWith(".md", [System.StringComparison]::OrdinalIgnoreCase) -and ($name -notlike "*_Security_Audit_Report_*") -and ($name -ne "architecture.md")
        if (-not $isAllowedMd -and ($allowEntries -notcontains $name)) { return }
        Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $Dest $name) -Recurse -Force
    }
    Get-ChildItem -LiteralPath $Dest -Recurse -Force -ErrorAction SilentlyContinue | Where-Object {
        $_.Name -eq "__pycache__" -or $_.Name -like "*.pyc" -or $_.Name -like ".env*" -or $_.Name -like "*_Security_Audit_Report_*" -or $_.Name -eq "artifacts" -or $_.Name -eq "scratch"
    } | ForEach-Object {
        if (Test-Path -LiteralPath $_.FullName) {
            Remove-Item -LiteralPath $_.FullName -Recurse -Force
        }
    }
}

function Install-BundleDir([string]$DestPath, [bool]$ForceCopy = $false) {
    Assert-SafeDestination $DestPath
    Ensure-ParentDir $DestPath
    Remove-ExistingTarget $DestPath
    $useCopy = ($Copy -or $ForceCopy)
    if ($useCopy) {
        Copy-PluginBundle -Source $RepoRoot -Dest $DestPath
        $installedSkill = Join-Path $DestPath "skills\$Slug\SKILL.md"
        if (-not $DryRun -and (Test-Path -LiteralPath $installedSkill)) {
            $fwd = $DestPath.Replace('\', '/')
            $rawSkill = Get-Content -LiteralPath $installedSkill -Raw -Encoding UTF8
            [System.IO.File]::WriteAllText($installedSkill, $rawSkill.Replace("{{PLUGIN_ROOT}}", $fwd), (New-Object System.Text.UTF8Encoding($false)))
        }
    } else {
        Write-Action "Link junction $DestPath -> $RepoRoot"
        if (-not $DryRun) {
            New-Item -ItemType Junction -Path $DestPath -Target $RepoRoot | Out-Null
        }
    }
}

function Install-StampedTemplate([string]$SourceTemplate, [string]$DestFile, [string]$ResolvedRoot) {
    if (-not (Test-Path -LiteralPath $SourceTemplate)) { return }
    Assert-SafeDestination $DestFile
    Ensure-ParentDir $DestFile
    $existingDest = Get-Item -LiteralPath $DestFile -Force -ErrorAction SilentlyContinue
    if ($existingDest -and (($existingDest.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) {
        if (-not $DryRun) { [System.IO.File]::Delete($DestFile) }
    }
    $forwardRoot = $ResolvedRoot.Replace('\', '/')
    Write-Action "Install command/agent file: $DestFile"
    if (-not $DryRun) {
        $content = Get-Content -LiteralPath $SourceTemplate -Raw -Encoding UTF8
        $stamped = $content.Replace("{{PLUGIN_ROOT}}", $forwardRoot)
        [System.IO.File]::WriteAllText($DestFile, $stamped, (New-Object System.Text.UTF8Encoding($false)))
    }
}

function Test-Selected([string]$Name, [string]$DetectDir) {
    if ($Target -eq "all" -or $Target -eq $Name) { return $true }
    if ($Target -eq "auto") {
        return (Test-Path -LiteralPath (Join-Path $HomeDir $DetectDir))
    }
    return $false
}

Write-Host "Security Audit Skill All Installer (Source: $RepoRoot)" -ForegroundColor Cyan
Write-Host "Target Mode: $Target | HomeDir: $HomeDir | Method: $(if ($Copy) { 'Standalone Copy' } else { 'Directory Junction' })" -ForegroundColor Cyan

$CanonicalAgentsRoot = Join-Path $HomeDir ".agents\skills\$Slug"
$TargetBundleRoots = @{
    "antigravity" = Join-Path $HomeDir ".gemini\config\plugins\$Slug"
    "codex"       = Join-Path $HomeDir ".codex\skills\$Slug"
    "opencode"    = Join-Path $HomeDir ".config\opencode\skills\$Slug"
    "claude"      = Join-Path $HomeDir ".claude\skills\$Slug"
    "cursor"      = Join-Path $HomeDir ".cursor\skills\$Slug"
    "agents"      = $CanonicalAgentsRoot
    "gemini"      = $CanonicalAgentsRoot
}
$ResolvedPluginRoot = if ($Target -eq "antigravity") {
    $TargetBundleRoots["antigravity"]
} elseif ($Copy) {
    if ($TargetBundleRoots.ContainsKey($Target)) { $TargetBundleRoots[$Target] } else { $CanonicalAgentsRoot }
} else {
    $RepoRoot
}

# 1. Cross-agent Open Standard (~/.agents/skills/security-audit-skill-all)
if ($Target -eq "auto" -or $Target -eq "all" -or $Target -eq "agents" -or ($Copy -and $Target -eq "gemini")) {
    Install-BundleDir $CanonicalAgentsRoot
}

# 2. Google Antigravity (~/.gemini/config/plugins/) — real directory copy required so plugin loader walks bundle
if (Test-Selected "antigravity" ".gemini\config") {
    Install-BundleDir (Join-Path $HomeDir ".gemini\config\plugins\$Slug") $true
}

# 3. OpenAI Codex (~/.codex/plugins/, ~/.codex/skills/, ~/.codex/prompts/)
if (Test-Selected "codex" ".codex") {
    Install-BundleDir (Join-Path $HomeDir ".codex\plugins\$Slug")
    Install-BundleDir (Join-Path $HomeDir ".codex\skills\$Slug")
    Install-StampedTemplate (Join-Path $RepoRoot ".codex\prompts\$Slug.md") (Join-Path $HomeDir ".codex\prompts\$Slug.md") $ResolvedPluginRoot
}

# 4. OpenCode (~/.config/opencode/commands/, skills/, agents/, plugins/)
if (Test-Selected "opencode" ".config\opencode") {
    Install-BundleDir (Join-Path $HomeDir ".config\opencode\skills\$Slug")
    Install-BundleDir (Join-Path $HomeDir ".config\opencode\plugins\$Slug")
    Install-StampedTemplate (Join-Path $RepoRoot ".opencode\commands\$Slug.md") (Join-Path $HomeDir ".config\opencode\commands\$Slug.md") $ResolvedPluginRoot
    Install-StampedTemplate (Join-Path $RepoRoot "agents\security-auditor.md") (Join-Path $HomeDir ".config\opencode\agents\security-auditor.md") $ResolvedPluginRoot
}

# 5. Claude Code (~/.claude/plugins/, skills/, commands/, agents/)
if (Test-Selected "claude" ".claude") {
    Install-BundleDir (Join-Path $HomeDir ".claude\plugins\$Slug")
    Install-BundleDir (Join-Path $HomeDir ".claude\skills\$Slug")
    Install-StampedTemplate (Join-Path $RepoRoot "commands\$Slug.md") (Join-Path $HomeDir ".claude\commands\$Slug.md") $ResolvedPluginRoot
    Install-StampedTemplate (Join-Path $RepoRoot "agents\security-auditor.md") (Join-Path $HomeDir ".claude\agents\security-auditor.md") $ResolvedPluginRoot
}

# 6. Cursor (~/.cursor/skills/ & ~/.cursor/commands/)
if (Test-Selected "cursor" ".cursor") {
    Install-BundleDir (Join-Path $HomeDir ".cursor\skills\$Slug")
    Install-StampedTemplate (Join-Path $RepoRoot "commands\$Slug.md") (Join-Path $HomeDir ".cursor\commands\$Slug.md") $ResolvedPluginRoot
}

# 7. Gemini CLI (~/.gemini/commands/)
if ($Target -eq "all" -or $Target -eq "gemini" -or ($Target -eq "auto" -and (Test-Path -LiteralPath (Join-Path $HomeDir ".gemini")))) {
    Install-StampedTemplate (Join-Path $RepoRoot ".gemini\commands\$Slug.toml") (Join-Path $HomeDir ".gemini\commands\$Slug.toml") $ResolvedPluginRoot
}

Write-Host "`nDone! Invoke with '/$Slug' (or '`$security-audit-skill-all' in Codex) after reloading your AI agent session." -ForegroundColor Cyan
