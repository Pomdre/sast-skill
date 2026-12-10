# Installs the sast skill for Claude Code and opencode.
# Usage: .\install.ps1 [-Force]
#   -Force  also replace opencode agent files that already exist
param([switch]$Force)

$ErrorActionPreference = 'Stop'
$repo = $PSScriptRoot

# Skill: Claude Code and opencode both read ~/.claude/skills
$skillSource = Join-Path $repo 'skills\sast'
$skillTarget = Join-Path $HOME '.claude\skills\sast'
New-Item -ItemType Directory -Force (Split-Path $skillTarget) | Out-Null
if (Test-Path $skillTarget) { Remove-Item -Recurse -Force $skillTarget }
Copy-Item -Recurse $skillSource $skillTarget
Write-Host "Installed skill to $skillTarget"

# opencode agents, only if opencode is present
$opencodeDir = Join-Path $HOME '.config\opencode'
$hasOpencode = (Test-Path $opencodeDir) -or ($null -ne (Get-Command opencode -ErrorAction SilentlyContinue))
if ($hasOpencode) {
    $agentTarget = Join-Path $opencodeDir 'agents'
    New-Item -ItemType Directory -Force $agentTarget | Out-Null
    foreach ($file in Get-ChildItem (Join-Path $repo 'opencode\agents') -Filter '*.md') {
        $dest = Join-Path $agentTarget $file.Name
        if ((Test-Path $dest) -and -not $Force) {
            Write-Host "Kept existing $dest (use -Force to replace it)"
        } else {
            Copy-Item $file.FullName $dest -Force
            Write-Host "Installed opencode agent $dest"
        }
    }
} else {
    Write-Host 'opencode not found; skipped the opencode agents.'
}

Write-Host 'Done. Restart Claude Code or opencode to load the skill.'
