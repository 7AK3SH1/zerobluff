$ErrorActionPreference = "Stop"
$Target = Join-Path $HOME ".gemini\config\skills\zerobluff"
$RepoUrl = "https://github.com/7AK3SH1/zerobluff.git"

Write-Host "Installing ZeroBluff skill to $Target ..."
if (Test-Path $Target) {
    Remove-Item -Recurse -Force $Target
}
New-Item -ItemType Directory -Force -Path $Target | Out-Null

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("zerobluff-" + [System.Guid]::NewGuid().ToString("N"))
try {
    git clone --depth 1 $RepoUrl $TmpDir | Out-Null
    Copy-Item (Join-Path $TmpDir "SKILL.md") $Target
    Copy-Item (Join-Path $TmpDir "LICENSE") $Target
    Copy-Item (Join-Path $TmpDir "NOTICE") $Target
    Copy-Item -Recurse (Join-Path $TmpDir "scripts") (Join-Path $Target "scripts")
    Copy-Item -Recurse (Join-Path $TmpDir "references") (Join-Path $Target "references")
    Write-Host "ZeroBluff installed successfully at $Target"
    Write-Host "Verify: python `"$Target\scripts\zerobluff.py`" --version"
} finally {
    if (Test-Path $TmpDir) {
        Remove-Item -Recurse -Force $TmpDir
    }
}
