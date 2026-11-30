# artex-mcp installer for Windows (PowerShell 5.1+).
#
#   irm https://raw.githubusercontent.com/e508ea3d/artex-mcp/main/install.ps1 | iex
#
# Environment:
#   ARTEX_MCP_VERSION      release tag to install, e.g. v0.1.0 (default: latest)
#   ARTEX_MCP_INSTALL_DIR  where to put the binary (default: %LOCALAPPDATA%\Programs\artex-mcp)
#
# Downloads the release archive for this CPU from GitHub Releases, verifies it
# against the release's checksums.txt, and installs artex-mcp.exe.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$repo = 'e508ea3d/artex-mcp'
$base = if ($env:ARTEX_MCP_RELEASE_URL) { $env:ARTEX_MCP_RELEASE_URL } else { "https://github.com/$repo/releases" }
$installDir = if ($env:ARTEX_MCP_INSTALL_DIR) { $env:ARTEX_MCP_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'Programs\artex-mcp' }

$arch = switch ($env:PROCESSOR_ARCHITECTURE) {
  'AMD64' { 'amd64' }
  'ARM64' { 'arm64' }
  default { throw "unsupported CPU $($env:PROCESSOR_ARCHITECTURE); build from source instead" }
}

$tag = $env:ARTEX_MCP_VERSION
if (-not $tag) {
  $release = Invoke-RestMethod -UseBasicParsing "https://api.github.com/repos/$repo/releases/latest"
  $tag = $release.tag_name
  if (-not $tag) { throw "no release found for $repo" }
}
$version = $tag.TrimStart('v')
$archive = "artex-mcp_${version}_windows_${arch}.zip"

$tmp = Join-Path ([IO.Path]::GetTempPath()) ("artex-mcp-" + [Guid]::NewGuid())
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
  Write-Host "Downloading artex-mcp $tag for windows/$arch..."
  Invoke-WebRequest -UseBasicParsing "$base/download/$tag/$archive" -OutFile (Join-Path $tmp $archive)
  Invoke-WebRequest -UseBasicParsing "$base/download/$tag/checksums.txt" -OutFile (Join-Path $tmp 'checksums.txt')

  $line = Get-Content (Join-Path $tmp 'checksums.txt') | Where-Object { ($_ -split '\s+')[1] -eq $archive }
  if (-not $line) { throw "$archive is not listed in checksums.txt" }
  $expected = ($line -split '\s+')[0]
  $actual = (Get-FileHash -Algorithm SHA256 (Join-Path $tmp $archive)).Hash
  if ($expected -ne $actual.ToLower()) { throw "checksum mismatch for $archive" }

  Expand-Archive -Path (Join-Path $tmp $archive) -DestinationPath (Join-Path $tmp 'x') -Force
  New-Item -ItemType Directory -Force -Path $installDir | Out-Null
  $bin = Join-Path $installDir 'artex-mcp.exe'
  Copy-Item -Force (Join-Path $tmp 'x\artex-mcp.exe') $bin
} finally {
  Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}

Write-Host "Installed $(& $bin version) to $bin"
Write-Host ""
Write-Host "Next:"
Write-Host "  1. Verify:   `$env:ARTEX_PASSWORD='...'; & '$bin' check"
Write-Host "  2. Connect your AI client using the absolute path: $bin"
Write-Host "     (in JSON configs write it with double backslashes)"
Write-Host "     See https://github.com/$repo#connect-your-ai-client"
