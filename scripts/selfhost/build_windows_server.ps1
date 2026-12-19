param(
    [string]$GoExe = 'go.exe',
    [string]$InnoCompiler = 'ISCC.exe',
    [string]$OutputDirectory = 'artifacts/windows-server',
    [ValidatePattern('^server-v\d+\.\d+\.\d+$')]
    [string]$ReleaseTag
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Invoke-Checked([string]$Program, [string[]]$Arguments) {
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$Program failed with exit code $LASTEXITCODE"
    }
}

$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
$go = (Get-Command -Name $GoExe -CommandType Application).Source
$iscc = (Get-Command -Name $InnoCompiler -CommandType Application).Source
$csc = Join-Path $env:WINDIR 'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
$output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
$stage = Join-Path ([IO.Path]::GetTempPath()) ("p2wlan-server-build-" + [Guid]::NewGuid().ToString('N'))
$env:GOOS = 'windows'
$env:GOARCH = 'amd64'
$env:CGO_ENABLED = '0'

Push-Location $repo
try {
    $changes = @(Invoke-Checked 'git' @('status', '--porcelain'))
    if ($changes.Count -ne 0) {
        throw 'Build from a clean Git checkout so the installer can be traced to its source commit.'
    }
    $sha = Invoke-Checked 'git' @('rev-parse', 'HEAD')
    if ($sha -cnotmatch '^[a-f0-9]{40}$') {
        throw 'Could not determine source commit.'
    }
    $version = "server-dev-$sha"
    if ($ReleaseTag) {
        $tagCommit = Invoke-Checked 'git' @('rev-parse', "refs/tags/${ReleaseTag}^{commit}")
        if ($tagCommit -cne $sha) {
            throw "Release tag $ReleaseTag must point to this checkout."
        }
        $version = $ReleaseTag
    }
    $flags = "-s -w -X main.buildVersion=$version -X main.buildCommit=$sha"
    New-Item -ItemType Directory -Path $stage | Out-Null
    New-Item -ItemType Directory -Force -Path $output | Out-Null

    Push-Location (Join-Path $repo 'server')
    try {
        $programs = [ordered]@{
            'p2wlan-control' = '.'
            'p2wlan-relay' = './relay'
            'p2wlan-db' = './cmd/p2wlan-db'
            'p2wlan-server-manager' = './cmd/p2wlan-server-manager'
        }
        foreach ($name in $programs.Keys) {
            Invoke-Checked $go @('build', '-trimpath', '-buildvcs=false', '-ldflags', $flags,
                '-o', (Join-Path $stage "$name.exe"), $programs[$name])
        }
        foreach ($role in @('control', 'relay')) {
            $actual = Invoke-Checked (Join-Path $stage "p2wlan-$role.exe") @('--version')
            if ($actual -cne "p2wlan-$role $version ($sha)") {
                throw "$role binary version does not match the source commit"
            }
        }
    } finally {
        Pop-Location
    }

    $frontend = Join-Path $repo 'deploy/windows-server'
    $icon = Join-Path $repo 'apps/flutter_client/windows/runner/resources/app_icon.ico'
    Invoke-Checked $csc @('/nologo', '/target:winexe', '/platform:x64', '/optimize+', '/codepage:65001',
        '/reference:System.Windows.Forms.dll,System.Drawing.dll,System.ServiceProcess.dll,System.Web.Extensions.dll',
        "/win32icon:$icon", "/out:$stage/p2wlan-server-tray.exe",
        (Join-Path $frontend 'Tray.cs'), (Join-Path $frontend 'SettingsWindow.cs'))
    @("version=$version", "commit=$sha", 'os=windows', 'arch=amd64') |
        Set-Content -LiteralPath (Join-Path $stage 'BUILD-METADATA.txt') -Encoding Ascii
    Invoke-Checked $iscc @("/DPayloadPath=$stage", "/DOutputPath=$output", "/DBuildVersion=$version",
        (Join-Path $frontend 'setup.iss'))

    $installer = Join-Path $output 'lan2wlan-server-windows-x64-setup.exe'
    $hash = (Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Output "$hash  $installer"
} finally {
    Pop-Location
    if (Test-Path -LiteralPath $stage -PathType Container) {
        $resolved = (Resolve-Path -LiteralPath $stage).Path
        if ($resolved -eq $stage -and (Split-Path $resolved -Leaf) -match '^p2wlan-server-build-[a-f0-9]{32}$') {
            Remove-Item -LiteralPath $resolved -Recurse -Force
        }
    }
}
