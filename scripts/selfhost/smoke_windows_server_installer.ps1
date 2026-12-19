param(
    [Parameter(Mandatory = $true)][string]$Installer,
    [string]$OpenSSL = 'openssl.exe'
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$identity).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run the installer smoke from an elevated PowerShell session.'
}
$installer = (Resolve-Path -LiteralPath $Installer).Path
$openssl = (Get-Command -Name $OpenSSL -CommandType Application).Source
$program = Join-Path $env:ProgramW6432 'lan2wlan Server'
$data = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'lan2wlan Server'
$manager = Join-Path $program 'p2wlan-server-manager.exe'
$services = @('Lan2WlanControl', 'Lan2WlanRelay')
$uninstall = Join-Path $program 'unins000.exe'
if ((Test-Path -LiteralPath $program) -or (Test-Path -LiteralPath $data) -or
    (Get-Service -Name $services -ErrorAction SilentlyContinue)) {
    throw 'Use a Windows test host without an existing lan2wlan Server installation or data directory.'
}

function Run-Setup([string]$Exe, [string]$Log) {
    $argsForSetup = "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LOG=" + '"' + $Log + '"'
    $process = Start-Process -FilePath $Exe -ArgumentList $argsForSetup -WindowStyle Hidden -PassThru -Wait
    if ($process.ExitCode -ne 0) {
        Get-Content -LiteralPath $Log -Tail 45
        throw "Setup process failed with exit code $($process.ExitCode)"
    }
}

function Invoke-Manager([string]$Command, [object]$Edit = $null, [bool]$ExpectFailure = $false) {
    $info = New-Object Diagnostics.ProcessStartInfo
    $info.FileName = $manager
    $info.Arguments = $Command
    $info.UseShellExecute = $false
    $info.RedirectStandardInput = $null -ne $Edit
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $process = [Diagnostics.Process]::Start($info)
    try {
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if ($null -ne $Edit) {
            $dataIn = [Text.Encoding]::UTF8.GetBytes(($Edit | ConvertTo-Json -Compress))
            $process.StandardInput.BaseStream.Write($dataIn, 0, $dataIn.Length)
            $process.StandardInput.Close()
        }
        if (-not $process.WaitForExit(150000)) {
            throw "Timed out waiting for server manager $Command"
        }
        if ($ExpectFailure) {
            if ($process.ExitCode -eq 0) { throw 'The occupied port was accepted.' }
            return $stderr.GetAwaiter().GetResult().Trim()
        }
        if ($process.ExitCode -ne 0) {
            throw $stderr.GetAwaiter().GetResult().Trim()
        }
        return $stdout.GetAwaiter().GetResult().Trim()
    } finally {
        $process.Dispose()
    }
}

function Get-HeldPort {
    $socket = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $socket.Start()
    return $socket
}

function Assert-Healthy($Settings) {
    $control = Invoke-WebRequest -UseBasicParsing "http://127.0.0.1:$($Settings.HTTPPort)/health" -TimeoutSec 5
    $relay = Invoke-WebRequest -UseBasicParsing "http://127.0.0.1:$($Settings.MetricsPort)/readyz" -TimeoutSec 5
    if ($control.StatusCode -ne 200 -or $relay.StatusCode -ne 200) {
        throw 'Control and Relay did not both respond successfully.'
    }
}

$scratch = Join-Path ([IO.Path]::GetTempPath()) ("p2wlan-server-smoke-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $scratch | Out-Null
try {
    Run-Setup $installer (Join-Path $scratch 'install.log')
    $serviceInfo = @(Get-CimInstance Win32_Service -Filter "Name='Lan2WlanControl' OR Name='Lan2WlanRelay'")
    if ($serviceInfo.Count -ne 2 -or @($serviceInfo | Where-Object {
        $_.State -ne 'Running' -or $_.StartMode -ne 'Auto' -or $_.StartName -ne "NT SERVICE\$($_.Name)"
    }).Count -ne 0) { throw 'Expected two running, automatic services with distinct virtual accounts.' }
    $original = Invoke-Manager 'settings' | ConvertFrom-Json
    Assert-Healthy $original
    Write-Output 'Fresh install, automatic service configuration, Control and Relay health verified.'

    $blocked = Get-HeldPort
    try {
        $edit = Invoke-Manager 'settings' | ConvertFrom-Json
        $edit.HTTPPort = $blocked.LocalEndpoint.Port
        $failure = Invoke-Manager 'apply' $edit $true
        if ($failure -notlike 'previous settings and service states restored:*') { throw $failure }
        Assert-Healthy $original
        if ((Invoke-Manager 'settings' | ConvertFrom-Json).Revision -ne $original.Revision) {
            throw 'Failed apply changed the committed revision.'
        }
        Write-Output 'Occupied port detected and previous healthy settings restored.'
    } finally {
        $blocked.Stop()
    }

    $edit = Invoke-Manager 'settings' | ConvertFrom-Json
    $newHTTPS = Get-HeldPort
    $edit.HTTPSPort = $newHTTPS.LocalEndpoint.Port
    $newHTTPS.Stop()
    $edit.Host = 'server.example.test'
    $edit.Public = $true
    $certPath = Join-Path $scratch 'fullchain.pem'
    $keyPath = Join-Path $scratch 'privkey.pem'
    $opensslArgs = @('req', '-x509', '-newkey', 'rsa:2048', '-sha256', '-nodes', '-days', '1',
        '-subj', '/CN=server.example.test', '-addext', 'subjectAltName=DNS:server.example.test',
        '-keyout', $keyPath, '-out', $certPath)
    & $openssl @opensslArgs | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'OpenSSL could not create the isolated smoke certificate.' }
    $edit | Add-Member -NotePropertyName CertificateFile -NotePropertyValue $certPath
    $edit | Add-Member -NotePropertyName PrivateKeyFile -NotePropertyValue $keyPath
    Invoke-Manager 'apply' $edit | Out-Null
    Assert-Healthy $edit
    $curlArgs = @('--fail', '--silent', '--show-error', '--max-time', '6', '--noproxy', '*',
        '--ssl-no-revoke', '--cacert', $certPath, '--resolve', "$($edit.Host):$($edit.HTTPSPort):127.0.0.1",
        "https://$($edit.Host):$($edit.HTTPSPort)/health")
    $reply = & curl.exe @curlArgs
    if ($LASTEXITCODE -ne 0 -or $reply -ne 'ok') { throw 'Public-mode HTTPS certificate check failed.' }
    $token = Invoke-Manager 'admin-token'
    if ($token.Length -ne 64) { throw 'The installation did not generate a management token.' }
    Write-Output 'PEM import and HTTPS with certificate and hostname verification passed.'

    Invoke-Manager 'stop' | Out-Null
    if (@(Get-Service -Name $services | Where-Object Status -ne 'Stopped').Count -ne 0) {
        throw 'Both services must stop.'
    }
    Invoke-Manager 'start' | Out-Null
    Assert-Healthy $edit
    Run-Setup $installer (Join-Path $scratch 'reinstall.log')
    Assert-Healthy $edit
    if ((Invoke-Manager 'admin-token') -cne $token -or
        (Invoke-Manager 'settings' | ConvertFrom-Json).HTTPSPort -ne $edit.HTTPSPort) {
        throw 'Reinstall lost identity or port settings.'
    }
    Write-Output 'Explicit stop/start and in-place reinstall preserved configuration and identity.'

    Run-Setup $uninstall (Join-Path $scratch 'uninstall.log')
    if ((Get-Service -Name $services -ErrorAction SilentlyContinue) -or
        -not (Test-Path -LiteralPath (Join-Path $data 'data/p2pnet.db'))) {
        throw 'Uninstall must remove the services and preserve the database.'
    }
    Write-Output 'Service uninstall and database retention verified.'
} finally {
    if (Test-Path -LiteralPath $uninstall) {
        Run-Setup $uninstall (Join-Path $scratch 'cleanup.log')
    }
    if (-not (Get-Service -Name $services -ErrorAction SilentlyContinue) -and
        (Test-Path -LiteralPath $data -PathType Container)) {
        $resolved = Get-Item -LiteralPath $data -Force
        if ($resolved.FullName -eq $data -and -not ($resolved.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            Remove-Item -LiteralPath $resolved.FullName -Recurse -Force
        }
    }
    $resolvedScratch = (Resolve-Path -LiteralPath $scratch).Path
    if ($resolvedScratch -eq $scratch -and (Split-Path $resolvedScratch -Leaf) -match '^p2wlan-server-smoke-[a-f0-9]{32}$') {
        Remove-Item -LiteralPath $resolvedScratch -Recurse -Force
    }
}
