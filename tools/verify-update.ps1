param(
    [Parameter(Mandatory = $true)][string]$AppId,
    [string]$ManifestBaseUrl = "https://raw.githubusercontent.com/doit111/desktop-app-releases/main",
    [Parameter(Mandatory = $true)][string]$PublicKeyXml,
    [Parameter(Mandatory = $true)][string]$ExpectedPublicKeyFingerprintSha256,
    [Parameter(Mandatory = $true)][string]$ExpectedSignerThumbprint,
    [Parameter(Mandatory = $true)][string]$CurrentVersion,
    [long]$InstalledSeq = 0,
    [Parameter(Mandatory = $true)][int]$MainAppPid,
    [string]$WorkDir = ""
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$ExpectedRepoPrefix = "https://github.com/doit111/desktop-app-releases/releases/download/"

function Compare-Version([string]$Left, [string]$Right) {
    $l = @(($Left -split '[-+]')[0].Split('.') | ForEach-Object { [int]$_ })
    $r = @(($Right -split '[-+]')[0].Split('.') | ForEach-Object { [int]$_ })
    $n = [Math]::Max($l.Count, $r.Count)
    for ($i = 0; $i -lt $n; $i++) {
        $lv = if ($i -lt $l.Count) { $l[$i] } else { 0 }
        $rv = if ($i -lt $r.Count) { $r[$i] } else { 0 }
        if ($lv -gt $rv) { return 1 }
        if ($lv -lt $rv) { return -1 }
    }
    return 0
}

function DerLength([int]$Count) {
    if ($Count -lt 128) { return [byte[]]@([byte]$Count) }
    $bytes = @()
    $v = $Count
    while ($v -gt 0) {
        $bytes = @([byte]($v -band 0xFF)) + $bytes
        $v = $v -shr 8
    }
    return [byte[]](@([byte](0x80 -bor $bytes.Count)) + $bytes)
}

function DerTag([byte]$Tag, [byte[]]$Value) {
    return [byte[]](@($Tag) + (DerLength $Value.Count) + $Value)
}

function DerInteger([byte[]]$BigEndian) {
    $i = 0
    while ($i -lt $BigEndian.Count - 1 -and $BigEndian[$i] -eq 0) { $i++ }
    $v = [byte[]]$BigEndian[$i..($BigEndian.Count - 1)]
    if ($v[0] -ge 0x80) { $v = [byte[]](@([byte]0) + $v) }
    return DerTag 0x02 $v
}

function Get-SpkiFingerprint([string]$KeyXml) {
    $rsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider
    try {
        $rsa.FromXmlString($KeyXml)
        $p = $rsa.ExportParameters($false)
        $rsaPub = DerTag 0x30 ([byte[]]((DerInteger $p.Modulus) + (DerInteger $p.Exponent)))
        $algId = DerTag 0x30 ([byte[]]([byte[]](0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01) + [byte[]](0x05, 0x00)))
        $bitStr = DerTag 0x03 ([byte[]](@([byte]0) + $rsaPub))
        $spki = DerTag 0x30 ([byte[]]($algId + $bitStr))
        $sha = [System.Security.Cryptography.SHA256]::Create()
        return ([BitConverter]::ToString($sha.ComputeHash($spki))).Replace("-", "").ToLowerInvariant()
    } finally {
        $rsa.Dispose()
    }
}

function Verify-ManifestSignature([byte[]]$Data, [byte[]]$Signature, [string]$KeyXml) {
    $rsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider
    try {
        $rsa.FromXmlString($KeyXml)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $hash = $sha.ComputeHash($Data)
        return $rsa.VerifyHash($hash, "SHA256", $Signature)
    } finally {
        $rsa.Dispose()
    }
}

function PsQuote([string]$Value) {
    return "'" + $Value.Replace("'", "''") + "'"
}

$actualKeyFp = Get-SpkiFingerprint $PublicKeyXml
if ($actualKeyFp -ne $ExpectedPublicKeyFingerprintSha256.ToLowerInvariant()) {
    throw "Public key fingerprint mismatch. Trusted key pin rejected."
}

$base = $ManifestBaseUrl.TrimEnd('/')
if ($base -cne "https://raw.githubusercontent.com/doit111/desktop-app-releases/main") {
    throw "Untrusted manifest base URL."
}
$manifestUrl = "$base/apps/$AppId/latest.json"
$sigUrl = "$manifestUrl.sig"
$client = New-Object System.Net.WebClient

$manifestBytes = $client.DownloadData($manifestUrl)
$sigBytes = $client.DownloadData($sigUrl)
if (-not (Verify-ManifestSignature $manifestBytes $sigBytes $PublicKeyXml)) {
    throw "Manifest RSA-SHA256 signature verification failed. Update aborted."
}

$manifest = [System.Text.Encoding]::UTF8.GetString($manifestBytes) | ConvertFrom-Json
if ($manifest.appId -ne $AppId) { throw "Manifest appId mismatch." }
if ($manifest.publicKeyFingerprintSha256 -ne $ExpectedPublicKeyFingerprintSha256) {
    throw "Manifest public key fingerprint mismatch."
}
if (-not $manifest.published -or -not $manifest.downloadUrl -or -not $manifest.sha256) {
    throw "Manifest is not a published release."
}
if ([long]$manifest.seq -le $InstalledSeq) {
    throw "Manifest sequence is not newer than installed release (replay/downgrade blocked)."
}
if ((Compare-Version $manifest.version $CurrentVersion) -le 0) {
    Write-Output "Already up to date ($CurrentVersion)."
    return
}
if ((Compare-Version $CurrentVersion $manifest.minVersion) -lt 0) {
    throw "Current version is below minVersion; a full reinstall is required."
}

$assetName = [string]$manifest.assetName
if ($assetName -ne [IO.Path]::GetFileName($assetName) -or $assetName -notmatch '^[A-Za-z0-9._-]+$') {
    throw "Invalid assetName in manifest."
}
$expectedUrl = $ExpectedRepoPrefix + $manifest.appId + "-v" + $manifest.version + "/" + $assetName
if ($manifest.downloadUrl -cne $expectedUrl) {
    throw "Download URL does not match the expected release asset."
}

$root = if ($WorkDir) { $WorkDir } else { Join-Path $env:TEMP ("wb-updater-" + $AppId) }
New-Item -ItemType Directory -Force -Path $root | Out-Null
$installerPath = Join-Path $root $assetName
$tmpPath = $installerPath + ".part"
try {
    $client.DownloadFile($manifest.downloadUrl, $tmpPath)
    $actualHash = (Get-FileHash -Algorithm SHA256 -Path $tmpPath).Hash.ToLowerInvariant()
    if ($actualHash -ne $manifest.sha256.ToLowerInvariant()) {
        throw "SHA-256 mismatch. Expected $($manifest.sha256), got $actualHash."
    }
    $actualSize = (Get-Item $tmpPath).Length
    if ($manifest.sizeBytes -and $actualSize -ne [long]$manifest.sizeBytes) {
        throw "Size mismatch."
    }
    $authenticode = Get-AuthenticodeSignature -FilePath $tmpPath
    if ($authenticode.Status -ne "Valid" -or -not $authenticode.SignerCertificate) {
        throw "Installer Authenticode signature is not valid: $($authenticode.Status)"
    }
    $actualThumb = $authenticode.SignerCertificate.Thumbprint
    if ($actualThumb -ne $ExpectedSignerThumbprint) {
        throw "Signer certificate thumbprint mismatch. Expected $ExpectedSignerThumbprint, got $actualThumb."
    }
    Move-Item -Path $tmpPath -Destination $installerPath -Force
} catch {
    if (Test-Path $tmpPath) { Remove-Item $tmpPath -Force }
    throw
}

if ($MainAppPid -le 0) { throw "MainAppPid must be a positive process ID." }
$waitPid = $MainAppPid
$runnerPath = Join-Path $root "run-install.ps1"
$resultPath = Join-Path $root "install-result.json"
if (Test-Path $resultPath) { Remove-Item $resultPath -Force }
$runner = @"
`$ErrorActionPreference = 'Stop'
`$deadline = (Get-Date).AddMinutes(30)
while ((Get-Date) -lt `$deadline) {
    if (-not (Get-Process -Id $waitPid -ErrorAction SilentlyContinue)) { break }
    Start-Sleep -Milliseconds 200
}
if (Get-Process -Id $waitPid -ErrorAction SilentlyContinue) {
    `$code = -3
    `$payload = @{ version = $(PsQuote $manifest.version); seq = [long]$manifest.seq; exitCode = `$code; status = 'failed'; finishedAt = (Get-Date).ToString('o'); reason = 'main-app-still-running-after-30m' } | ConvertTo-Json -Compress
    Set-Content -Path $(PsQuote $resultPath) -Value `$payload -Encoding UTF8
    exit 1
}
`$code = -1
try {
    `$p = Start-Process -FilePath $(PsQuote $installerPath) -ArgumentList $(PsQuote $manifest.silentArgs) -Wait -PassThru
    `$code = `$p.ExitCode
} catch {
    `$code = -2
}
`$status = if (`$code -eq 0) { 'success' } else { 'failed' }
`$payload = @{ version = $(PsQuote $manifest.version); seq = [long]$manifest.seq; exitCode = `$code; status = `$status; finishedAt = (Get-Date).ToString('o') } | ConvertTo-Json -Compress
Set-Content -Path $(PsQuote $resultPath) -Value `$payload -Encoding UTF8
"@
Set-Content -Path $runnerPath -Value $runner -Encoding UTF8
Start-Process -FilePath "powershell.exe" -ArgumentList @(
    "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $runnerPath
) -WindowStyle Hidden

Write-Output "Verified update v$($manifest.version) (mandatory=$($manifest.mandatory)). Main app should exit now."
