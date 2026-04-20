<#
.SYNOPSIS
    PRTG EXE/Script Advanced sensor for Microsoft 365 Defender (Exchange Online) quarantine metrics.

.DESCRIPTION
    Connects to Exchange Online using certificate-based app-only authentication,
    pulls quarantined messages via Get-QuarantineMessage, computes a rich set of
    metrics, and emits PRTG-compatible XML with one <result> channel per metric.

    Designed for unattended PRTG probe runs. First-run auto-triggers interactive
    setup if no profile exists. Use -Setup to reconfigure, -ExportPackage /
    -ImportPackage for offline deployment.

.README
    Full operator runbook: see README.md beside this script (also included
    in the offline -ExportPackage zip).

    Quickstart
    ----------
    1. Create an Entra app registration with application permission
         Office 365 Exchange Online  ->  Exchange.ManageAsApp   (admin consented)
    2. Assign an Exchange RBAC role that grants Get-QuarantineMessage to
       the service principal, e.g.
         New-ManagementRoleAssignment -App <SPObjectId> -Role "Security Reader"
    3. Install the signing certificate:
       - Public key (.cer) uploaded to the app registration.
       - Private key in Cert:\LocalMachine\My on the PRTG probe,
         ACL'd (Read) to the PRTG Probe service account.
    4. Copy this script to:
         C:\Program Files (x86)\PRTG Network Monitor\Custom Sensors\EXEXML\
    5. Configure it interactively (run elevated on the probe):
         PS> .\Get-DefenderQuarantinePrtg.ps1 -Setup
    6. Create a PRTG "EXE/Script Advanced" sensor:
         EXE/Script      : Get-DefenderQuarantinePrtg.ps1
         Parameters      : -ExpiredSoonDays 2
         Mutex name      : DefenderQuarantine
         Timeout         : 300 s
         Scan interval   : 5 - 15 minutes
         Security context: Use Windows credentials of parent device

    Offline install
    ---------------
    On an internet-connected build box:
      PS> .\Get-DefenderQuarantinePrtg.ps1 -ExportPackage -ExportPath C:\Temp
    Copy the zip to the probe, then:
      PS> .\Get-DefenderQuarantinePrtg.ps1 -ImportPackage `
              -PackagePath C:\Temp\DefenderQuarantinePRTG.zip
      PS> .\Get-DefenderQuarantinePrtg.ps1 -Setup

    State / logs
    ------------
    Encrypted profile : C:\ProgramData\PRTG\DefenderQuarantine\profile.dat
    Log directory     : C:\ProgramData\PRTG\DefenderQuarantine\Logs

    See README.md for: detailed prerequisites, app-registration walkthroughs,
    certificate lifecycle + rotation, sensor channel list, recommended alert
    thresholds, security model, troubleshooting matrix, and changelog.

.NOTES
    Author  : Tiny
    Version : 1.2.1
    Requires: PowerShell 5.1, ExchangeOnlineManagement module
#>

#Requires -Version 5.1

# Analyzer suppressions (intentional patterns):
#  * Write-Host is used only in interactive Setup / Export / Import wizards for user-facing UX.
#  * Empty catch blocks are in best-effort logging / ACL / disconnect paths that must never
#    break an unattended PRTG sensor run.
#  * ParameterSetName switches (Setup/ExportPackage/ImportPackage) are consumed via
#    $PSCmdlet.ParameterSetName rather than by direct variable read; DebugOutput is
#    consumed inside Write-Log. PSSA does not track either pattern.
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost','')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingEmptyCatchBlock','')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter','')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns','')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions','')]
[CmdletBinding(DefaultParameterSetName = 'Run')]
param(
    [Parameter(ParameterSetName = 'Run')]
    [Parameter(ParameterSetName = 'Setup')]
    [ValidateRange(0, 365)]
    [int]$ExpiredSoonDays = 0,

    [Parameter(ParameterSetName = 'Setup', Mandatory = $true)]
    [switch]$Setup,

    [Parameter(ParameterSetName = 'ExportPackage', Mandatory = $true)]
    [switch]$ExportPackage,

    [Parameter(ParameterSetName = 'ImportPackage', Mandatory = $true)]
    [switch]$ImportPackage,

    [Parameter(ParameterSetName = 'ExportPackage')]
    [string]$ExportPath,

    [Parameter(ParameterSetName = 'ImportPackage', Mandatory = $true)]
    [string]$PackagePath,

    [Parameter(ParameterSetName = 'ImportProfile', Mandatory = $true)]
    [switch]$ImportProfile,

    [Parameter(ParameterSetName = 'ImportProfile', Mandatory = $true)]
    [string]$ProfileJsonPath,

    [Parameter(ParameterSetName = 'ImportProfile')]
    [switch]$RemoveAfterImport,

    [Parameter()]
    [switch]$DebugOutput
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# ------------------------------------------------------------------------------
# Constants
# ------------------------------------------------------------------------------
$Script:AppName         = 'DefenderQuarantine'
$Script:DataRoot        = Join-Path $env:ProgramData ('PRTG\{0}' -f $Script:AppName)
$Script:LogDir          = Join-Path $Script:DataRoot 'Logs'
$Script:ProfilePath     = Join-Path $Script:DataRoot 'profile.dat'
$Script:DraftPath       = Join-Path $Script:DataRoot 'profile.draft.dat'
$Script:LogMaxSizeMB    = 5
$Script:LogMaxAgeDays   = 30
$Script:LogMaxFiles     = 20
$Script:PageSize        = 1000
$Script:MaxPages        = 50
$Script:PreviewMaxPages = 5      # setup preview cap so large tenants don't stall the wizard
$Script:ExoMaxRetries   = 3
$Script:ExoRetryDelay   = 4    # seconds (exponential)
$Script:ScriptVersion   = '1.2.1'

# ------------------------------------------------------------------------------
# Logging
# ------------------------------------------------------------------------------
function Initialize-LogDirectory {
    if (-not (Test-Path -LiteralPath $Script:DataRoot)) {
        New-Item -ItemType Directory -Path $Script:DataRoot -Force | Out-Null
    }
    if (-not (Test-Path -LiteralPath $Script:LogDir)) {
        New-Item -ItemType Directory -Path $Script:LogDir -Force | Out-Null
    }
}

function Get-LogFilePath {
    $date = (Get-Date).ToString('yyyyMMdd')
    return (Join-Path $Script:LogDir ("{0}-{1}.log" -f $Script:AppName, $date))
}

function Invoke-LogRotation {
    try {
        if (-not (Test-Path -LiteralPath $Script:LogDir)) { return }
        $files = @(Get-ChildItem -LiteralPath $Script:LogDir -File -Filter '*.log' -ErrorAction SilentlyContinue |
                  Sort-Object LastWriteTime -Descending)

        # Age-based purge
        $cutoff = (Get-Date).AddDays(-1 * $Script:LogMaxAgeDays)
        foreach ($f in $files) {
            if ($f.LastWriteTime -lt $cutoff) {
                Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue
            }
        }

        # Count-based purge
        $files = @(Get-ChildItem -LiteralPath $Script:LogDir -File -Filter '*.log' -ErrorAction SilentlyContinue |
                   Sort-Object LastWriteTime -Descending)
        if ($files.Count -gt $Script:LogMaxFiles) {
            $files | Select-Object -Skip $Script:LogMaxFiles |
                ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue }
        }

        # Size-based rotation of today's log
        $current = Get-LogFilePath
        if (Test-Path -LiteralPath $current) {
            $sizeMB = (Get-Item -LiteralPath $current).Length / 1MB
            if ($sizeMB -ge $Script:LogMaxSizeMB) {
                $stamp = (Get-Date).ToString('HHmmss')
                $rotated = [System.IO.Path]::ChangeExtension($current, ".$stamp.log")
                Move-Item -LiteralPath $current -Destination $rotated -Force -ErrorAction SilentlyContinue
            }
        }
    } catch {
        # Never let logging rotation break the sensor
    }
}

function Write-Log {
    param(
        [Parameter(Mandatory)][string]$Message,
        [ValidateSet('INFO','WARN','ERROR','DEBUG')][string]$Level = 'INFO'
    )
    try {
        if ($Level -eq 'DEBUG' -and -not $DebugOutput) { return }
        Initialize-LogDirectory
        $line = '{0} [{1}] [PID:{2}] {3}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss.fff'),
                                              $Level, $PID, $Message
        Add-Content -LiteralPath (Get-LogFilePath) -Value $line -Encoding UTF8 -ErrorAction SilentlyContinue
        if ($DebugOutput) {
            # Send to stderr so it never contaminates PRTG XML on stdout
            [Console]::Error.WriteLine($line)
        }
    } catch {
        # Swallow - never break sensor on logging
    }
}

# ------------------------------------------------------------------------------
# DPAPI (LocalMachine) secure storage
# ------------------------------------------------------------------------------
function Protect-ConfigBytes {
    param([Parameter(Mandatory)][byte[]]$Plain)
    Add-Type -AssemblyName System.Security
    $entropy = [System.Text.Encoding]::UTF8.GetBytes('PRTG.DefenderQuarantine.v1')
    return [System.Security.Cryptography.ProtectedData]::Protect(
        $Plain, $entropy, [System.Security.Cryptography.DataProtectionScope]::LocalMachine)
}

function Unprotect-ConfigBytes {
    param([Parameter(Mandatory)][byte[]]$Cipher)
    Add-Type -AssemblyName System.Security
    $entropy = [System.Text.Encoding]::UTF8.GetBytes('PRTG.DefenderQuarantine.v1')
    return [System.Security.Cryptography.ProtectedData]::Unprotect(
        $Cipher, $entropy, [System.Security.Cryptography.DataProtectionScope]::LocalMachine)
}

function Save-ProfileObject {
    param(
        [Parameter(Mandatory)][hashtable]$Config,
        [Parameter(Mandatory)][string]$Path
    )
    Initialize-LogDirectory
    $json   = $Config | ConvertTo-Json -Depth 6
    $bytes  = [System.Text.Encoding]::UTF8.GetBytes($json)
    $cipher = Protect-ConfigBytes -Plain $bytes
    [System.IO.File]::WriteAllBytes($Path, $cipher)

    # Restrict ACL: SYSTEM + Administrators full; remove inheritance.
    try {
        $acl = Get-Acl -LiteralPath $Path
        $acl.SetAccessRuleProtection($true, $false)
        $rules = @(
            New-Object System.Security.AccessControl.FileSystemAccessRule(
                (New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')),
                'FullControl','Allow'),
            New-Object System.Security.AccessControl.FileSystemAccessRule(
                (New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')),
                'FullControl','Allow')
        )
        foreach ($r in $rules) { $acl.AddAccessRule($r) }
        Set-Acl -LiteralPath $Path -AclObject $acl
    } catch {
        Write-Log -Level WARN -Message ("Could not tighten ACL on {0}: {1}" -f $Path, $_.Exception.Message)
    }
}

function Import-ProfileObject {
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    try {
        $cipher = [System.IO.File]::ReadAllBytes($Path)
        $plain  = Unprotect-ConfigBytes -Cipher $cipher
        $json   = [System.Text.Encoding]::UTF8.GetString($plain)
        $obj    = $json | ConvertFrom-Json
        # Convert PSCustomObject -> hashtable for mutability
        $ht = @{}
        foreach ($p in $obj.PSObject.Properties) { $ht[$p.Name] = $p.Value }
        return $ht
    } catch {
        Write-Log -Level ERROR -Message ("Failed to decrypt profile at {0}: {1}" -f $Path, $_.Exception.Message)
        return $null
    }
}

function Test-ProfileValid {
    param($Config)
    if ($null -eq $Config) { return $false }
    foreach ($k in 'TenantId','ClientId','Organization','CertificateThumbprint') {
        if (-not $Config.ContainsKey($k)) { return $false }
        if ([string]::IsNullOrWhiteSpace([string]$Config[$k])) { return $false }
    }
    return $true
}

# ------------------------------------------------------------------------------
# Module management
# ------------------------------------------------------------------------------
function Test-ExoModule {
    $m = Get-Module -ListAvailable -Name ExchangeOnlineManagement | Sort-Object Version -Descending | Select-Object -First 1
    return $m
}

function Test-PSGalleryReachable {
    try {
        # Fast TCP probe; avoids minute-long Install-Module hangs on closed egress.
        $c = New-Object Net.Sockets.TcpClient
        $iar = $c.BeginConnect('www.powershellgallery.com', 443, $null, $null)
        $ok = $iar.AsyncWaitHandle.WaitOne(2500, $false)
        if ($ok -and $c.Connected) { $c.EndConnect($iar); $c.Close(); return $true }
        try { $c.Close() } catch {}
        return $false
    } catch { return $false }
}

function Copy-BundledExoModule {
    # If the release zip (or anyone) dropped a Modules\ExchangeOnlineManagement
    # tree beside the script, copy it into the machine module path so
    # Import-Module works without ever touching PSGallery. Returns $true on copy.
    $scriptDir = if ($PSCommandPath) { Split-Path -Parent $PSCommandPath } else { $null }
    if (-not $scriptDir) { return $false }
    $src = Join-Path $scriptDir 'Modules\ExchangeOnlineManagement'
    if (-not (Test-Path -LiteralPath $src)) { return $false }
    $dst = Join-Path $env:ProgramFiles 'WindowsPowerShell\Modules\ExchangeOnlineManagement'
    try {
        if (Test-Path -LiteralPath $dst) {
            Remove-Item -LiteralPath $dst -Recurse -Force -ErrorAction Stop
        }
        Copy-Item -LiteralPath $src -Destination $dst -Recurse -Force -ErrorAction Stop
        Write-Log -Level INFO -Message ("Installed ExchangeOnlineManagement from bundled Modules at {0}" -f $src)
        return $true
    } catch {
        Write-Log -Level WARN -Message ("Bundled-module copy failed: {0}" -f $_.Exception.Message)
        return $false
    }
}

function Test-InstallThrottle {
    # Prevent a flapping probe from hammering PSGallery every poll.
    # Returns $true if a prior attempt happened within the last hour.
    $marker = Join-Path $Script:DataRoot 'install.attempt'
    if (-not (Test-Path -LiteralPath $marker)) { return $false }
    try {
        $last = (Get-Item -LiteralPath $marker).LastWriteTimeUtc
        return ((Get-Date).ToUniversalTime() - $last).TotalMinutes -lt 60
    } catch { return $false }
}

function Set-InstallThrottle {
    try {
        Initialize-LogDirectory
        $marker = Join-Path $Script:DataRoot 'install.attempt'
        Set-Content -LiteralPath $marker -Value ((Get-Date).ToUniversalTime().ToString('o')) -Force
    } catch {}
}

function Initialize-ExoModule {
    param([switch]$AllowInstall)

    # 1. Already installed?
    $m = Test-ExoModule
    if ($m) {
        Write-Log -Level DEBUG -Message ("ExchangeOnlineManagement {0} available at {1}" -f $m.Version, $m.ModuleBase)
        Import-Module ExchangeOnlineManagement -ErrorAction Stop -DisableNameChecking | Out-Null
        return $true
    }

    # 2. Bundled-beside-script fallback (works offline, e.g. release zip dropped in EXEXML).
    if (Copy-BundledExoModule) {
        $m = Test-ExoModule
        if ($m) {
            Import-Module ExchangeOnlineManagement -ErrorAction Stop -DisableNameChecking | Out-Null
            return $true
        }
    }

    if (-not $AllowInstall) { return $false }

    # 3. Throttle repeated failed installs on unattended sensor runs.
    if (Test-InstallThrottle) {
        Write-Log -Level WARN -Message 'Skipping PSGallery install: a prior attempt failed within the last 60 minutes.'
        return $false
    }
    Set-InstallThrottle

    # 4. PSGallery reachability probe.
    if (-not (Test-PSGalleryReachable)) {
        Write-Log -Level ERROR -Message 'PSGallery (www.powershellgallery.com:443) is unreachable. Use -ExportPackage on an online host then -ImportPackage here, or place a Modules\ExchangeOnlineManagement tree beside the script.'
        return $false
    }

    Write-Log -Level INFO -Message 'ExchangeOnlineManagement not found. Attempting install from PSGallery...'
    try {
        # Force TLS 1.2 - older Windows defaults break NuGet/PSGallery calls.
        try {
            [Net.ServicePointManager]::SecurityProtocol =
                [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        } catch {}

        if (-not (Get-PackageProvider -Name NuGet -ErrorAction SilentlyContinue)) {
            Install-PackageProvider -Name NuGet -Force -Scope AllUsers -ErrorAction Stop | Out-Null
        }
        if ((Get-PSRepository -Name PSGallery -ErrorAction SilentlyContinue).InstallationPolicy -ne 'Trusted') {
            Set-PSRepository -Name PSGallery -InstallationPolicy Trusted -ErrorAction SilentlyContinue
        }
        Install-Module ExchangeOnlineManagement -Scope AllUsers -Force -AllowClobber -ErrorAction Stop
        Import-Module ExchangeOnlineManagement -ErrorAction Stop -DisableNameChecking | Out-Null
        # Clear throttle marker on success.
        try { Remove-Item -LiteralPath (Join-Path $Script:DataRoot 'install.attempt') -Force -ErrorAction SilentlyContinue } catch {}
        return $true
    } catch {
        Write-Log -Level ERROR -Message ("Install of ExchangeOnlineManagement failed: {0}" -f $_.Exception.Message)
        return $false
    }
}

# ------------------------------------------------------------------------------
# Certificate helpers
# ------------------------------------------------------------------------------
function Get-LocalCertificate {
    param([Parameter(Mandatory)][string]$Thumbprint)
    $tp = ($Thumbprint -replace '\s','').ToUpperInvariant()
    $stores = @('Cert:\LocalMachine\My','Cert:\CurrentUser\My')
    foreach ($s in $stores) {
        try {
            $c = Get-ChildItem -LiteralPath $s -ErrorAction SilentlyContinue |
                 Where-Object { $_.Thumbprint -eq $tp } |
                 Select-Object -First 1
            if ($c) { return $c }
        } catch {}
    }
    return $null
}

# ------------------------------------------------------------------------------
# Exchange Online connection with retry
# ------------------------------------------------------------------------------
function Connect-EXO {
    param([Parameter(Mandatory)][hashtable]$Config)

    $cert = Get-LocalCertificate -Thumbprint $Config.CertificateThumbprint
    if (-not $cert) {
        throw ("Certificate with thumbprint '{0}' not found in LocalMachine\My or CurrentUser\My stores." -f $Config.CertificateThumbprint)
    }
    if (-not $cert.HasPrivateKey) {
        throw ("Certificate {0} was found but has no accessible private key for the current identity." -f $cert.Thumbprint)
    }
    Write-Log -Level DEBUG -Message ("Using cert Subject={0} NotAfter={1}" -f $cert.Subject, $cert.NotAfter)

    if ($cert.NotAfter -lt (Get-Date)) {
        throw ("Certificate {0} expired on {1}." -f $cert.Thumbprint, $cert.NotAfter)
    }

    $attempt = 0
    $lastErr = $null
    while ($attempt -lt $Script:ExoMaxRetries) {
        $attempt++
        try {
            Connect-ExchangeOnline `
                -AppId $Config.ClientId `
                -Organization $Config.Organization `
                -Certificate $cert `
                -ShowBanner:$false `
                -ShowProgress:$false `
                -CommandName 'Get-QuarantineMessage' `
                -ErrorAction Stop | Out-Null
            Write-Log -Level INFO -Message ("Connected to EXO (org={0}, attempt={1})" -f $Config.Organization, $attempt)
            return
        } catch {
            $lastErr = $_
            $wait = [int][Math]::Pow($Script:ExoRetryDelay, $attempt)
            Write-Log -Level WARN -Message ("EXO connect attempt {0}/{1} failed: {2}. Retrying in {3}s" -f $attempt, $Script:ExoMaxRetries, $_.Exception.Message, $wait)
            Start-Sleep -Seconds $wait
        }
    }
    throw ("Failed to connect to Exchange Online after {0} attempts: {1}" -f $Script:ExoMaxRetries, $lastErr.Exception.Message)
}

function Disconnect-EXOSafe {
    try {
        Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
    } catch {}
}

# ------------------------------------------------------------------------------
# Quarantine retrieval (paged)
# ------------------------------------------------------------------------------
function Get-AllQuarantineMessage {
    param(
        [int]$MaxPages = $Script:MaxPages,
        [int]$PageSize = $Script:PageSize
    )
    Write-Log -Level DEBUG -Message ("Starting paged Get-QuarantineMessage (MaxPages={0}, PageSize={1})" -f $MaxPages, $PageSize)
    $all = New-Object System.Collections.Generic.List[object]
    for ($page = 1; $page -le $MaxPages; $page++) {
        try {
            $batch = @(Get-QuarantineMessage -PageSize $PageSize -Page $page -ErrorAction Stop)
        } catch {
            Write-Log -Level ERROR -Message ("Get-QuarantineMessage page {0} failed: {1}" -f $page, $_.Exception.Message)
            throw
        }
        if (-not $batch -or $batch.Count -eq 0) { break }
        $all.AddRange([object[]]$batch)
        Write-Log -Level DEBUG -Message ("Page {0}: {1} messages (running total {2})" -f $page, $batch.Count, $all.Count)
        if ($batch.Count -lt $PageSize) { break }
    }
    Write-Log -Level INFO -Message ("Retrieved {0} quarantine messages" -f $all.Count)
    return ,$all.ToArray()
}

# ------------------------------------------------------------------------------
# Metrics
# ------------------------------------------------------------------------------
function Get-QuarantineMetrics {
    param(
        [Parameter(Mandatory)][object[]]$Messages,
        [int]$ExpiredSoonDays = 0
    )

    $now = Get-Date
    $soonCutoff = if ($ExpiredSoonDays -gt 0) { $now.AddDays($ExpiredSoonDays) } else { $null }
    $last24 = $now.AddHours(-24)
    $last7d = $now.AddDays(-7)

    $total = $Messages.Count

    function _getProp {
        param($obj, [string]$name)
        if ($null -eq $obj) { return $null }
        if ($obj.PSObject.Properties[$name]) { return $obj.$name }
        return $null
    }

    $unprocessed    = 0
    $releasePending = 0
    $expiredSoon    = 0
    $phish          = 0
    $hiPhish        = 0
    $malware        = 0
    $spam           = 0
    $bulk           = 0
    $policyCount    = 0   # e.g. SPOMalware / TransportRule / HostedContentFilterPolicy etc.
    $transportRule  = 0
    $namedPolicy    = 0
    $new24          = 0
    $new7d          = 0
    $released24     = 0
    $released7d     = 0
    $recipients     = New-Object System.Collections.Generic.HashSet[string]
    $senders        = New-Object System.Collections.Generic.HashSet[string]
    $typeBuckets    = @{}

    foreach ($m in $Messages) {
        $type        = [string](_getProp $m 'Type')
        $released    = [bool](_getProp $m 'Released')
        $relStatus   = [string](_getProp $m 'ReleaseStatus')
        $received    = _getProp $m 'ReceivedTime'
        $expires     = _getProp $m 'Expires'
        $fromAddr    = [string](_getProp $m 'SenderAddress')
        $recips      = _getProp $m 'RecipientAddress'
        $policyType  = [string](_getProp $m 'PolicyType')
        $policyName  = [string](_getProp $m 'PolicyName')
        $quarStatus  = [string](_getProp $m 'QuarantineTypes')  # fallback/older schema
        $releasedOn  = _getProp $m 'ReleasedTime'

        if ([string]::IsNullOrWhiteSpace($type) -and -not [string]::IsNullOrWhiteSpace($quarStatus)) {
            $type = $quarStatus
        }
        if ([string]::IsNullOrEmpty($type)) { $type = 'Unknown' }

        # Buckets
        if ($typeBuckets.ContainsKey($type)) { $typeBuckets[$type]++ } else { $typeBuckets[$type] = 1 }

        switch -Regex ($type) {
            '^(HighConfPhish|HighConfidencePhish)$' { $hiPhish++; $phish++ }
            '^Phish$'                                { $phish++ }
            '^Malware$'                              { $malware++ }
            '^Spam$'                                 { $spam++ }
            '^Bulk$'                                 { $bulk++ }
            '^TransportRule$'                        { $transportRule++ }
            default {}
        }

        if (-not [string]::IsNullOrWhiteSpace($policyType)) { $policyCount++ }
        if (-not [string]::IsNullOrWhiteSpace($policyName)) { $namedPolicy++ }

        # Release pending / unprocessed detection.
        # ReleaseStatus values commonly: NOTRELEASED, RELEASED, DENIED, PREPARING,
        # REQUESTED, ERROR, APPROVED
        switch -Regex ($relStatus) {
            '^(PREPARING|REQUESTED|APPROVED)$' { $releasePending++ }
            '^NOTRELEASED$'                    { $unprocessed++ }
            default {}
        }

        # Expired soon
        if ($null -ne $soonCutoff -and $expires -is [datetime]) {
            if ($expires -gt $now -and $expires -le $soonCutoff) { $expiredSoon++ }
        }

        if ($received -is [datetime]) {
            if ($received -ge $last24) { $new24++ }
            if ($received -ge $last7d) { $new7d++ }
        }

        if ($released -and $releasedOn -is [datetime]) {
            if ($releasedOn -ge $last24) { $released24++ }
            if ($releasedOn -ge $last7d) { $released7d++ }
        } elseif ($released -and $received -is [datetime]) {
            if ($received -ge $last24) { $released24++ }
            if ($received -ge $last7d) { $released7d++ }
        }

        if (-not [string]::IsNullOrWhiteSpace($fromAddr)) { [void]$senders.Add($fromAddr.ToLowerInvariant()) }

        if ($null -ne $recips) {
            foreach ($r in @($recips)) {
                if (-not [string]::IsNullOrWhiteSpace([string]$r)) {
                    [void]$recipients.Add(([string]$r).ToLowerInvariant())
                }
            }
        }
    }

    # Top 3 message types
    $topTypes = @($typeBuckets.GetEnumerator() | Sort-Object -Property Value -Descending | Select-Object -First 3)
    $top1 = if ($topTypes.Count -ge 1) { $topTypes[0] } else { $null }
    $top2 = if ($topTypes.Count -ge 2) { $topTypes[1] } else { $null }
    $top3 = if ($topTypes.Count -ge 3) { $topTypes[2] } else { $null }

    return [pscustomobject]@{
        Total             = $total
        Unprocessed       = $unprocessed
        ReleasePending    = $releasePending
        ExpiredSoon       = $expiredSoon
        ExpiredSoonDays   = $ExpiredSoonDays
        HighConfPhish     = $hiPhish
        Phish             = $phish
        Malware           = $malware
        Spam              = $spam
        Bulk              = $bulk
        TransportRule     = $transportRule
        PolicyCount       = $policyCount
        NamedPolicy       = $namedPolicy
        UniqueRecipients  = $recipients.Count
        UniqueSenders     = $senders.Count
        New24h            = $new24
        New7d             = $new7d
        Released24h       = $released24
        Released7d        = $released7d
        Top1Type          = if ($top1) { [string]$top1.Key } else { '' }
        Top1Count         = if ($top1) { [int]$top1.Value } else { 0 }
        Top2Type          = if ($top2) { [string]$top2.Key } else { '' }
        Top2Count         = if ($top2) { [int]$top2.Value } else { 0 }
        Top3Type          = if ($top3) { [string]$top3.Key } else { '' }
        Top3Count         = if ($top3) { [int]$top3.Value } else { 0 }
    }
}

# ------------------------------------------------------------------------------
# PRTG XML output
# ------------------------------------------------------------------------------
function New-PrtgChannel {
    # Emits a single <result> channel. Intentionally does NOT set <limitmode> /
    # <limitmaxwarning> / <limitmaxerror>: thresholds are environment-specific and
    # should be configured per-channel in the PRTG sensor settings.
    param(
        [Parameter(Mandatory)][string]$Channel,
        [Parameter(Mandatory)][string]$Value,
        [string]$Unit = 'Count',
        [string]$CustomUnit,
        [bool]$ShowChart = $true,
        [bool]$ShowTable = $true
    )
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('  <result>')
    [void]$sb.AppendLine(('    <channel>{0}</channel>' -f ([System.Security.SecurityElement]::Escape($Channel))))
    [void]$sb.AppendLine(('    <value>{0}</value>' -f $Value))
    if ($Unit -eq 'Custom' -and $CustomUnit) {
        [void]$sb.AppendLine('    <unit>Custom</unit>')
        [void]$sb.AppendLine(('    <customunit>{0}</customunit>' -f ([System.Security.SecurityElement]::Escape($CustomUnit))))
    } else {
        [void]$sb.AppendLine(('    <unit>{0}</unit>' -f $Unit))
    }
    [void]$sb.AppendLine('    <showchart>{0}</showchart>' -f ([int][bool]$ShowChart))
    [void]$sb.AppendLine('    <showtable>{0}</showtable>' -f ([int][bool]$ShowTable))
    [void]$sb.AppendLine('  </result>')
    return $sb.ToString()
}

function Write-PrtgOutput {
    param([Parameter(Mandatory)]$Metrics)

    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('<?xml version="1.0" encoding="UTF-8"?>')
    [void]$sb.AppendLine('<prtg>')

    [void]$sb.Append((New-PrtgChannel -Channel 'Total Quarantined'    -Value $Metrics.Total))
    [void]$sb.Append((New-PrtgChannel -Channel 'Unprocessed'          -Value $Metrics.Unprocessed))
    [void]$sb.Append((New-PrtgChannel -Channel 'Release Pending'      -Value $Metrics.ReleasePending))
    [void]$sb.Append((New-PrtgChannel -Channel 'Expired Soon'         -Value $Metrics.ExpiredSoon))
    [void]$sb.Append((New-PrtgChannel -Channel 'High Confidence Phish' -Value $Metrics.HighConfPhish))
    [void]$sb.Append((New-PrtgChannel -Channel 'Phish'                -Value $Metrics.Phish))
    [void]$sb.Append((New-PrtgChannel -Channel 'Malware'              -Value $Metrics.Malware))
    [void]$sb.Append((New-PrtgChannel -Channel 'Spam'                 -Value $Metrics.Spam))
    [void]$sb.Append((New-PrtgChannel -Channel 'Bulk'                 -Value $Metrics.Bulk))
    [void]$sb.Append((New-PrtgChannel -Channel 'Transport Rule'       -Value $Metrics.TransportRule))
    [void]$sb.Append((New-PrtgChannel -Channel 'Policy Hits'          -Value $Metrics.PolicyCount))
    [void]$sb.Append((New-PrtgChannel -Channel 'Named Policy Hits'    -Value $Metrics.NamedPolicy))
    [void]$sb.Append((New-PrtgChannel -Channel 'Unique Recipients'    -Value $Metrics.UniqueRecipients))
    [void]$sb.Append((New-PrtgChannel -Channel 'Unique Senders'       -Value $Metrics.UniqueSenders))
    [void]$sb.Append((New-PrtgChannel -Channel 'New Last 24h'         -Value $Metrics.New24h))
    [void]$sb.Append((New-PrtgChannel -Channel 'New Last 7d'          -Value $Metrics.New7d))
    [void]$sb.Append((New-PrtgChannel -Channel 'Released Last 24h'    -Value $Metrics.Released24h))
    [void]$sb.Append((New-PrtgChannel -Channel 'Released Last 7d'     -Value $Metrics.Released7d))
    [void]$sb.Append((New-PrtgChannel -Channel 'Top 1 Count'          -Value $Metrics.Top1Count))
    [void]$sb.Append((New-PrtgChannel -Channel 'Top 2 Count'          -Value $Metrics.Top2Count))
    [void]$sb.Append((New-PrtgChannel -Channel 'Top 3 Count'          -Value $Metrics.Top3Count))

    $summary = ('Total={0} HiPhish={1} Malware={2} Pending={3} New24h={4} TopType={5}({6})' -f `
        $Metrics.Total, $Metrics.HighConfPhish, $Metrics.Malware, $Metrics.ReleasePending,
        $Metrics.New24h, $Metrics.Top1Type, $Metrics.Top1Count)
    [void]$sb.AppendLine(('  <text>{0}</text>' -f ([System.Security.SecurityElement]::Escape($summary))))
    [void]$sb.AppendLine('</prtg>')

    [Console]::Out.Write($sb.ToString())
}

function Write-PrtgError {
    param([Parameter(Mandatory)][string]$Message)
    Write-Log -Level ERROR -Message $Message
    $msg = [System.Security.SecurityElement]::Escape($Message)
    $xml = @"
<?xml version="1.0" encoding="UTF-8"?>
<prtg>
  <error>1</error>
  <text>$msg</text>
</prtg>
"@
    [Console]::Out.Write($xml)
}

# ------------------------------------------------------------------------------
# Interactive Setup
# ------------------------------------------------------------------------------
function Read-NonEmpty {
    param([Parameter(Mandatory)][string]$Prompt, [string]$Default, [switch]$Optional)
    while ($true) {
        $hint = if ($Default) { " [$Default]" } else { '' }
        $val = Read-Host -Prompt ("{0}{1}" -f $Prompt, $hint)
        if ([string]::IsNullOrWhiteSpace($val) -and $Default) { return $Default }
        if ([string]::IsNullOrWhiteSpace($val)) {
            if ($Optional) { return '' }
            Write-Host ' -> Value cannot be empty. Please try again.' -ForegroundColor Yellow
            continue
        }
        return $val.Trim()
    }
}

function Test-Guid {
    param([string]$v)
    $out = [ref]([guid]::Empty)
    return [guid]::TryParse($v, $out)
}

function Invoke-ImportProfile {
    param(
        [Parameter(Mandatory)][string]$JsonPath,
        [switch]$RemoveAfterImport
    )

    if (-not (Test-Path -LiteralPath $JsonPath)) {
        throw ("Profile JSON not found: {0}" -f $JsonPath)
    }
    $raw = Get-Content -LiteralPath $JsonPath -Raw -ErrorAction Stop
    $obj = $raw | ConvertFrom-Json -ErrorAction Stop

    $cfg = @{}
    foreach ($p in $obj.PSObject.Properties) { $cfg[$p.Name] = $p.Value }

    foreach ($k in 'TenantId','ClientId','Organization','CertificateThumbprint') {
        if (-not $cfg.ContainsKey($k) -or [string]::IsNullOrWhiteSpace([string]$cfg[$k])) {
            throw ("Profile JSON is missing required field '{0}'." -f $k)
        }
    }
    if (-not $cfg.ContainsKey('DefaultExpiredSoonDays')) { $cfg['DefaultExpiredSoonDays'] = 2 }

    # Optional: sanity-check cert presence locally; warn, don't fail.
    $thumb = ([string]$cfg['CertificateThumbprint']).Replace(' ','').ToUpper()
    $found = $null
    foreach ($store in @('LocalMachine\My','CurrentUser\My')) {
        try {
            $found = Get-ChildItem ("Cert:\{0}" -f $store) -ErrorAction SilentlyContinue |
                Where-Object { $_.Thumbprint -eq $thumb -and $_.HasPrivateKey } |
                Select-Object -First 1
            if ($found) { break }
        } catch {}
    }
    if (-not $found) {
        Write-Warning ("Certificate {0} was not found (with private key) in LocalMachine\My or CurrentUser\My on this host." -f $thumb)
    }

    Save-ProfileObject -Config $cfg -Path $Script:ProfilePath
    if (Test-Path -LiteralPath $Script:DraftPath) {
        Remove-Item -LiteralPath $Script:DraftPath -Force -ErrorAction SilentlyContinue
    }
    Write-Log -Level INFO -Message ("Profile imported non-interactively from {0}" -f $JsonPath)
    Write-Host ("Imported profile for tenant {0} / org {1}." -f $cfg['TenantId'], $cfg['Organization']) -ForegroundColor Green
    Write-Host ("Saved to: {0}" -f $Script:ProfilePath) -ForegroundColor Gray

    if ($RemoveAfterImport) {
        # Best-effort shred: overwrite once with zeros before delete so the
        # plaintext handoff JSON doesn't linger on disk.
        try {
            $len = (Get-Item -LiteralPath $JsonPath).Length
            if ($len -gt 0) {
                [System.IO.File]::WriteAllBytes($JsonPath, (New-Object byte[] $len))
            }
        } catch {}
        Remove-Item -LiteralPath $JsonPath -Force -ErrorAction SilentlyContinue
        Write-Host ("Removed handoff JSON: {0}" -f $JsonPath) -ForegroundColor Gray
    }
}

function Invoke-InteractiveSetup {
    Write-Host ''
    Write-Host '=========================================================' -ForegroundColor Cyan
    Write-Host '  PRTG Defender Quarantine Sensor  -  Interactive Setup  ' -ForegroundColor Cyan
    Write-Host '=========================================================' -ForegroundColor Cyan
    Write-Host ''
    Write-Host 'This wizard configures certificate-based Exchange Online'
    Write-Host 'app-only authentication and saves an encrypted profile at:'
    Write-Host ('  ' + $Script:ProfilePath) -ForegroundColor Gray
    Write-Host 'Encryption: Windows DPAPI (LocalMachine scope).'
    Write-Host ''

    # Preload existing or draft for easy re-run
    $existing = Import-ProfileObject -Path $Script:ProfilePath
    if ($null -eq $existing) { $existing = Import-ProfileObject -Path $Script:DraftPath }
    if ($null -eq $existing) { $existing = @{} }

    # ---- Tenant ID ----
    while ($true) {
        $tenantId = Read-NonEmpty -Prompt 'Entra Tenant ID (GUID)' -Default ([string]$existing['TenantId'])
        if (Test-Guid $tenantId) { break }
        Write-Host ' -> Not a valid GUID. Example: 00000000-0000-0000-0000-000000000000' -ForegroundColor Yellow
    }

    # ---- Client ID ----
    while ($true) {
        $clientId = Read-NonEmpty -Prompt 'App (Client) ID of the Entra app registration' -Default ([string]$existing['ClientId'])
        if (Test-Guid $clientId) { break }
        Write-Host ' -> Not a valid GUID. Example: 11111111-1111-1111-1111-111111111111' -ForegroundColor Yellow
    }

    # ---- Organization ----
    while ($true) {
        $org = Read-NonEmpty -Prompt 'Exchange organisation (e.g. contoso.onmicrosoft.com)' -Default ([string]$existing['Organization'])
        if ($org -match '^[\w.-]+\.[A-Za-z]{2,}$') { break }
        Write-Host ' -> That does not look like a domain. Example: contoso.onmicrosoft.com' -ForegroundColor Yellow
    }

    # ---- Certificate thumbprint ----
    Write-Host ''
    Write-Host 'Available certificates with a private key (LocalMachine\My and CurrentUser\My):' -ForegroundColor Gray
    Write-Host 'Tip: for unattended PRTG runs, the private key should live in LocalMachine\My' -ForegroundColor DarkGray
    Write-Host '     and be readable by the PRTG Probe service account.' -ForegroundColor DarkGray
    $certRows = @()
    foreach ($storeLabel in @('LocalMachine\My','CurrentUser\My')) {
        try {
            Get-ChildItem ("Cert:\{0}" -f $storeLabel) -ErrorAction SilentlyContinue |
                Where-Object { $_.HasPrivateKey } |
                ForEach-Object {
                    $certRows += [pscustomobject]@{
                        Store      = $storeLabel
                        Thumbprint = $_.Thumbprint
                        Subject    = $_.Subject
                        NotAfter   = $_.NotAfter
                    }
                }
        } catch {}
    }
    if ($certRows.Count -gt 0) {
        $certRows | Sort-Object NotAfter -Descending |
            Format-Table -AutoSize -Property Store, Thumbprint, Subject, NotAfter | Out-Host
    } else {
        Write-Host ' (no certificates with a private key were found in either store)' -ForegroundColor Yellow
    }

    while ($true) {
        $tp = Read-NonEmpty -Prompt 'Certificate Thumbprint' -Default ([string]$existing['CertificateThumbprint'])
        $tp = ($tp -replace '\s','').ToUpperInvariant()
        $cert = Get-LocalCertificate -Thumbprint $tp
        if ($null -eq $cert) {
            Write-Host (' -> Certificate {0} not found in LocalMachine\My or CurrentUser\My.' -f $tp) -ForegroundColor Yellow
            $c = Read-Host 'Continue anyway? (y/N)'
            if ($c -match '^(y|yes)$') { break } else { continue }
        }
        if (-not $cert.HasPrivateKey) {
            Write-Host ' -> Certificate has no private key accessible. PRTG probe service will fail.' -ForegroundColor Yellow
            $c = Read-Host 'Continue anyway? (y/N)'
            if ($c -match '^(y|yes)$') { break } else { continue }
        }
        if ($cert.NotAfter -lt (Get-Date)) {
            Write-Host (' -> Certificate expired {0}.' -f $cert.NotAfter) -ForegroundColor Yellow
            continue
        }
        Write-Host (' -> OK: {0}, expires {1}' -f $cert.Subject, $cert.NotAfter) -ForegroundColor Green
        break
    }

    # ---- Optional defaults ----
    $defExpired = if ($existing.ContainsKey('DefaultExpiredSoonDays')) { [string]$existing['DefaultExpiredSoonDays'] } else { '2' }
    $expiredInput = Read-NonEmpty -Prompt 'Default ExpiredSoonDays (0 to disable)' -Default $defExpired -Optional
    $expiredVal = 0
    [int]::TryParse($expiredInput, [ref]$expiredVal) | Out-Null

    $cfg = @{
        TenantId               = $tenantId
        ClientId               = $clientId
        Organization           = $org
        CertificateThumbprint  = $tp
        DefaultExpiredSoonDays = $expiredVal
        CreatedUtc             = (Get-Date).ToUniversalTime().ToString('o')
        Version                = $Script:ScriptVersion
    }

    try {
        Save-ProfileObject -Config $cfg -Path $Script:DraftPath
        Write-Host ''
        Write-Host 'Saved encrypted draft. Validating connection to Exchange Online...' -ForegroundColor Cyan
    } catch {
        Write-Host ('Warning: could not save draft: {0}' -f $_.Exception.Message) -ForegroundColor Yellow
    }

    # Ensure module
    if (-not (Initialize-ExoModule -AllowInstall)) {
        throw 'ExchangeOnlineManagement module is not available and could not be installed. Run "Install-Module ExchangeOnlineManagement -Scope AllUsers" from a machine with internet, or use -ExportPackage / -ImportPackage.'
    }

    try {
        Connect-EXO -Config $cfg
        try {
            Write-Host ''
            Write-Host ('Pulling a preview of quarantine data (up to {0} pages x {1} messages)...' -f `
                $Script:PreviewMaxPages, $Script:PageSize) -ForegroundColor Cyan

            $previewMsgs = Get-AllQuarantineMessage -MaxPages $Script:PreviewMaxPages
            $previewMetrics = Get-QuarantineMetrics -Messages $previewMsgs -ExpiredSoonDays $expiredVal

            Write-Host ''
            Write-Host ' -> Validation OK. Computed preview metrics:' -ForegroundColor Green
            Write-Host '----------------------------------------------------------------'
            $previewMetrics | Format-List Total, Unprocessed, ReleasePending, ExpiredSoon,
                HighConfPhish, Phish, Malware, Spam, Bulk, TransportRule,
                PolicyCount, NamedPolicy, UniqueRecipients, UniqueSenders,
                New24h, New7d, Released24h, Released7d | Out-Host

            $topRows = @()
            foreach ($pair in @(
                @{ Rank=1; Name=$previewMetrics.Top1Type; Count=$previewMetrics.Top1Count },
                @{ Rank=2; Name=$previewMetrics.Top2Type; Count=$previewMetrics.Top2Count },
                @{ Rank=3; Name=$previewMetrics.Top3Type; Count=$previewMetrics.Top3Count })) {
                if (-not [string]::IsNullOrEmpty([string]$pair.Name)) {
                    $topRows += [pscustomobject]@{ Rank=$pair.Rank; MessageType=$pair.Name; Count=$pair.Count }
                }
            }
            if ($topRows.Count -gt 0) {
                Write-Host 'Top quarantine message types in preview:' -ForegroundColor Cyan
                $topRows | Format-Table -AutoSize Rank, MessageType, Count | Out-Host
            }

            if ($previewMsgs.Count -ge ($Script:PreviewMaxPages * $Script:PageSize)) {
                Write-Host (' NOTE: preview hit the cap of {0} messages; real sensor runs will page up to {1}.' -f `
                    ($Script:PreviewMaxPages * $Script:PageSize),
                    ($Script:MaxPages * $Script:PageSize)) -ForegroundColor Yellow
            }
        } finally {
            Disconnect-EXOSafe
        }
    } catch {
        Write-Host ''
        Write-Host ('Validation FAILED: {0}' -f $_.Exception.Message) -ForegroundColor Red
        Write-Host 'Encrypted draft kept at:' -ForegroundColor Yellow
        Write-Host ('  {0}' -f $Script:DraftPath) -ForegroundColor Gray
        Write-Host 'Common causes:' -ForegroundColor Yellow
        Write-Host ' * Missing Exchange RBAC role (Security Reader / Quarantine) for the service principal.'
        Write-Host ' * Missing application permission Exchange.ManageAsApp (admin consent).'
        Write-Host ' * Certificate public key not uploaded to the app registration.'
        Write-Host ' * Organisation value does not match the tenant default domain.'
        throw
    }

    Save-ProfileObject -Config $cfg -Path $Script:ProfilePath
    if (Test-Path -LiteralPath $Script:DraftPath) {
        Remove-Item -LiteralPath $Script:DraftPath -Force -ErrorAction SilentlyContinue
    }
    $scriptFile = if ($PSCommandPath) { $PSCommandPath } else { $MyInvocation.MyCommand.Path }
    $scriptName = if ($scriptFile) { [System.IO.Path]::GetFileName($scriptFile) } else { 'Get-DefenderQuarantinePrtg.ps1' }

    Write-Host ''
    Write-Host '================================================================' -ForegroundColor Green
    Write-Host '  Setup complete. Sensor is ready for PRTG.' -ForegroundColor Green
    Write-Host '================================================================' -ForegroundColor Green
    Write-Host ('Encrypted profile : {0}' -f $Script:ProfilePath) -ForegroundColor Gray
    Write-Host ('Log directory     : {0}' -f $Script:LogDir)     -ForegroundColor Gray
    Write-Host ''
    Write-Host 'Configure a PRTG EXE/Script Advanced sensor with:' -ForegroundColor Cyan
    Write-Host ('  EXE/Script : {0}' -f $scriptName) -ForegroundColor Gray
    if ($expiredVal -gt 0) {
        Write-Host ('  Parameters : -ExpiredSoonDays {0}' -f $expiredVal) -ForegroundColor Gray
    } else {
        Write-Host  '  Parameters : (none required)'                     -ForegroundColor Gray
    }
    Write-Host  '  Mutex name : DefenderQuarantine'                      -ForegroundColor Gray
    Write-Host  '  Timeout    : 300 seconds'                             -ForegroundColor Gray
    Write-Host  '  Interval   : 5 - 15 minutes'                          -ForegroundColor Gray
    Write-Host ''
}

# ------------------------------------------------------------------------------
# Offline package
# ------------------------------------------------------------------------------
function Invoke-ExportPackage {
    param([string]$DestPath)

    if ([string]::IsNullOrWhiteSpace($DestPath)) { $DestPath = (Get-Location).Path }
    if (-not (Test-Path -LiteralPath $DestPath)) {
        New-Item -ItemType Directory -Path $DestPath -Force | Out-Null
    }

    $tmp = Join-Path $env:TEMP ('DefQuarPkg_{0}' -f ([guid]::NewGuid().ToString('N')))
    New-Item -ItemType Directory -Path $tmp -Force | Out-Null
    try {
        $scriptPath = $PSCommandPath
        if (-not $scriptPath) { $scriptPath = $MyInvocation.MyCommand.Path }
        if (-not $scriptPath -or -not (Test-Path -LiteralPath $scriptPath)) {
            throw 'Could not determine current script path for export.'
        }
        Copy-Item -LiteralPath $scriptPath -Destination (Join-Path $tmp 'Get-DefenderQuarantinePrtg.ps1') -Force

        # Bundle README.md if it's beside the script (preferred full runbook).
        $scriptDir = Split-Path -Parent $scriptPath
        $readmeMd  = Join-Path $scriptDir 'README.md'
        if (Test-Path -LiteralPath $readmeMd) {
            Copy-Item -LiteralPath $readmeMd -Destination (Join-Path $tmp 'README.md') -Force
            Write-Host 'Bundled README.md (full operator runbook).' -ForegroundColor Green
        }

        # Always write a small QUICKSTART.txt for bare-bones guidance at the
        # top level of the zip - works without a Markdown reader.
        $quick = @'
PRTG Defender Quarantine Sensor - Offline Package
=================================================
Contents:
  Get-DefenderQuarantinePrtg.ps1   - the sensor script
  README.md                        - full operator runbook (if bundled)
  Modules\ExchangeOnlineManagement - saved PSGallery module (if bundled)
  QUICKSTART.txt                   - this file

Install on an offline PRTG probe:
  1) Copy Get-DefenderQuarantinePrtg.ps1 to:
       C:\Program Files (x86)\PRTG Network Monitor\Custom Sensors\EXEXML\
  2) If Modules\ExchangeOnlineManagement is present, copy it to:
       C:\Program Files\WindowsPowerShell\Modules\ExchangeOnlineManagement
  3) Ensure the app-registration certificate (private key) is installed in
       LocalMachine\My and readable by the PRTG Probe service account.
  4) Run the first-time configuration as an Administrator:
       powershell -ExecutionPolicy Bypass -File Get-DefenderQuarantinePrtg.ps1 -Setup
  5) Configure a PRTG EXE/Script Advanced sensor pointing at the script.

See README.md for the full operator runbook (prerequisites, app registration,
certificate lifecycle, sensor settings, recommended alert thresholds,
troubleshooting matrix, changelog).
'@
        $quick | Set-Content -LiteralPath (Join-Path $tmp 'QUICKSTART.txt') -Encoding UTF8

        # Bundle the module if available
        try {
            $modDir = Join-Path $tmp 'Modules'
            New-Item -ItemType Directory -Path $modDir -Force | Out-Null
            if (Get-Command Save-Module -ErrorAction SilentlyContinue) {
                Save-Module -Name ExchangeOnlineManagement -Path $modDir -Force -ErrorAction Stop
                Write-Host 'Bundled ExchangeOnlineManagement via Save-Module.' -ForegroundColor Green
            } else {
                $m = Test-ExoModule
                if ($m) {
                    Copy-Item -LiteralPath $m.ModuleBase -Destination (Join-Path $modDir 'ExchangeOnlineManagement') -Recurse -Force
                    Write-Host 'Bundled installed ExchangeOnlineManagement by copy.' -ForegroundColor Green
                } else {
                    Write-Host 'ExchangeOnlineManagement not bundled (not available locally and Save-Module unavailable).' -ForegroundColor Yellow
                }
            }
        } catch {
            Write-Host ('Warning: could not bundle module: {0}' -f $_.Exception.Message) -ForegroundColor Yellow
        }

        $zipPath = Join-Path $DestPath 'DefenderQuarantinePRTG.zip'
        if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [System.IO.Compression.ZipFile]::CreateFromDirectory($tmp, $zipPath)
        Write-Host ('Package written to: {0}' -f $zipPath) -ForegroundColor Green
    } finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Invoke-ImportPackage {
    param([Parameter(Mandatory)][string]$SourceZip)

    if (-not (Test-Path -LiteralPath $SourceZip)) {
        throw ("Package not found: {0}" -f $SourceZip)
    }

    $stage = Join-Path $env:TEMP ('DefQuarImp_{0}' -f ([guid]::NewGuid().ToString('N')))
    New-Item -ItemType Directory -Path $stage -Force | Out-Null
    try {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [System.IO.Compression.ZipFile]::ExtractToDirectory($SourceZip, $stage)

        # Install module if packaged
        $pkgMod = Join-Path $stage 'Modules\ExchangeOnlineManagement'
        if (Test-Path -LiteralPath $pkgMod) {
            $dest = Join-Path $env:ProgramFiles 'WindowsPowerShell\Modules\ExchangeOnlineManagement'
            if (Test-Path -LiteralPath $dest) {
                Write-Host ('Existing module dir found, replacing: {0}' -f $dest) -ForegroundColor Yellow
                Remove-Item -LiteralPath $dest -Recurse -Force -ErrorAction Stop
            }
            Copy-Item -LiteralPath $pkgMod -Destination $dest -Recurse -Force
            Write-Host ('Installed ExchangeOnlineManagement to {0}' -f $dest) -ForegroundColor Green
        } else {
            Write-Host 'Package does not include ExchangeOnlineManagement module.' -ForegroundColor Yellow
        }

        # Copy script (and README.md, if present) to PRTG custom sensors dir.
        $prtgDir = 'C:\Program Files (x86)\PRTG Network Monitor\Custom Sensors\EXEXML'
        $srcScript = Join-Path $stage 'Get-DefenderQuarantinePrtg.ps1'
        $srcReadme = Join-Path $stage 'README.md'
        if (Test-Path -LiteralPath $srcScript) {
            if (Test-Path -LiteralPath $prtgDir) {
                Copy-Item -LiteralPath $srcScript -Destination (Join-Path $prtgDir 'Get-DefenderQuarantinePrtg.ps1') -Force
                Write-Host ('Script installed to {0}' -f $prtgDir) -ForegroundColor Green
                if (Test-Path -LiteralPath $srcReadme) {
                    Copy-Item -LiteralPath $srcReadme -Destination (Join-Path $prtgDir 'README.md') -Force
                    Write-Host ('README.md installed beside the script.') -ForegroundColor Green
                }
            } else {
                Write-Host ('PRTG EXEXML directory not found at {0}. Copy the script manually.' -f $prtgDir) -ForegroundColor Yellow
            }
        }

        Write-Host ''
        Write-Host 'Import complete. Next step: run -Setup to configure credentials.' -ForegroundColor Cyan
    } finally {
        Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# ==============================================================================
# MAIN
# ==============================================================================
try {
    Initialize-LogDirectory
    Invoke-LogRotation

    Write-Log -Level INFO -Message ("=== Start (v{0}) mode={1} PS={2} user={3} ===" -f `
        $Script:ScriptVersion,
        $PSCmdlet.ParameterSetName,
        $PSVersionTable.PSVersion,
        ([System.Security.Principal.WindowsIdentity]::GetCurrent().Name))

    switch ($PSCmdlet.ParameterSetName) {
        'ExportPackage' {
            Invoke-ExportPackage -DestPath $ExportPath
            exit 0
        }
        'ImportPackage' {
            Invoke-ImportPackage -SourceZip $PackagePath
            exit 0
        }
        'ImportProfile' {
            Invoke-ImportProfile -JsonPath $ProfileJsonPath -RemoveAfterImport:$RemoveAfterImport
            exit 0
        }
        'Setup' {
            Invoke-InteractiveSetup
            exit 0
        }
        default {
            $cfg = Import-ProfileObject -Path $Script:ProfilePath
            if (-not (Test-ProfileValid $cfg)) {
                $isInteractive = [Environment]::UserInteractive -and ($null -ne $Host.UI.RawUI) -and `
                                 -not [Console]::IsInputRedirected
                if ($isInteractive) {
                    Write-Host 'No valid profile found. Launching first-run setup...' -ForegroundColor Yellow
                    Invoke-InteractiveSetup
                    # A human launched this, not the PRTG probe. Exit cleanly without
                    # emitting PRTG XML; the next scheduled PRTG poll will produce XML.
                    Write-Host ''
                    Write-Host 'Setup complete. The next scheduled PRTG poll will emit metrics XML.' -ForegroundColor Green
                    exit 0
                } else {
                    Write-PrtgError -Message 'No valid profile. Run the script once interactively with -Setup on the PRTG probe host.'
                    exit 2
                }
            }

            if ($ExpiredSoonDays -eq 0 -and $cfg.ContainsKey('DefaultExpiredSoonDays')) {
                try { $ExpiredSoonDays = [int]$cfg['DefaultExpiredSoonDays'] } catch {}
            }

            if (-not (Initialize-ExoModule -AllowInstall)) {
                Write-PrtgError -Message 'ExchangeOnlineManagement module is missing and could not be auto-installed. Either run -Setup on this host, import an offline package with -ImportPackage, or drop a Modules\ExchangeOnlineManagement tree beside the script.'
                exit 2
            }

            try {
                Connect-EXO -Config $cfg
                $msgs = Get-AllQuarantineMessage
                $metrics = Get-QuarantineMetrics -Messages $msgs -ExpiredSoonDays $ExpiredSoonDays
                Write-PrtgOutput -Metrics $metrics
                Write-Log -Level INFO -Message ("Success: Total={0} Phish={1} Malware={2} Pending={3}" -f `
                    $metrics.Total, $metrics.Phish, $metrics.Malware, $metrics.ReleasePending)
                exit 0
            } finally {
                Disconnect-EXOSafe
            }
        }
    }
} catch {
    $err = $_
    $msg = $err.Exception.Message
    Write-Log -Level ERROR -Message ("Fatal: {0}`n{1}" -f $msg, $err.ScriptStackTrace)
    # Only emit PRTG XML when actually running as a sensor (default param set).
    # The 'Run' name is nominal; the default set is used for the sensor path.
    if ($PSCmdlet.ParameterSetName -eq 'Run' -or [string]::IsNullOrEmpty($PSCmdlet.ParameterSetName)) {
        Write-PrtgError -Message $msg
        exit 2
    } else {
        Write-Error $err
        exit 1
    }
}
