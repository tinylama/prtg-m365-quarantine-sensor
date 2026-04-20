<#
.SYNOPSIS
    One-shot Azure / Entra ID + Exchange Online bootstrap for the
    PRTG Defender Quarantine sensor.

.DESCRIPTION
    Automates the manual "portal clicking" setup documented in README.md:

      1. Signs you in via OAuth 2.0 device-code flow (no Microsoft.Graph
         PowerShell SDK required - just HTTPS). You enter a short code at
         microsoft.com/devicelogin on any browser.
      2. Creates (or reuses) an Entra ID App Registration and service
         principal via the Microsoft Graph REST API.
      3. Adds application permission
           Office 365 Exchange Online  ->  Exchange.ManageAsApp
         and grants tenant-wide admin consent (appRoleAssignments).
      4. Creates (or reuses) a self-signed certificate, uploads the public
         key to the app (keyCredentials), and installs the private key in
         LocalMachine\My on this host so the PRTG probe can use it.
      5. Connects to Exchange Online and assigns an RBAC management role
         (default: "Security Reader") to the new service principal so that
         Get-QuarantineMessage works app-only.
      6. Validates the pipeline end-to-end (cert -> EXO app-only connect ->
         Get-QuarantineMessage -PageSize 1).
      7. Emits a profile JSON that can be handed to the sensor via
           Get-DefenderQuarantinePrtg.ps1 -ImportProfile -ProfileJsonPath ...
         skipping the interactive wizard entirely.

    The helper is idempotent: rerunning it reuses existing app / cert / role
    assignments by default.

    Deliberately avoids Microsoft.Graph.* PowerShell modules. Those modules
    ship buggy Azure.Identity / Microsoft.Identity.Client assemblies that
    fail on Windows PowerShell 5.1 with the infamous
    "Method 'GetTokenAsync' ... does not have an implementation" error,
    and once loaded they cannot be unloaded without closing the session.
    This script talks to Graph over plain HTTPS via Invoke-RestMethod, so
    that entire class of error goes away.

.PARAMETER AppDisplayName
    Display name of the Entra ID app registration.
    Default: "PRTG-DefenderQuarantine".

.PARAMETER CertSubject
    Subject for the self-signed certificate when one has to be created.
    Default: "CN=PRTG-DefenderQuarantine".

.PARAMETER CertValidityYears
    Validity of the generated certificate in years (1-10). Default: 2.

.PARAMETER ExchangeRole
    Exchange RBAC role assigned to the service principal.
    Default: "Security Reader".

.PARAMETER Organization
    Exchange Online organisation (onmicrosoft.com or vanity domain).
    If omitted, detected from the signed-in tenant's initial domain.
    The parameter keeps the American spelling because it maps directly
    to Connect-ExchangeOnline's -Organization parameter.

.PARAMETER TenantId
    Tenant ID (GUID) or primary domain to sign into. If omitted, the
    device-code flow is started against /common and the tenant is
    resolved from the resulting id_token.

.PARAMETER ProfileOutPath
    Where to write the profile JSON. Default:
    "$env:ProgramData\PRTG\DefenderQuarantine\profile.import.json".

.PARAMETER InstallCertLocalMachine
    If set, installs the generated cert's private key into
    Cert:\LocalMachine\My on this host. Enabled by default.

.PARAMETER SkipValidation
    Skip the post-setup app-only EXO connection test.

.PARAMETER OverwriteProfile
    Overwrite an existing profile JSON at -ProfileOutPath.

.PARAMETER Unregister
    Tear-down mode. Instead of provisioning, enumerate every object the
    bootstrap normally creates (Exchange RBAC role assignment, admin
    consent, service principal, app registration, and optionally the
    local certificate + handoff JSON) and prompt for each one
    individually before removing it. Safe to run multiple times -
    anything already missing is skipped with an informational note.

.PARAMETER RemoveCertificate
    Only honoured with -Unregister. Additionally offer to remove the
    matching self-signed certificate from `Cert:\LocalMachine\My` and
    `Cert:\CurrentUser\My`. Removing from LocalMachine requires an
    elevated session. Off by default to avoid orphaning anything else
    that happens to use the same cert subject.

.PARAMETER RemoveProfileFile
    Only honoured with -Unregister. Auto-answers "yes" to the sensor
    profile (profile.dat / profile.draft.dat) deletion prompt without
    requiring the global -Force. You will still be prompted for every
    other teardown step. -Force remains a stronger switch that
    auto-approves all prompts.

.PARAMETER Force
    Skip every "Remove X? [y/N]" confirmation prompt. Use only for
    scripted teardown. Still respects -WhatIf when combined.

.EXAMPLE
    .\Initialize-DefenderQuarantineAzure.ps1

    Runs device-code sign-in, creates everything with defaults, and
    writes profile.import.json you can pipe into the sensor.

.EXAMPLE
    .\Initialize-DefenderQuarantineAzure.ps1 `
        -AppDisplayName 'PRTG-Quarantine-Prod' `
        -ExchangeRole   'View-Only Recipients' `
        -TenantId       'contoso.onmicrosoft.com' `
        -ProfileOutPath 'C:\Temp\prtg-quarantine.json'

.NOTES
    Required admin roles in the tenant for the signed-in user:
      - Application Administrator (or Global Administrator) for app + consent
      - Exchange Administrator (or Global Administrator) for the RBAC role

    Required PowerShell modules (auto-installed to CurrentUser if missing):
      - ExchangeOnlineManagement (for the RBAC step and validation only)

    Requires PowerShell 5.1 or later. Windows only (uses
    New-SelfSignedCertificate / LocalMachine cert store).
#>

#Requires -Version 5.1

[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost','')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingEmptyCatchBlock','')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions','')]
# Ephemeral, randomly-generated PFX transport password used only to hand the cert from
# CurrentUser\My to LocalMachine\My on the same host. No secret is ever persisted.
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingConvertToSecureStringWithPlainText','')]
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [string]$AppDisplayName        = 'PRTG-DefenderQuarantine',
    [string]$CertSubject           = 'CN=PRTG-DefenderQuarantine',
    [ValidateRange(1,10)]
    [int]$CertValidityYears        = 2,
    [string]$ExchangeRole          = 'Security Reader',
    [string]$Organization,
    [string]$TenantId,
    [string]$ProfileOutPath        = (Join-Path $env:ProgramData 'PRTG\DefenderQuarantine\profile.import.json'),
    [bool]$InstallCertLocalMachine = $true,
    [switch]$SkipValidation,
    [switch]$OverwriteProfile,
    [switch]$Unregister,
    [switch]$RemoveCertificate,
    [switch]$RemoveProfileFile,
    [switch]$Force,
    # Optional override for the public client used to acquire the EXO
    # admin device-code token. Leave empty to use the built-in fallback
    # list (EXO v3 REST PS -> legacy RPS). Point at a public client app
    # with delegated user_impersonation on Office 365 Exchange Online if
    # your tenant has blocked the first-party defaults.
    [string]$ExoClientId,
    # Skip the script's Exchange RBAC assignment attempt entirely. Use
    # this when you have already given the service principal the
    # equivalent rights yourself - either via a direct role assignment
    # (New-ManagementRoleAssignment -App ...) or, more commonly, by
    # adding the service principal as a member of a role group that
    # carries the Security Reader (or equivalent) role. The rest of
    # the bootstrap (cert, consent, validation) still runs.
    [switch]$SkipRbacAssignment
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# ------------------------------------------------------------------------------
# Constants
# ------------------------------------------------------------------------------

# Office 365 Exchange Online first-party app; the app role we need is on it.
$Script:ExoAppId             = '00000002-0000-0ff1-ce00-000000000000'
# Exchange.ManageAsApp application-permission id on that resource.
$Script:ExoManageAsAppRoleId = 'dc50a0fb-09a3-484d-be87-e023b12c6440'

# Microsoft-owned public client app used by the Microsoft.Graph PowerShell
# SDK itself. Pre-consented for Graph in every tenant that has ever used
# the SDK; needs no app registration on the customer's side.
$Script:DeviceCodeClientId   = '14d82eec-204b-4c2f-b7e8-296a70dab67e'

$Script:GraphBase            = 'https://graph.microsoft.com'
$Script:LoginBase            = 'https://login.microsoftonline.com'
$Script:GraphScopes          = @(
    'https://graph.microsoft.com/Application.ReadWrite.All',
    'https://graph.microsoft.com/AppRoleAssignment.ReadWrite.All',
    'https://graph.microsoft.com/Directory.Read.All',
    'offline_access'
)

# ------------------------------------------------------------------------------
# UX helpers
# ------------------------------------------------------------------------------

function Write-Step {
    param([string]$Text)
    Write-Host ''
    Write-Host ('==> ' + $Text) -ForegroundColor Cyan
}

function Test-IsElevated {
    try {
        $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        $pr = New-Object System.Security.Principal.WindowsPrincipal($id)
        return $pr.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

function Test-GraphNotFound {
    # Detect "resource is already gone" from a Graph error message. We
    # treat this as a successful idempotent delete rather than a failure
    # during -Unregister, since the whole point of teardown is "make sure
    # it's not there" and partial previous runs, eventual-consistency
    # lag, or cascade deletes from the service principal can all leave
    # us DELETEing something that no longer exists.
    param([Parameter(Mandatory)][string]$Message)
    return ($Message -match '\b404\b' -or
            $Message -match 'Request_ResourceNotFound' -or
            $Message -match 'does not exist or one of its queried reference-property objects')
}

function Invoke-IdempotentGraphDelete {
    # Robust DELETE with verification:
    #   * On success  -> Deleted=$true,  AlreadyGone=$false.
    #   * On 404      -> do NOT just trust it. Graph occasionally returns
    #                    404 from a stale write replica even when the
    #                    resource exists (the read replica that served our
    #                    earlier GET sees it, the write replica that got
    #                    the DELETE doesn't). We GET the resource to
    #                    confirm. If it really is gone, that's idempotent
    #                    success. If it's still there, we retry DELETE
    #                    with back-off up to MaxRetries times.
    #   * Other errors -> re-thrown so the caller sees them.
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$AccessToken,
        [int]$MaxRetries = 4
    )

    for ($attempt = 1; $attempt -le $MaxRetries; $attempt++) {
        try {
            Invoke-GraphRequest -Method DELETE -Path $Path -AccessToken $AccessToken | Out-Null
            return @{ Deleted = $true; AlreadyGone = $false; Verified = $true }
        } catch {
            $deleteErr = $_.Exception.Message
            if (-not (Test-GraphNotFound -Message $deleteErr)) { throw }

            # DELETE said 404. Confirm with a GET before trusting it.
            $stillExists = $false
            try {
                Invoke-GraphRequest -Method GET -Path $Path -AccessToken $AccessToken | Out-Null
                $stillExists = $true
            } catch {
                if (Test-GraphNotFound -Message $_.Exception.Message) {
                    return @{ Deleted = $true; AlreadyGone = $true; Verified = $true }
                }
                throw
            }

            if ($stillExists -and $attempt -lt $MaxRetries) {
                $sleep = [Math]::Min(15, [Math]::Pow(2, $attempt))
                Write-Host ("  DELETE returned 404 but resource still exists (eventual-consistency lag); retrying in {0:N1}s (attempt {1}/{2})..." -f $sleep, ($attempt + 1), $MaxRetries) -ForegroundColor DarkYellow
                Start-Sleep -Seconds $sleep
                continue
            }

            if ($stillExists) {
                throw ("Graph DELETE {0} kept returning 404 while the resource is still visible via GET. This usually means the signed-in account lacks permission to delete this object (Application Administrator / Cloud Application Administrator / Global Administrator, or an explicit owner), and Graph is returning 404 instead of 403. Grant one of those roles to the account and re-run with -Unregister." -f $Path)
            }
        }
    }
    throw ("Graph DELETE {0} could not be verified as deleted after {1} attempts." -f $Path, $MaxRetries)
}

function Connect-ExoInteractiveViaDeviceCode {
    # The built-in interactive flows inside Connect-ExchangeOnline (WAM
    # broker OR embedded browser) silently fail on a depressing number
    # of hosts - RDP sessions, Server Core, hosts with no default
    # browser, missing WebView2 runtime, broken WAM broker, locked-down
    # endpoints. Both failure modes look the same to the user: no window
    # ever renders, and the cmdlet returns "User canceled authentication"
    # or just blocks forever.
    #
    # Workaround: acquire an EXO access token OURSELVES via OAuth 2.0
    # device code and hand it to Connect-ExchangeOnline via -AccessToken.
    # No UI is launched at all - a second short code appears right in
    # the console.
    #
    # Client ID selection is HARD because Microsoft's history of EXO
    # public clients is a graveyard:
    #
    #   * a0c73c16-a7e3-4564-9a95-2bdf47383716  "Exchange Online Remote
    #     PowerShell" (RPS). Disabled tenant-side in most tenants as
    #     part of the RPS deprecation - returns AADSTS7000112
    #     "unauthorized_client ... is disabled".
    #   * fb78d390-0c51-40cd-8e17-fdbfab77341b  "Microsoft Exchange
    #     REST API Based PowerShell" - the client the current EXO v3
    #     module uses for its own MSAL sign-in. Pre-consented for
    #     Exchange admin delegated scopes. This is our primary choice.
    #   * 1950a258-227b-4e31-a9cf-717495945fc2  "Microsoft Azure
    #     PowerShell" - works for device code but `.default` does NOT
    #     include Exchange admin scopes in most tenants, so the token
    #     is accepted but cmdlets return "UnAuthorized".
    #
    # We walk these in order until one works, letting the user override
    # via -ExoClientId if their tenant needs something different.
    param(
        [Parameter(Mandatory)][string]$TenantId,
        [Parameter(Mandatory)][string]$Organization,
        [string]$OverrideClientId
    )

    $candidates = @()
    if ($OverrideClientId) { $candidates += $OverrideClientId }
    $candidates += 'fb78d390-0c51-40cd-8e17-fdbfab77341b'  # EXO v3 REST PS
    $candidates += 'a0c73c16-a7e3-4564-9a95-2bdf47383716'  # Legacy EXO RPS (usually disabled)
    $candidates = $candidates | Select-Object -Unique

    $tok       = $null
    $lastError = $null
    foreach ($clientId in $candidates) {
        Write-Host ("  Acquiring Exchange token using public client {0}..." -f $clientId) -ForegroundColor DarkGray
        try {
            $tok = Invoke-DeviceCodeFlow -Tenant $TenantId `
                -ClientId $clientId `
                -Scopes   @('https://outlook.office365.com/.default')
            break
        } catch {
            $lastError = $_.Exception.Message
            if ($lastError -match 'AADSTS7000112|unauthorized_client.*is disabled') {
                Write-Host ("  Client {0} is disabled in this tenant; trying next..." -f $clientId) -ForegroundColor DarkYellow
                continue
            }
            throw
        }
    }
    if (-not $tok) {
        throw ("Could not acquire an Exchange Online access token via any known public client. Last error: {0}. If your tenant has restricted first-party clients, pass -ExoClientId with the Application (client) ID of a public client that has 'Allow public client flows' enabled and delegated permission on https://outlook.office365.com." -f $lastError)
    }

    $upn = $null
    if ($tok -and $tok.PSObject.Properties['Account']) { $upn = $tok.Account }
    if (-not $upn) {
        throw 'Could not determine the signed-in UPN from the Exchange access token. Re-run the script and finish the device-code sign-in fully.'
    }

    Connect-ExchangeOnline `
        -AccessToken       $tok.AccessToken `
        -UserPrincipalName $upn `
        -Organization      $Organization `
        -ShowBanner:$false `
        -ErrorAction       Stop
}

function Write-Notice {
    # Prominent attention-getting block used before long or interactive steps
    # so the user knows another sign-in is about to open, or that a long
    # wait is normal.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost','')]
    param(
        [Parameter(Mandatory)][string]$Title,
        [string[]]$Lines = @()
    )
    Write-Host ''
    Write-Host '  +-------------------------------------------------------+' -ForegroundColor Yellow
    Write-Host ('  | {0,-53} |' -f $Title)                                   -ForegroundColor Yellow
    Write-Host '  +-------------------------------------------------------+' -ForegroundColor Yellow
    foreach ($l in $Lines) {
        # Word-wrap at 51 chars to fit inside the box.
        $remaining = $l
        while ($remaining.Length -gt 51) {
            $cut = $remaining.LastIndexOf(' ', [Math]::Min(51, $remaining.Length - 1))
            if ($cut -le 0) { $cut = 51 }
            Write-Host ('  | {0,-53} |' -f $remaining.Substring(0, $cut)) -ForegroundColor Gray
            $remaining = $remaining.Substring($cut).TrimStart()
        }
        Write-Host ('  | {0,-53} |' -f $remaining) -ForegroundColor Gray
    }
    Write-Host '  +-------------------------------------------------------+' -ForegroundColor Yellow
    Write-Host ''
}

function Start-ProgressHeartbeat {
    # Runs a background thread (Runspace) that prints "  ... still working
    # (Ns elapsed)" every $IntervalSec seconds until Stop-ProgressHeartbeat
    # is called. Use around a long blocking call (Connect-ExchangeOnline)
    # where we cannot interleave output from the main thread.
    #
    # Jobs would not work here - Connect-ExchangeOnline establishes a REST
    # session that is bound to the PowerShell process; if we ran it in a job
    # the session would die when the job did. So we run the real call on the
    # main thread and just emit progress from a separate runspace.
    param(
        [string]$Label       = 'Working',
        [int]$IntervalSec    = 10,
        [int]$FirstDelaySec  = 10
    )
    $ps = [PowerShell]::Create()
    $null = $ps.AddScript({
        param($label, $intervalSec, $firstDelaySec)
        Start-Sleep -Seconds $firstDelaySec
        $sw = [Diagnostics.Stopwatch]::StartNew()
        while ($true) {
            [Console]::Error.WriteLine(('  ... {0}, still working ({1:N0}s elapsed)' -f $label, $sw.Elapsed.TotalSeconds))
            Start-Sleep -Seconds $intervalSec
        }
    }).AddArgument($Label).AddArgument($IntervalSec).AddArgument($FirstDelaySec)
    $handle = $ps.BeginInvoke()
    return [pscustomobject]@{ PowerShell = $ps; Handle = $handle }
}

function Stop-ProgressHeartbeat {
    param($Heartbeat)
    if (-not $Heartbeat) { return }
    try { $Heartbeat.PowerShell.Stop()    } catch {}
    try { $Heartbeat.PowerShell.Dispose() } catch {}
}

function Confirm-Action {
    # Uniform per-step confirmation prompt used by -Unregister. Returns $true
    # if the caller should proceed with the destructive action.
    #
    # Precedence:
    #   1. -WhatIf (inherited via $WhatIfPreference) -> log intent, skip.
    #   2. -Force                                    -> proceed silently.
    #   3. Interactive                               -> "Remove X? [y/N]". Default No.
    #
    # PSScriptAnalyzer flags 'Confirm-Action' as an unapproved verb; we accept
    # that - this is a local helper, not exported.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseApprovedVerbs','')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost','')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Target,
        [Parameter(Mandatory)][string]$Action,
        [switch]$ForceFlag
    )
    if ($WhatIfPreference) {
        Write-Host ("  [what-if] {0} -> {1}" -f $Action, $Target) -ForegroundColor DarkCyan
        return $false
    }
    if ($ForceFlag) {
        Write-Host ("  [force] {0}: {1}" -f $Action, $Target) -ForegroundColor DarkGray
        return $true
    }
    Write-Host ''
    Write-Host ("  {0}" -f $Action)           -ForegroundColor Yellow
    Write-Host ("    Target: {0}" -f $Target) -ForegroundColor Gray
    $answer = Read-Host -Prompt '  Proceed? [y/N]'
    if ($answer -and $answer.Trim() -match '^(y|yes)$') { return $true }
    Write-Host '  Skipped.' -ForegroundColor DarkGray
    return $false
}

# ------------------------------------------------------------------------------
# Preflight
# ------------------------------------------------------------------------------

function Test-NetReachable {
    param([Parameter(Mandatory)][string]$HostName,[int]$Port = 443,[int]$TimeoutMs = 2500)
    try {
        $c = New-Object Net.Sockets.TcpClient
        $iar = $c.BeginConnect($HostName, $Port, $null, $null)
        $ok  = $iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)
        if ($ok -and $c.Connected) { $c.EndConnect($iar); $c.Close(); return $true }
        try { $c.Close() } catch {}
        return $false
    } catch { return $false }
}

function Assert-NoStaleGraphSdk {
    # If a prior failed run loaded the buggy Microsoft.Graph.Authentication.Core
    # assembly into this AppDomain, every retry will throw "... cannot be
    # replaced". Detect it up front and ask for a fresh session.
    $loaded = [AppDomain]::CurrentDomain.GetAssemblies() |
        Where-Object { $_.FullName -like 'Microsoft.Graph.Authentication.Core,*' }
    if ($loaded) {
        throw ("Microsoft.Graph.Authentication.Core is already pinned into this PowerShell session " +
               "(version {0}) from an earlier run. Windows PowerShell 5.1 cannot unload it. " +
               "Close this window, open a fresh PowerShell, and re-run this script." -f ($loaded[0].GetName().Version))
    }
}

function Initialize-ExoModuleOnly {
    # The helper only needs ExchangeOnlineManagement; Graph is done over REST.
    try {
        [Net.ServicePointManager]::SecurityProtocol =
            [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    } catch {}

    if (Get-Module -ListAvailable -Name ExchangeOnlineManagement) {
        Import-Module ExchangeOnlineManagement -ErrorAction Stop | Out-Null
        return
    }
    Write-Host 'Installing ExchangeOnlineManagement (CurrentUser scope)...' -ForegroundColor Yellow
    if (-not (Get-PackageProvider -Name NuGet -ErrorAction SilentlyContinue)) {
        Install-PackageProvider -Name NuGet -Force -Scope CurrentUser -ErrorAction Stop | Out-Null
    }
    if ((Get-PSRepository -Name PSGallery -ErrorAction SilentlyContinue).InstallationPolicy -ne 'Trusted') {
        Set-PSRepository -Name PSGallery -InstallationPolicy Trusted -ErrorAction SilentlyContinue
    }
    Install-Module -Name ExchangeOnlineManagement -Scope CurrentUser -Force -AllowClobber -ErrorAction Stop
    Import-Module ExchangeOnlineManagement -ErrorAction Stop | Out-Null
}

# ------------------------------------------------------------------------------
# OAuth 2.0 device-code flow (no external modules required)
# ------------------------------------------------------------------------------

function ConvertFrom-JwtPayload {
    # Minimal JWT payload decode - enough to read 'tid' from an id_token.
    param([Parameter(Mandatory)][string]$Jwt)
    $parts = $Jwt.Split('.')
    if ($parts.Count -lt 2) { throw 'Malformed JWT.' }
    $payload = $parts[1].Replace('-','+').Replace('_','/')
    switch ($payload.Length % 4) { 2 { $payload += '==' } 3 { $payload += '=' } }
    $bytes = [Convert]::FromBase64String($payload)
    [System.Text.Encoding]::UTF8.GetString($bytes) | ConvertFrom-Json
}

function Invoke-DeviceCodeFlow {
    param(
        [string]$Tenant = 'common',
        [Parameter(Mandatory)][string]$ClientId,
        [Parameter(Mandatory)][string[]]$Scopes
    )

    $scopeStr  = ($Scopes -join ' ')
    $deviceUri = ("{0}/{1}/oauth2/v2.0/devicecode" -f $Script:LoginBase, $Tenant)
    $tokenUri  = ("{0}/{1}/oauth2/v2.0/token"      -f $Script:LoginBase, $Tenant)

    Write-Step 'Starting Microsoft sign-in (device code flow)...'

    $initBody = @{ client_id = $ClientId; scope = $scopeStr }
    try {
        $init = Invoke-RestMethod -Method Post -Uri $deviceUri -Body $initBody -ContentType 'application/x-www-form-urlencoded' -ErrorAction Stop
    } catch {
        # On PS 5.1, Invoke-RestMethod hides the response body in
        # $_.ErrorDetails.Message. Pull it out and re-throw a message
        # that contains the real AAD error code (AADSTS7000112 etc.)
        # so higher-level catch blocks can detect "client disabled"
        # and fall back to the next candidate.
        $body = $null
        if ($_.ErrorDetails -and $_.ErrorDetails.Message) {
            $body = $_.ErrorDetails.Message
        } else {
            try {
                $stream = $_.Exception.Response.GetResponseStream()
                $reader = New-Object System.IO.StreamReader($stream)
                $body   = $reader.ReadToEnd()
            } catch {}
        }
        if ($body) {
            throw ("Device code init failed for client {0}: {1}" -f $ClientId, $body)
        }
        throw
    }

    Write-Host ''
    Write-Host '=========================================================' -ForegroundColor Yellow
    Write-Host '  To sign in:' -ForegroundColor Yellow
    Write-Host ''
    Write-Host ('    1. Open:  ' + $init.verification_uri) -ForegroundColor White
    Write-Host ('    2. Enter: ' + $init.user_code)         -ForegroundColor White
    Write-Host ''
    Write-Host ('  The code expires in {0:N0} seconds. Waiting for sign-in...' -f [double]$init.expires_in) -ForegroundColor DarkYellow
    Write-Host '=========================================================' -ForegroundColor Yellow
    Write-Host ''

    $pollBody = @{
        grant_type  = 'urn:ietf:params:oauth:grant-type:device_code'
        client_id   = $ClientId
        device_code = $init.device_code
    }
    $interval = [int]$init.interval
    if ($interval -lt 1) { $interval = 5 }
    $deadline    = (Get-Date).AddSeconds([double]$init.expires_in)
    $startedAt   = Get-Date
    $nextNudge   = $startedAt.AddSeconds(30)  # first "still waiting" reminder

    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds $interval
        if ((Get-Date) -ge $nextNudge) {
            $elapsed = [int]((Get-Date) - $startedAt).TotalSeconds
            $remain  = [int]($deadline - (Get-Date)).TotalSeconds
            Write-Host ("  ... still waiting for browser sign-in ({0}s elapsed, code valid for {1}s more)" -f $elapsed, $remain) -ForegroundColor DarkGray
            $nextNudge = (Get-Date).AddSeconds(30)
        }
        try {
            $tok = Invoke-RestMethod -Method Post -Uri $tokenUri -Body $pollBody -ContentType 'application/x-www-form-urlencoded' -ErrorAction Stop
            # Success. Parse tid / upn from whichever JWT the response gives
            # us. We did NOT request 'openid', so there is usually no id_token
            # - but the Graph access_token is itself a JWT and contains 'tid'
            # plus 'upn' / 'unique_name'. We try access_token first, then
            # id_token as a fallback.
            $claims = $null
            try { $claims = ConvertFrom-JwtPayload -Jwt $tok.access_token } catch {}
            if (-not $claims -and $tok.PSObject.Properties['id_token']) {
                try { $claims = ConvertFrom-JwtPayload -Jwt $tok.id_token } catch {}
            }
            $tidFromToken = $null
            $account      = $null
            if ($claims) {
                if ($claims.PSObject.Properties['tid'])                { $tidFromToken = [string]$claims.tid }
                if ($claims.PSObject.Properties['upn'])                { $account      = [string]$claims.upn }
                elseif ($claims.PSObject.Properties['preferred_username']) { $account  = [string]$claims.preferred_username }
                elseif ($claims.PSObject.Properties['unique_name'])    { $account      = [string]$claims.unique_name }
            }
            $displayAccount = if ($account) { $account } else { '<account unknown>' }
            $displayTenant  = if ($tidFromToken) { $tidFromToken } else { '<tenant unknown>' }
            Write-Host ("Signed in as: {0}  (tenant {1})" -f $displayAccount, $displayTenant) -ForegroundColor Green
            return [pscustomobject]@{
                AccessToken = $tok.access_token
                ExpiresAt   = (Get-Date).AddSeconds([int]$tok.expires_in)
                TenantId    = $tidFromToken
                Account     = $account
            }
        } catch {
            # AAD returns HTTP 400 with error=authorization_pending while the
            # user is still completing sign-in. Anything else is fatal.
            # On Windows PowerShell 5.1, Invoke-RestMethod consumes the
            # response body and exposes it via $_.ErrorDetails.Message.
            # PowerShell 7+ exposes it via Invoke-RestMethod -ErrorAction
            # but we still fall back to the raw response stream for safety.
            $errBody = $null
            $raw = $null
            if ($_.ErrorDetails -and $_.ErrorDetails.Message) {
                $raw = $_.ErrorDetails.Message
            } elseif ($_.Exception.Response) {
                try {
                    $stream = $_.Exception.Response.GetResponseStream()
                    if ($stream) {
                        $reader = New-Object System.IO.StreamReader($stream)
                        $raw = $reader.ReadToEnd()
                    }
                } catch {}
            }
            if ($raw) {
                try { $errBody = $raw | ConvertFrom-Json } catch {}
            }
            if ($errBody -and $errBody.error -eq 'authorization_pending') { continue }
            if ($errBody -and $errBody.error -eq 'slow_down')              { $interval += 5; continue }
            if ($errBody -and $errBody.error -eq 'authorization_declined') { throw 'Sign-in was declined by the user.' }
            if ($errBody -and $errBody.error -eq 'expired_token')          { throw 'Device code expired before sign-in completed.' }
            if ($errBody -and $errBody.error) {
                throw ("Device-code token request failed: {0} - {1}" -f $errBody.error, $errBody.error_description)
            }
            throw
        }
    }
    throw 'Device code expired before sign-in completed.'
}

# ------------------------------------------------------------------------------
# Microsoft Graph REST wrapper
# ------------------------------------------------------------------------------

function Invoke-GraphRequest {
    param(
        [Parameter(Mandatory)][ValidateSet('GET','POST','PATCH','PUT','DELETE')][string]$Method,
        [Parameter(Mandatory)][string]$Path,
        $Body,
        [Parameter(Mandatory)][string]$AccessToken,
        [int]$MaxRetries = 4
    )

    $uri = if ($Path -match '^https?://') { $Path } else { $Script:GraphBase + $Path }
    $headers = @{
        Authorization    = 'Bearer ' + $AccessToken
        Accept           = 'application/json'
        'ConsistencyLevel' = 'eventual'
    }

    $json = $null
    if ($null -ne $Body) {
        $json = $Body | ConvertTo-Json -Depth 10 -Compress
    }

    for ($attempt = 1; $attempt -le $MaxRetries; $attempt++) {
        try {
            if ($null -ne $json) {
                return Invoke-RestMethod -Method $Method -Uri $uri -Headers $headers -Body $json -ContentType 'application/json' -ErrorAction Stop
            } else {
                return Invoke-RestMethod -Method $Method -Uri $uri -Headers $headers -ErrorAction Stop
            }
        } catch {
            $resp    = $_.Exception.Response
            $status  = $null
            if ($resp) { try { $status = [int]$resp.StatusCode } catch {} }

            $retryAfter = 0
            if ($resp -and $resp.Headers) {
                try {
                    $ra = $resp.Headers['Retry-After']
                    if ($ra) { $retryAfter = [int]$ra }
                } catch {}
            }

            # 429 / 5xx -> retry with backoff.
            if ($status -and (($status -eq 429) -or ($status -ge 500 -and $status -lt 600)) -and $attempt -lt $MaxRetries) {
                $sleep = if ($retryAfter -gt 0) { $retryAfter } else { [Math]::Min(30, [Math]::Pow(2, $attempt)) }
                Start-Sleep -Seconds $sleep
                continue
            }

            # Surface the Graph error body if we have one.
            # PS 5.1 exposes the body via $_.ErrorDetails.Message after
            # Invoke-RestMethod has already consumed the response stream.
            $errText = $_.Exception.Message
            $raw     = $null
            if ($_.ErrorDetails -and $_.ErrorDetails.Message) {
                $raw = $_.ErrorDetails.Message
            } elseif ($resp) {
                try {
                    $stream = $resp.GetResponseStream()
                    if ($stream) {
                        $reader = New-Object System.IO.StreamReader($stream)
                        $raw    = $reader.ReadToEnd()
                    }
                } catch {}
            }
            if ($raw) {
                try {
                    $parsed = $raw | ConvertFrom-Json
                    if ($parsed.error) {
                        $errText = ("{0}: {1}" -f $parsed.error.code, $parsed.error.message)
                    } else {
                        $errText = $raw
                    }
                } catch {
                    $errText = $raw
                }
            }
            throw ("Graph {0} {1} failed ({2}): {3}" -f $Method, $Path, $status, $errText)
        }
    }
    throw ("Graph {0} {1} failed after {2} attempts." -f $Method, $Path, $MaxRetries)
}

# ------------------------------------------------------------------------------
# Eventual-consistency helper
# ------------------------------------------------------------------------------

function Wait-GraphPropagation {
    # Entra is eventually consistent: a freshly created application or
    # service principal may not be addressable for several seconds. Wrap
    # the follow-up call in this helper to retry on the family of
    # "resource doesn't (yet) exist" errors Graph can return. These
    # errors are NOT all 404s - the most annoying one is the 400 from
    # POST /servicePrincipals right after a new app is created:
    #
    #   Request_BadRequest: The appId '<guid>' of the service principal
    #   does not reference a valid application object.
    #
    # The app IS valid; the SP service has simply not seen the write
    # yet. Same story for PATCH /applications/<id> immediately after
    # POST (404 / Request_ResourceNotFound).
    param(
        [Parameter(Mandatory)][scriptblock]$Script,
        [string]$Action      = 'Graph follow-up call',
        [int]$MaxAttempts    = 8,
        [int]$InitialDelayMs = 1500,
        [int]$MaxDelayMs     = 15000
    )
    $delay = $InitialDelayMs
    for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
        try {
            return & $Script
        } catch {
            $msg = $_.Exception.Message
            $isPropagationLag = (
                $msg -match 'Request_ResourceNotFound' -or
                $msg -match '\(404\)' -or
                $msg -match 'does not exist' -or
                $msg -match 'does not reference a valid application object' -or
                $msg -match 'was not found in the directory' -or
                $msg -match 'no longer exists or has not yet been created'
            )
            if (-not $isPropagationLag -or $attempt -eq $MaxAttempts) { throw }
            Write-Host ("  {0}: Entra propagation lag (attempt {1}/{2}); waiting {3:N1}s..." -f `
                $Action, $attempt, $MaxAttempts, ($delay / 1000.0)) -ForegroundColor DarkGray
            Start-Sleep -Milliseconds $delay
            $delay = [Math]::Min([int]($delay * 1.8), $MaxDelayMs)
        }
    }
}

# ------------------------------------------------------------------------------
# Graph operations (REST)
# ------------------------------------------------------------------------------

function Resolve-TenantOrganization {
    param([string]$Override,[Parameter(Mandatory)][string]$AccessToken)
    if ($Override) { return $Override }
    $resp = Invoke-GraphRequest -Method GET -Path '/v1.0/organization' -AccessToken $AccessToken
    $org  = $null
    if ($resp.value) { $org = $resp.value | Select-Object -First 1 }
    if (-not $org)   { throw 'Could not read organization info from Graph.' }
    $initial = $org.verifiedDomains | Where-Object { $_.isInitial } | Select-Object -First 1
    if (-not $initial) { throw 'Could not determine initial tenant domain; pass -Organization explicitly.' }
    return $initial.name
}

function New-OrGetAppRegistration {
    param(
        [Parameter(Mandatory)][string]$DisplayName,
        [Parameter(Mandatory)][string]$AccessToken
    )
    $filter = [Uri]::EscapeDataString("displayName eq '$DisplayName'")
    $resp   = Invoke-GraphRequest -Method GET -Path ("/v1.0/applications?`$filter=$filter") -AccessToken $AccessToken
    $app    = $null
    if ($resp.value -and $resp.value.Count -gt 0) {
        $app = $resp.value | Select-Object -First 1
        Write-Host ("Reusing existing app registration '{0}' (AppId {1})" -f $app.displayName, $app.appId) -ForegroundColor Gray
    } else {
        Write-Host ("Creating app registration '{0}'..." -f $DisplayName) -ForegroundColor Yellow
        $createBody = @{
            displayName    = $DisplayName
            signInAudience = 'AzureADMyOrg'
        }
        $app = Invoke-GraphRequest -Method POST -Path '/v1.0/applications' -Body $createBody -AccessToken $AccessToken
    }

    # Make sure the Exchange.ManageAsApp permission is present.
    $existing = @()
    if ($app.PSObject.Properties['requiredResourceAccess'] -and $app.requiredResourceAccess) {
        $existing = @($app.requiredResourceAccess)
    }
    $hasExo = $existing | Where-Object { $_.resourceAppId -eq $Script:ExoAppId } | Select-Object -First 1

    $needPatch = $false
    $merged    = @()
    foreach ($e in $existing) {
        $copy = @{ resourceAppId = $e.resourceAppId; resourceAccess = @() }
        foreach ($ra in $e.resourceAccess) {
            $copy.resourceAccess += @{ id = $ra.id; type = $ra.type }
        }
        $merged += $copy
    }
    if (-not $hasExo) {
        $merged += @{
            resourceAppId  = $Script:ExoAppId
            resourceAccess = @(@{ id = $Script:ExoManageAsAppRoleId; type = 'Role' })
        }
        $needPatch = $true
    } else {
        $exoEntry = $merged | Where-Object { $_.resourceAppId -eq $Script:ExoAppId } | Select-Object -First 1
        if (-not ($exoEntry.resourceAccess | Where-Object { $_.id -eq $Script:ExoManageAsAppRoleId })) {
            $exoEntry.resourceAccess = @($exoEntry.resourceAccess) + @{ id = $Script:ExoManageAsAppRoleId; type = 'Role' }
            $needPatch = $true
        }
    }
    if ($needPatch) {
        Wait-GraphPropagation -Action 'Add Exchange.ManageAsApp' -Script {
            Invoke-GraphRequest -Method PATCH -Path ("/v1.0/applications/{0}" -f $app.id) `
                -Body @{ requiredResourceAccess = $merged } -AccessToken $AccessToken | Out-Null
        }
        Write-Host 'Added Exchange.ManageAsApp permission to the app.' -ForegroundColor Green
    }

    # Re-read so caller sees fresh state, including any keyCredentials.
    Wait-GraphPropagation -Action 'Re-read application' -Script {
        Invoke-GraphRequest -Method GET -Path ("/v1.0/applications/{0}" -f $app.id) -AccessToken $AccessToken
    }
}

function New-OrGetServicePrincipal {
    param(
        [Parameter(Mandatory)][string]$AppId,
        [Parameter(Mandatory)][string]$AccessToken
    )
    $filter = [Uri]::EscapeDataString("appId eq '$AppId'")
    $resp   = Invoke-GraphRequest -Method GET -Path ("/v1.0/servicePrincipals?`$filter=$filter") -AccessToken $AccessToken
    if ($resp.value -and $resp.value.Count -gt 0) {
        $sp = $resp.value | Select-Object -First 1
        Write-Host ("Reusing existing service principal (ObjectId {0})" -f $sp.id) -ForegroundColor Gray
        return $sp
    }
    Write-Host 'Creating service principal for the app...' -ForegroundColor Yellow
    # POST servicePrincipals often 404s immediately after an app POST because
    # Entra hasn't propagated the app object yet.
    Wait-GraphPropagation -Action 'Create service principal' -Script {
        Invoke-GraphRequest -Method POST -Path '/v1.0/servicePrincipals' `
            -Body @{ appId = $AppId } -AccessToken $AccessToken
    }
}

function Grant-ExoAdminConsent {
    param(
        [Parameter(Mandatory)][string]$AppSpId,
        [Parameter(Mandatory)][string]$AccessToken
    )
    $exoFilter = [Uri]::EscapeDataString("appId eq '$($Script:ExoAppId)'")
    $exoResp   = Invoke-GraphRequest -Method GET -Path ("/v1.0/servicePrincipals?`$filter=$exoFilter") -AccessToken $AccessToken
    if (-not $exoResp.value -or $exoResp.value.Count -eq 0) {
        throw 'Could not resolve Office 365 Exchange Online service principal. Ensure EXO is licensed in this tenant.'
    }
    $exoSp = $exoResp.value | Select-Object -First 1

    $existing = Wait-GraphPropagation -Action 'Read appRoleAssignments' -Script {
        Invoke-GraphRequest -Method GET `
            -Path ("/v1.0/servicePrincipals/{0}/appRoleAssignments" -f $AppSpId) `
            -AccessToken $AccessToken
    }
    $already = $existing.value | Where-Object {
        $_.resourceId -eq $exoSp.id -and $_.appRoleId -eq $Script:ExoManageAsAppRoleId
    }
    if ($already) {
        Write-Host 'Admin consent for Exchange.ManageAsApp already granted.' -ForegroundColor Gray
        return
    }

    $body = @{
        principalId = $AppSpId
        resourceId  = $exoSp.id
        appRoleId   = $Script:ExoManageAsAppRoleId
    }
    Wait-GraphPropagation -Action 'Grant admin consent' -Script {
        Invoke-GraphRequest -Method POST `
            -Path ("/v1.0/servicePrincipals/{0}/appRoleAssignments" -f $AppSpId) `
            -Body $body -AccessToken $AccessToken | Out-Null
    }
    Write-Host 'Granted tenant-wide admin consent for Exchange.ManageAsApp.' -ForegroundColor Green
}

function Add-CertToApp {
    # $AppObjectId and $AccessToken are used inside the Wait-GraphPropagation
    # scriptblock closures; PSScriptAnalyzer's static scan cannot see that
    # and reports them as unused. Suppress the false positive here.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter','AppObjectId')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter','AccessToken')]
    param(
        [Parameter(Mandatory)][string]$AppObjectId,
        [Parameter(Mandatory)]$Cert,
        [Parameter(Mandatory)][string]$AccessToken
    )
    $app = Wait-GraphPropagation -Action 'Read application for cert upload' -Script {
        Invoke-GraphRequest -Method GET -Path ("/v1.0/applications/{0}" -f $AppObjectId) -AccessToken $AccessToken
    }

    $existingKeys = @()
    if ($app.PSObject.Properties['keyCredentials'] -and $app.keyCredentials) {
        $existingKeys = @($app.keyCredentials)
    }

    $certHashB64 = [System.Convert]::ToBase64String($Cert.GetCertHash())
    $already = $existingKeys | Where-Object {
        $_.customKeyIdentifier -and $_.customKeyIdentifier -eq $certHashB64
    }
    if ($already) {
        Write-Host 'Certificate is already uploaded to the app.' -ForegroundColor Gray
        return
    }

    $newKey = @{
        type                = 'AsymmetricX509Cert'
        usage               = 'Verify'
        key                 = [System.Convert]::ToBase64String($Cert.GetRawCertData())
        displayName         = ("PRTG sensor cert {0:yyyy-MM-dd}" -f (Get-Date))
        startDateTime       = $Cert.NotBefore.ToUniversalTime().ToString('o')
        endDateTime         = $Cert.NotAfter.ToUniversalTime().ToString('o')
        customKeyIdentifier = $certHashB64
    }

    # Graph keyCredentials PATCH replaces the whole array; preserve existing entries.
    $merged = @()
    foreach ($k in $existingKeys) {
        $entry = @{
            type                = $k.type
            usage               = $k.usage
            key                 = $k.key
            displayName         = $k.displayName
            startDateTime       = $k.startDateTime
            endDateTime         = $k.endDateTime
            customKeyIdentifier = $k.customKeyIdentifier
            keyId               = $k.keyId
        }
        $merged += $entry
    }
    $merged += $newKey

    Wait-GraphPropagation -Action 'Upload certificate to app' -Script {
        Invoke-GraphRequest -Method PATCH -Path ("/v1.0/applications/{0}" -f $AppObjectId) `
            -Body @{ keyCredentials = $merged } -AccessToken $AccessToken | Out-Null
    }
    Write-Host 'Uploaded certificate public key to the app registration.' -ForegroundColor Green
}

# ------------------------------------------------------------------------------
# Certificate helpers
# ------------------------------------------------------------------------------

function Get-OrNewSelfSignedCert {
    param(
        [Parameter(Mandatory)][string]$Subject,
        [Parameter(Mandatory)][int]$ValidityYears,
        [switch]$PreferLocalMachine
    )

    $storeOrder = if ($PreferLocalMachine) { @('LocalMachine','CurrentUser') } else { @('CurrentUser','LocalMachine') }
    foreach ($s in $storeOrder) {
        $match = Get-ChildItem ("Cert:\{0}\My" -f $s) -ErrorAction SilentlyContinue |
            Where-Object { $_.Subject -eq $Subject -and $_.HasPrivateKey -and $_.NotAfter -gt (Get-Date).AddDays(30) } |
            Sort-Object NotAfter -Descending | Select-Object -First 1
        if ($match) {
            Write-Host ("Reusing existing certificate {0} in {1}\My (expires {2:yyyy-MM-dd})" -f $match.Thumbprint, $s, $match.NotAfter) -ForegroundColor Gray
            return [pscustomobject]@{ Cert = $match; Store = $s }
        }
    }

    $targetStoreLocation = if ($PreferLocalMachine) { 'Cert:\LocalMachine\My' } else { 'Cert:\CurrentUser\My' }
    Write-Host ("Generating new self-signed certificate in {0} ..." -f $targetStoreLocation) -ForegroundColor Yellow
    $cert = New-SelfSignedCertificate `
        -Subject            $Subject `
        -CertStoreLocation  $targetStoreLocation `
        -KeyExportPolicy    Exportable `
        -KeySpec            Signature `
        -KeyLength          2048 `
        -HashAlgorithm      SHA256 `
        -NotAfter           ((Get-Date).AddYears($ValidityYears)) `
        -ErrorAction Stop
    $storeName = if ($PreferLocalMachine) { 'LocalMachine' } else { 'CurrentUser' }
    return [pscustomobject]@{ Cert = $cert; Store = $storeName }
}

function Copy-CertToLocalMachine {
    param([Parameter(Mandatory)]$SourceCert)

    $already = Get-ChildItem Cert:\LocalMachine\My -ErrorAction SilentlyContinue |
        Where-Object { $_.Thumbprint -eq $SourceCert.Thumbprint }
    if ($already) {
        Write-Host 'Certificate already present in LocalMachine\My.' -ForegroundColor Gray
        return
    }

    Write-Host 'Copying certificate into LocalMachine\My for unattended PRTG use...' -ForegroundColor Yellow
    $pfxPath = Join-Path $env:TEMP ("prtg-quarantine-{0}.pfx" -f ([guid]::NewGuid().ToString('N')))
    # Ephemeral random PFX transport password; file is shredded in the finally block.
    # SecureString still required by Export/Import-PfxCertificate.
    $pfxSecret = ConvertTo-SecureString -String ([guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')) -AsPlainText -Force
    try {
        Export-PfxCertificate -Cert $SourceCert -FilePath $pfxPath -Password $pfxSecret -ErrorAction Stop | Out-Null
        try {
            Import-PfxCertificate  -FilePath $pfxPath -CertStoreLocation 'Cert:\LocalMachine\My' `
                -Password $pfxSecret -Exportable -ErrorAction Stop | Out-Null
        } catch {
            if ($_.Exception.Message -match 'Access is denied' -or $_.Exception.Message -match 'E_ACCESSDENIED') {
                throw ("Access denied importing to Cert:\LocalMachine\My. This always means the current PowerShell session is not elevated. Close it, right-click PowerShell -> Run as administrator, and re-run the script (it is idempotent). Original error: {0}" -f $_.Exception.Message)
            }
            throw
        }
        Write-Host 'Imported into LocalMachine\My.' -ForegroundColor Green
    } finally {
        if (Test-Path -LiteralPath $pfxPath) {
            Remove-Item -LiteralPath $pfxPath -Force -ErrorAction SilentlyContinue
        }
    }
}

# ------------------------------------------------------------------------------
# Exchange Online RBAC + validation
# ------------------------------------------------------------------------------

function Grant-ExoRbacRole {
    param(
        [Parameter(Mandatory)][string]$Organization,
        [Parameter(Mandatory)][string]$TenantId,
        [Parameter(Mandatory)][string]$AppObjectIdInTenant,  # ServicePrincipal Object ID in Entra
        [Parameter(Mandatory)][string]$AppId,                # Entra Application (client) ID
        [Parameter(Mandatory)][string]$AppDisplayName,
        [Parameter(Mandatory)][string]$Role,
        [string]$OverrideExoClientId
    )
    Write-Step ("Assigning Exchange RBAC role '{0}' to service principal..." -f $Role)

    # `New-ManagementRoleAssignment` needs a live EXO PowerShell session -
    # it cannot use the Graph token we already hold. So a SECOND interactive
    # sign-in is required. We used to let Connect-ExchangeOnline drive that
    # sign-in via WAM or its embedded browser, but both silently fail on
    # many hosts (no UI ever renders, "User canceled authentication", etc.).
    # Instead we acquire the EXO token ourselves via the same device-code
    # flow used for Graph and hand it to Connect-ExchangeOnline via
    # -AccessToken. See Connect-ExoInteractiveViaDeviceCode for details.
    Write-Notice -Title 'Second sign-in required (Exchange Online)' -Lines @(
        'A second device code will appear below - this one is for Exchange Online.',
        'This is NORMAL: the Graph token from the first sign-in cannot be used for Exchange RBAC cmdlets.',
        '',
        ('Sign in as: an Exchange Administrator (or Global Admin) on tenant "{0}".' -f $Organization),
        '',
        'No browser is launched by this script. Enter the code on any device at',
        'https://microsoft.com/devicelogin - your phone, another PC, etc.',
        '',
        'After you sign in, opening a cold EXO session can take 30 - 90 seconds.',
        'Do NOT close this PowerShell window.'
    )

    $hb = Start-ProgressHeartbeat -Label 'Connect-ExchangeOnline (device-code + access token)' -IntervalSec 15 -FirstDelaySec 30
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try {
        Connect-ExoInteractiveViaDeviceCode -TenantId $TenantId -Organization $Organization -OverrideClientId $OverrideExoClientId
    } finally {
        Stop-ProgressHeartbeat -Heartbeat $hb
    }
    Write-Host ("Exchange Online connected in {0:N0}s." -f $sw.Elapsed.TotalSeconds) -ForegroundColor Green

    try {
        # ------------------------------------------------------------
        # STEP 1. Make sure Exchange Online knows about the Entra SP.
        # ------------------------------------------------------------
        # Exchange Online keeps its OWN shadow copy of every service
        # principal it manages RBAC against - it is not the Entra SP
        # object, it is a separate object in EXO's directory. Normally
        # Exchange discovers new Entra SPs via a background AAD -> EXO
        # sync that takes 2 - 15 minutes (sometimes longer).
        #
        # Instead of waiting, we create the EXO shadow SP ourselves
        # using New-ServicePrincipal. That cmdlet takes the Entra AppId
        # and ObjectId and creates the EXO-side shadow immediately. No
        # sync wait, no retries, no manual admin-center clicking.
        # Idempotent: if the shadow already exists (previous run, or
        # sync beat us to it) we just carry on.
        Write-Host 'Ensuring Exchange Online has a shadow service principal for the Entra SP...' -ForegroundColor DarkGray
        $exoSp = $null
        try {
            $exoSp = Get-ServicePrincipal -Identity $AppObjectIdInTenant -ErrorAction SilentlyContinue
        } catch { $exoSp = $null }
        if (-not $exoSp) {
            try {
                New-ServicePrincipal -AppId $AppId -ServiceId $AppObjectIdInTenant -DisplayName $AppDisplayName -ErrorAction Stop | Out-Null
                Write-Host ("  Registered SP with EXO (AppId {0}, ServiceId {1})." -f $AppId, $AppObjectIdInTenant) -ForegroundColor DarkGray
            } catch {
                # Most common benign failure: "already exists" - harmless, proceed.
                if ($_.Exception.Message -match 'already\s+exist|duplicate') {
                    Write-Host '  Shadow SP already exists in EXO (race with background sync).' -ForegroundColor DarkGray
                } else {
                    throw
                }
            }
            # Give EXO a moment to index the new shadow SP before we try
            # to reference it. A few seconds is enough; this is not the
            # multi-minute AAD -> EXO sync, just an internal index write.
            Start-Sleep -Seconds 3
        } else {
            Write-Host '  Shadow SP already present in EXO.' -ForegroundColor DarkGray
        }

        # ------------------------------------------------------------
        # STEP 2. Idempotent "is the role already effectively there?"
        # ------------------------------------------------------------
        # Covers two cases:
        #   A. A DIRECT role assignment exists (our own cmdlet ran on
        #      a prior attempt, or an operator ran it by hand).
        #   B. The SP is a MEMBER of a role group that carries the
        #      target role (idiomatic EXO RBAC, what the EAC UI
        #      creates). Get-ManagementRoleAssignment -RoleAssignee
        #      <spId> only returns direct assignments, so the group
        #      path has to be checked separately.
        try {
            $direct = Get-ManagementRoleAssignment -RoleAssignee $AppObjectIdInTenant -ErrorAction SilentlyContinue |
                Where-Object { $_.Role -eq $Role }
            if ($direct) {
                Write-Host ("Role '{0}' already assigned to service principal (direct assignment). Nothing to do." -f $Role) -ForegroundColor Gray
                return
            }
        } catch {}
        try {
            $groupsWithRole = @(Get-ManagementRoleAssignment -Role $Role -ErrorAction SilentlyContinue |
                Where-Object { $_.RoleAssigneeType -eq 'RoleGroup' } |
                Select-Object -ExpandProperty RoleAssigneeName -Unique)
            foreach ($grpName in $groupsWithRole) {
                $members = @(Get-RoleGroupMember -Identity $grpName -ErrorAction SilentlyContinue)
                foreach ($m in $members) {
                    $matched = $false
                    foreach ($prop in 'ExternalDirectoryObjectId','Guid','Identity') {
                        if ($m.PSObject.Properties[$prop] -and ("$($m.$prop)" -eq $AppObjectIdInTenant)) { $matched = $true; break }
                    }
                    if ($matched) {
                        Write-Host ("Role '{0}' already assigned via role group '{1}'. Nothing to do." -f $Role, $grpName) -ForegroundColor Gray
                        return
                    }
                }
            }
        } catch {}

        # ------------------------------------------------------------
        # STEP 3. Create the direct role assignment.
        # ------------------------------------------------------------
        # With the EXO shadow SP registered above, the "Couldn't find
        # a service principal with the following identity" sync-lag
        # error effectively disappears. We keep a SHORT retry loop as
        # a safety net in case EXO's internal index takes a few extra
        # seconds to become consistent.
        $name          = ("PRTG-Quarantine-{0}-{1:yyyyMMddHHmmss}" -f ($Role -replace '\s',''), (Get-Date))
        $maxAttempts   = 5
        $startedAt     = Get-Date
        $lastException = $null
        for ($attempt = 1; $attempt -le $maxAttempts; $attempt++) {
            try {
                New-ManagementRoleAssignment -App $AppObjectIdInTenant -Role $Role -Name $name -ErrorAction Stop | Out-Null
                $lastException = $null
                break
            } catch {
                $lastException = $_
                $msg = $_.Exception.Message
                $isTransient = ($msg -match "Couldn't find a service principal with the following identity" -or
                                $msg -match 'Couldn.{1,3}t find a service principal' -or
                                $msg -match 'object couldn.{1,3}t be found')
                if (-not $isTransient -or $attempt -eq $maxAttempts) { throw }
                $waitSec = [Math]::Min(30, [int][Math]::Pow(2, $attempt + 1))  # 4,8,16,30,30
                $elapsed = [int]((Get-Date) - $startedAt).TotalSeconds
                Write-Host ("  EXO index catching up: attempt {0}/{1} failed, waiting {2}s (total ~{3}s)..." -f `
                    $attempt, $maxAttempts, $waitSec, $elapsed) -ForegroundColor DarkGray
                Start-Sleep -Seconds $waitSec
            }
        }
        if ($lastException) { throw $lastException }
        $totalSec = [int]((Get-Date) - $startedAt).TotalSeconds
        Write-Host ("Assigned Exchange role '{0}' (after {1}s)." -f $Role, $totalSec) -ForegroundColor Green
    } finally {
        try { Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue | Out-Null } catch {}
    }
}

function Test-AppOnlyQuarantineAccess {
    param(
        [Parameter(Mandatory)][string]$Organization,
        [Parameter(Mandatory)][string]$AppId,
        [Parameter(Mandatory)][string]$Thumbprint
    )
    Write-Step 'Validating app-only Exchange Online connection...'
    Write-Host 'This uses the certificate we just uploaded - no interactive sign-in.' -ForegroundColor DarkGray
    Write-Host 'Cold EXO sessions typically take 20-60 seconds.' -ForegroundColor DarkGray

    $hb = Start-ProgressHeartbeat -Label 'Connect-ExchangeOnline (app-only)' -IntervalSec 15 -FirstDelaySec 20
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try {
        Connect-ExchangeOnline `
            -AppId              $AppId `
            -Organization       $Organization `
            -CertificateThumbprint $Thumbprint `
            -ShowBanner:$false `
            -ErrorAction Stop
    } finally {
        Stop-ProgressHeartbeat -Heartbeat $hb
    }
    Write-Host ("Connected in {0:N0}s; running Get-QuarantineMessage..." -f $sw.Elapsed.TotalSeconds) -ForegroundColor DarkGray

    try {
        # Get-QuarantineMessage in EXO v3 uses -PageSize / -Page for
        # paging. -ResultSize is NOT a valid parameter here (that is
        # a generic EXO cmdlet convention, not one this cmdlet honours).
        # One page of one message is enough to prove the pipeline:
        # app-only auth, Exchange.ManageAsApp permission, and Security
        # Reader role are all wired up correctly.
        $null = Get-QuarantineMessage -PageSize 1 -Page 1 -ErrorAction Stop
        Write-Host 'App-only Get-QuarantineMessage call succeeded.' -ForegroundColor Green
        return $true
    } finally {
        try { Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue | Out-Null } catch {}
    }
}

# ------------------------------------------------------------------------------
# Profile output
# ------------------------------------------------------------------------------

function Save-ProfileJson {
    param(
        [Parameter(Mandatory)][hashtable]$Config,
        [Parameter(Mandatory)][string]$Path,
        [switch]$Overwrite
    )
    if ((Test-Path -LiteralPath $Path) -and -not $Overwrite) {
        throw ("Refusing to overwrite existing profile JSON at {0}. Pass -OverwriteProfile to replace it, or choose a different -ProfileOutPath." -f $Path)
    }
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    $Config | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $Path -Encoding UTF8 -Force
    Write-Host ("Profile JSON written: {0}" -f $Path) -ForegroundColor Green
}

# ------------------------------------------------------------------------------
# Unregister (teardown) path
# ------------------------------------------------------------------------------

function Invoke-Unregister {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$AccessToken,
        [Parameter(Mandatory)][string]$TenantId,
        [Parameter(Mandatory)][string]$Organization,
        [Parameter(Mandatory)][string]$AppDisplayName,
        [Parameter(Mandatory)][string]$CertSubject,
        [Parameter(Mandatory)][string]$ExchangeRole,
        [Parameter(Mandatory)][string]$ProfileOutPath,
        [switch]$RemoveCertificate,
        [switch]$RemoveProfileFile,
        [switch]$ForceFlag,
        [string]$OverrideExoClientId,
        # Defaults to the sensor's on-disk DPAPI profile path. Overridable
        # so the CI smoke test can point at a sandbox instead of the
        # dev box's real %ProgramData%\PRTG\... tree.
        [string]$SensorDataRoot = (Join-Path $env:ProgramData 'PRTG\DefenderQuarantine')
    )

    Write-Step ("Unregister mode: looking up Entra objects for '{0}'..." -f $AppDisplayName)

    # ---- 1. Locate app + SP --------------------------------------------------
    $filter = [Uri]::EscapeDataString("displayName eq '$AppDisplayName'")
    $resp   = Invoke-GraphRequest -Method GET -Path ("/v1.0/applications?`$filter=$filter") -AccessToken $AccessToken
    $app    = $null
    if ($resp.value -and $resp.value.Count -gt 0) { $app = $resp.value | Select-Object -First 1 }

    $sp = $null
    if ($app) {
        Write-Host ("Found app registration '{0}' (AppId {1}, ObjectId {2})" -f $app.displayName, $app.appId, $app.id) -ForegroundColor Gray
        $spFilter = [Uri]::EscapeDataString("appId eq '$($app.appId)'")
        $spResp   = Invoke-GraphRequest -Method GET -Path ("/v1.0/servicePrincipals?`$filter=$spFilter") -AccessToken $AccessToken
        if ($spResp.value -and $spResp.value.Count -gt 0) {
            $sp = $spResp.value | Select-Object -First 1
            Write-Host ("Found service principal (ObjectId {0})" -f $sp.id) -ForegroundColor Gray
        } else {
            Write-Host 'No matching service principal found.' -ForegroundColor DarkGray
        }
    } else {
        Write-Host ("No app registration named '{0}' found in this tenant." -f $AppDisplayName) -ForegroundColor DarkGray
    }

    # ---- 2. Exchange RBAC role assignments ----------------------------------
    if ($sp) {
        Write-Step 'Exchange RBAC role assignments...'

        # Exchange RBAC cmdlets need a live EXO session, which means a
        # SECOND interactive sign-in. The built-in interactive flows in
        # Connect-ExchangeOnline (WAM + embedded browser) silently fail on
        # many hosts - we work around that by acquiring the EXO token via
        # device code and handing it to Connect-ExchangeOnline -AccessToken.
        # See Connect-ExoInteractiveViaDeviceCode for details.
        Write-Notice -Title 'Second sign-in required (Exchange Online)' -Lines @(
            'A second device code will appear below - this one is for Exchange Online.',
            'This is NORMAL: the Graph token cannot be used for Exchange RBAC cmdlets.',
            '',
            ('Sign in as: an Exchange Administrator (or Global Admin) on tenant "{0}".' -f $Organization),
            '',
            'No browser is launched by this script. Enter the code at',
            'https://microsoft.com/devicelogin on any device.',
            '',
            'If you skip this step (close the window / let the code expire), the rest of the teardown will still run - but any Exchange RBAC assignments will be left behind.'
        )

        try {
            $hb = Start-ProgressHeartbeat -Label 'Connect-ExchangeOnline (device-code + access token)' -IntervalSec 15 -FirstDelaySec 30
            $sw = [Diagnostics.Stopwatch]::StartNew()
            try {
                Connect-ExoInteractiveViaDeviceCode -TenantId $TenantId -Organization $Organization -OverrideClientId $OverrideExoClientId
            } finally {
                Stop-ProgressHeartbeat -Heartbeat $hb
            }
            Write-Host ("Exchange Online connected in {0:N0}s." -f $sw.Elapsed.TotalSeconds) -ForegroundColor Green
            try {
                $assignments = @(Get-ManagementRoleAssignment -RoleAssignee $sp.id -ErrorAction SilentlyContinue)
                if (-not $assignments -or $assignments.Count -eq 0) {
                    Write-Host 'No Exchange RBAC assignments found for this service principal.' -ForegroundColor DarkGray
                } else {
                    foreach ($ra in $assignments) {
                        if ($ExchangeRole -and $ra.Role -ne $ExchangeRole -and -not $ForceFlag) {
                            Write-Host ("  Skipping role assignment {0} (role {1}) - does not match -ExchangeRole. Re-run with -Force to include all." -f $ra.Name, $ra.Role) -ForegroundColor DarkGray
                            continue
                        }
                        $target = ("{0} (role: {1})" -f $ra.Name, $ra.Role)
                        if (Confirm-Action -Target $target -Action 'Remove Exchange RBAC assignment' -ForceFlag:$ForceFlag) {
                            try {
                                Remove-ManagementRoleAssignment -Identity $ra.Name -Confirm:$false -ErrorAction Stop
                                Write-Host ('  Removed.') -ForegroundColor Green
                            } catch {
                                Write-Warning ("Failed to remove assignment {0}: {1}" -f $ra.Name, $_.Exception.Message)
                            }
                        }
                    }
                }
            } finally {
                try { Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue | Out-Null } catch {}
            }
        } catch {
            $exoErr = $_.Exception.Message
            if ($exoErr -match 'UnAuthorized|Unauthorized|401') {
                Write-Warning 'Exchange RBAC inspection returned Unauthorized. The sign-in account needs an Exchange admin role (Exchange Administrator, Global Administrator, or a custom role with Role Management scope). Skipping this step; other teardown steps will continue.'
            } else {
                Write-Warning ("Could not inspect Exchange RBAC (skipping): {0}" -f $exoErr)
            }
        }
    }

    # ---- 3. App role assignments (admin consent) -----------------------------
    if ($sp) {
        Write-Step 'Admin consent (appRoleAssignments)...'
        try {
            $ara = Invoke-GraphRequest -Method GET -Path ("/v1.0/servicePrincipals/{0}/appRoleAssignments" -f $sp.id) -AccessToken $AccessToken
            $entries = @()
            if ($ara.value) { $entries = @($ara.value) }
            if ($entries.Count -eq 0) {
                Write-Host 'No appRoleAssignments found on this service principal.' -ForegroundColor DarkGray
            } else {
                foreach ($a in $entries) {
                    $isExo = ($a.resourceDisplayName -eq 'Office 365 Exchange Online') -or ($a.appRoleId -eq $Script:ExoManageAsAppRoleId)
                    $label = if ($isExo) { "Exchange.ManageAsApp on '{0}'" -f $a.resourceDisplayName } else { ("{0} on '{1}'" -f $a.appRoleId, $a.resourceDisplayName) }
                    if (Confirm-Action -Target $label -Action 'Revoke admin consent' -ForceFlag:$ForceFlag) {
                        try {
                            $r = Invoke-IdempotentGraphDelete -Path ("/v1.0/servicePrincipals/{0}/appRoleAssignments/{1}" -f $sp.id, $a.id) -AccessToken $AccessToken
                            if ($r.AlreadyGone) { Write-Host '  Already revoked.' -ForegroundColor DarkGray } else { Write-Host '  Revoked.' -ForegroundColor Green }
                        } catch {
                            Write-Warning ("Failed to revoke appRoleAssignment {0}: {1}" -f $a.id, $_.Exception.Message)
                        }
                    }
                }
            }
        } catch {
            Write-Warning ("Could not list appRoleAssignments (skipping): {0}" -f $_.Exception.Message)
        }
    }

    # ---- 4. Service principal ------------------------------------------------
    if ($sp) {
        Write-Step 'Service principal...'
        $label = ("service principal {0} (appId {1})" -f $sp.id, $sp.appId)
        if (Confirm-Action -Target $label -Action 'Delete service principal' -ForceFlag:$ForceFlag) {
            try {
                $r = Invoke-IdempotentGraphDelete -Path ("/v1.0/servicePrincipals/{0}" -f $sp.id) -AccessToken $AccessToken
                if ($r.AlreadyGone) { Write-Host '  Already deleted.' -ForegroundColor DarkGray } else { Write-Host '  Deleted.' -ForegroundColor Green }
            } catch {
                Write-Warning ("Failed to delete service principal: {0}" -f $_.Exception.Message)
            }
        }
    }

    # ---- 5. Application ------------------------------------------------------
    # No post-delete GET on the happy path: Invoke-IdempotentGraphDelete
    # already does its own verification (if the initial DELETE returns a
    # 404, it GETs the object and either confirms it's gone or retries
    # the DELETE with back-off, and ultimately throws if the object
    # survives every retry). A successful DELETE returning 2xx is
    # authoritative. Re-reading afterwards just hits a stale read
    # replica that hasn't caught up with the write yet and fires a
    # false-positive "STILL visible in Entra" warning.
    if ($app) {
        Write-Step 'App registration...'
        $label = ("app registration '{0}' (appId {1})" -f $app.displayName, $app.appId)
        if (Confirm-Action -Target $label -Action 'Delete app registration' -ForceFlag:$ForceFlag) {
            try {
                $r = Invoke-IdempotentGraphDelete -Path ("/v1.0/applications/{0}" -f $app.id) -AccessToken $AccessToken
                if ($r.AlreadyGone) {
                    Write-Host '  Already deleted (or cascaded away with the service principal).' -ForegroundColor DarkGray
                } else {
                    Write-Host "  Deleted (moves to Entra 'Deleted items' for 30 days - can be restored if needed)." -ForegroundColor Green
                }
            } catch {
                Write-Warning ("Failed to delete app: {0}" -f $_.Exception.Message)
            }
        }
    }

    # ---- 6. Local certificates ----------------------------------------------
    if ($RemoveCertificate) {
        Write-Step ("Local certificates matching subject '{0}'..." -f $CertSubject)
        foreach ($store in @('LocalMachine','CurrentUser')) {
            $certHits = @(Get-ChildItem ("Cert:\{0}\My" -f $store) -ErrorAction SilentlyContinue |
                Where-Object { $_.Subject -eq $CertSubject })
            if (-not $certHits -or $certHits.Count -eq 0) { continue }
            foreach ($c in $certHits) {
                $label = ("{0} in {1}\My (expires {2:yyyy-MM-dd})" -f $c.Thumbprint, $store, $c.NotAfter)
                if (Confirm-Action -Target $label -Action 'Remove certificate' -ForceFlag:$ForceFlag) {
                    if ($store -eq 'LocalMachine' -and -not (Test-IsElevated)) {
                        Write-Warning '  Cannot remove from LocalMachine\My without elevation. Re-run as Administrator.'
                        continue
                    }
                    try {
                        Remove-Item -LiteralPath ("Cert:\{0}\My\{1}" -f $store, $c.Thumbprint) -Force -ErrorAction Stop
                        Write-Host '  Removed.' -ForegroundColor Green
                    } catch {
                        Write-Warning ("Failed to remove certificate {0}: {1}" -f $c.Thumbprint, $_.Exception.Message)
                    }
                }
            }
        }
    } else {
        Write-Host '' ; Write-Host 'Local certificate(s) left in place. Re-run with -RemoveCertificate to offer them for removal.' -ForegroundColor DarkGray
    }

    # ---- 7. Handoff profile JSON --------------------------------------------
    Write-Step 'Handoff profile JSON...'
    if (Test-Path -LiteralPath $ProfileOutPath) {
        if (Confirm-Action -Target $ProfileOutPath -Action 'Delete handoff profile JSON' -ForceFlag:$ForceFlag) {
            try {
                Remove-Item -LiteralPath $ProfileOutPath -Force -ErrorAction Stop
                Write-Host '  Deleted.' -ForegroundColor Green
            } catch {
                Write-Warning ("Failed to delete {0}: {1}" -f $ProfileOutPath, $_.Exception.Message)
            }
        }
    } else {
        Write-Host ("  No file at {0}." -f $ProfileOutPath) -ForegroundColor DarkGray
    }

    # ---- 8. Sensor's DPAPI-encrypted profile (profile.dat) -------------------
    # This is the one the sensor script actually reads on each run. It
    # lives under %ProgramData% on the PRTG probe host and is DPAPI-bound
    # to this machine (LocalMachine scope), so this step only makes sense
    # when unregister is being run on the probe itself - which is also
    # the most common case for "I'm decommissioning this sensor".
    Write-Step "Sensor's encrypted profile (profile.dat)..."
    $sensorProfile = Join-Path $SensorDataRoot 'profile.dat'
    $sensorDraft   = Join-Path $SensorDataRoot 'profile.draft.dat'
    $sensorHits    = @()
    foreach ($candidate in @($sensorProfile, $sensorDraft)) {
        if (Test-Path -LiteralPath $candidate) { $sensorHits += $candidate }
    }
    if ($sensorHits.Count -eq 0) {
        Write-Host ("  No profile.dat on this host (looked in {0})." -f $SensorDataRoot) -ForegroundColor DarkGray
        Write-Host '  If this machine is not the PRTG probe, delete profile.dat manually on the probe host instead.' -ForegroundColor DarkGray
    } else {
        # -RemoveProfileFile is treated as an additional auto-yes for
        # this specific prompt (so "yes, remove my profile" is a
        # single-switch answer) on top of the global -Force.
        $autoYesProfile = ($ForceFlag -or $RemoveProfileFile)
        foreach ($p in $sensorHits) {
            if (Confirm-Action -Target $p -Action "Delete sensor's encrypted profile" -ForceFlag:$autoYesProfile) {
                try {
                    Remove-Item -LiteralPath $p -Force -ErrorAction Stop
                    Write-Host '  Deleted.' -ForegroundColor Green
                } catch {
                    Write-Warning ("Failed to delete {0}: {1}" -f $p, $_.Exception.Message)
                    if ($_.Exception.Message -match 'Access is denied|UnauthorizedAccess') {
                        Write-Warning '  profile.dat lives under %ProgramData% and typically requires Administrator to remove. Re-run this script from an elevated PowerShell.'
                    }
                }
            }
        }
    }

    Write-Host ''
    Write-Host '=========================================================' -ForegroundColor Cyan
    Write-Host '  Unregister finished.' -ForegroundColor Cyan
    Write-Host '=========================================================' -ForegroundColor Cyan
    Write-Host ''
}

# ==============================================================================
# MAIN
# ==============================================================================

try {
    Write-Step 'Preflight...'

    # Unregister doesn't install anything locally; skip the elevation gate
    # unless the caller asked to remove LocalMachine certs.
    $requireElevation = $false
    if ($Unregister) {
        if ($RemoveCertificate -and -not (Test-IsElevated)) {
            Write-Warning 'Not elevated: LocalMachine\My certificates will be skipped during removal. Re-launch as Administrator if you need those removed.'
        }
    } elseif ($InstallCertLocalMachine -and -not (Test-IsElevated)) {
        $requireElevation = $true
    }
    if ($requireElevation) {
        throw @'
This script is running WITHOUT Administrator rights, but -InstallCertLocalMachine is $true.
Installing the private key into Cert:\LocalMachine\My requires elevation; the PRTG probe service account cannot see certificates in CurrentUser\My, so a non-elevated run is not useful on a probe host.

Choose ONE of:
  1. Re-launch from an elevated PowerShell window (right-click -> Run as administrator) and re-run this script. It is idempotent - existing app registration, consent, certificate, and RBAC role will all be reused.
  2. If this host is NOT the PRTG probe (e.g. you are just provisioning the Azure objects from your admin workstation), re-run with:
         .\Initialize-DefenderQuarantineAzure.ps1 -InstallCertLocalMachine:$false
     You can then export the certificate PFX manually and import it on the probe.
'@
    }

    Assert-NoStaleGraphSdk

    foreach ($h in @('login.microsoftonline.com','graph.microsoft.com')) {
        if (-not (Test-NetReachable -HostName $h)) {
            throw ("Cannot reach {0}:443. Check DNS / outbound firewall rules before retrying." -f $h)
        }
    }
    Write-Host 'Preflight OK.' -ForegroundColor Green

    Write-Step 'Ensuring ExchangeOnlineManagement module...'
    Initialize-ExoModuleOnly

    $tenantForLogin = if ($TenantId) { $TenantId } else { 'common' }
    $tok = Invoke-DeviceCodeFlow -Tenant $tenantForLogin `
                                 -ClientId $Script:DeviceCodeClientId `
                                 -Scopes   $Script:GraphScopes
    if (-not $tok.AccessToken) { throw 'Failed to acquire Graph access token.' }

    # If the caller didn't pass a tenant, use whatever the token says we're in.
    $resolvedTenantId = if ($tok.TenantId) { $tok.TenantId } else { $TenantId }

    $org = Resolve-TenantOrganization -Override $Organization -AccessToken $tok.AccessToken
    Write-Host ("Exchange Online organisation: {0}" -f $org) -ForegroundColor Gray

    if ($Unregister) {
        Invoke-Unregister `
            -AccessToken        $tok.AccessToken `
            -TenantId           $resolvedTenantId `
            -Organization       $org `
            -AppDisplayName     $AppDisplayName `
            -CertSubject        $CertSubject `
            -ExchangeRole       $ExchangeRole `
            -ProfileOutPath     $ProfileOutPath `
            -RemoveCertificate:$RemoveCertificate `
            -RemoveProfileFile:$RemoveProfileFile `
            -ForceFlag:$Force `
            -OverrideExoClientId $ExoClientId
        return
    }

    Write-Step ("Ensuring app registration '{0}'..." -f $AppDisplayName)
    $app = New-OrGetAppRegistration -DisplayName $AppDisplayName -AccessToken $tok.AccessToken
    $sp  = New-OrGetServicePrincipal -AppId $app.appId -AccessToken $tok.AccessToken

    Write-Step 'Granting admin consent for Exchange.ManageAsApp...'
    Grant-ExoAdminConsent -AppSpId $sp.id -AccessToken $tok.AccessToken

    Write-Step 'Ensuring certificate...'
    $certInfo = Get-OrNewSelfSignedCert -Subject $CertSubject -ValidityYears $CertValidityYears -PreferLocalMachine:$InstallCertLocalMachine
    $cert     = $certInfo.Cert

    Add-CertToApp -AppObjectId $app.id -Cert $cert -AccessToken $tok.AccessToken

    if ($InstallCertLocalMachine -and $certInfo.Store -ne 'LocalMachine') {
        Copy-CertToLocalMachine -SourceCert $cert
    }

    if ($SkipRbacAssignment) {
        Write-Step 'Skipping Exchange RBAC assignment (-SkipRbacAssignment).'
        Write-Host '  You indicated that the service principal already has the equivalent EXO RBAC rights' -ForegroundColor Gray
        Write-Host '  (e.g. membership in a role group such as "PRTG-Quarantine-Readers" that carries the' -ForegroundColor Gray
        Write-Host '  Security Reader role). No role assignment will be created.' -ForegroundColor Gray
        Write-Host ("  Service principal ObjectId: {0}" -f $sp.id) -ForegroundColor DarkGray
        Write-Host ("  Service principal AppId:    {0}" -f $sp.appId) -ForegroundColor DarkGray
        Write-Host ("  Expected role (directly or via role group): {0}" -f $ExchangeRole) -ForegroundColor DarkGray
        Write-Host '  If the validation step below fails with a permissions error, the assignment is NOT' -ForegroundColor DarkGray
        Write-Host '  actually in place for this specific service principal.' -ForegroundColor DarkGray
    } else {
        Grant-ExoRbacRole -Organization $org -TenantId $resolvedTenantId -AppObjectIdInTenant $sp.id -AppId $sp.appId -AppDisplayName $AppDisplayName -Role $ExchangeRole -OverrideExoClientId $ExoClientId
    }

    if (-not $SkipValidation) {
        # Entra + Exchange role propagation can take anywhere from seconds
        # to ~10 minutes. Retry with backoff and tell the user exactly what
        # we are doing and why so "slow" never looks like "hung".
        Write-Notice -Title 'Final validation (up to ~2 minutes)' -Lines @(
            'Connecting to Exchange Online app-only and running a tiny Get-QuarantineMessage call to prove end-to-end.',
            '',
            'Entra / Exchange role propagation is eventually consistent.',
            'We will retry up to 4 times with backoff (total ~100s).',
            'If it still fails the script will finish cleanly and you can re-run the sensor in a few minutes.'
        )
        # Give EXO a brief moment to make the freshly-created role
        # assignment visible to app-only auth. Without this a cold
        # validate-immediately-after-assign pretty reliably lands on
        # the benign "role assigned to application ... isn't supported
        # in this scenario" error on attempt 1 (which is just EXO's
        # own access-token cache lagging the management layer). A few
        # seconds is usually all it needs.
        Write-Host 'Giving EXO 15 seconds to propagate the role assignment before validating...' -ForegroundColor DarkGray
        Start-Sleep -Seconds 15
        $ok = $false
        for ($i = 1; $i -le 4; $i++) {
            Write-Host ("  Validation attempt {0}/4..." -f $i) -ForegroundColor Cyan
            try {
                if (Test-AppOnlyQuarantineAccess -Organization $org -AppId $app.appId -Thumbprint $cert.Thumbprint) {
                    $ok = $true; break
                }
            } catch {
                $errMsg = $_.Exception.Message
                Write-Host ("  Attempt {0}/4 failed: {1}" -f $i, $errMsg) -ForegroundColor DarkYellow
                if ($i -lt 4) {
                    # "Role ... isn't supported in this scenario" is the
                    # access-token-cache-lag error described above. It
                    # typically clears on its own within ~15-30s, so give
                    # it a slightly longer first wait when we see it.
                    $isTokenLag = ($errMsg -match "isn'?t supported in this scenario" -or
                                   $errMsg -match 'role assigned to application')
                    $waitSec = if ($isTokenLag -and $i -eq 1) { 25 } else { 10 * $i }
                    Write-Host ("  Waiting {0}s for propagation before retry..." -f $waitSec) -ForegroundColor DarkGray
                    Start-Sleep -Seconds $waitSec
                }
            }
        }
        if (-not $ok) {
            Write-Warning 'App-only validation did not succeed. Entra / EXO role propagation can take up to 10 minutes; retry the sensor shortly.'
        }
    }

    $profileObj = @{
        TenantId               = $resolvedTenantId
        ClientId               = $app.appId
        Organization           = $org
        CertificateThumbprint  = $cert.Thumbprint
        DefaultExpiredSoonDays = 2
        CreatedUtc             = (Get-Date).ToUniversalTime().ToString('o')
        BootstrapSource        = 'Initialize-DefenderQuarantineAzure.ps1'
    }
    Save-ProfileJson -Config $profileObj -Path $ProfileOutPath -Overwrite:$OverwriteProfile

    Write-Host ''
    Write-Host '=========================================================' -ForegroundColor Cyan
    Write-Host '  Azure bootstrap complete. Hand off to the PRTG sensor: ' -ForegroundColor Cyan
    Write-Host '=========================================================' -ForegroundColor Cyan
    Write-Host ''
    # Emit on a single line so the operator can triple-click-select and
    # paste without worrying about the backtick line-continuation or the
    # leading ".\" being lost (a common copy/paste gotcha in PowerShell).
    Write-Host ('  .\Get-DefenderQuarantinePrtg.ps1 -ImportProfile -RemoveAfterImport -ProfileJsonPath "{0}"' -f $ProfileOutPath) -ForegroundColor Yellow
    Write-Host ''
    Write-Host 'Tip: the handoff JSON contains tenant / app / cert identifiers but no' -ForegroundColor DarkGray
    Write-Host '     secret material. -RemoveAfterImport shreds and deletes it so it' -ForegroundColor DarkGray
    Write-Host '     does not linger on disk; the private key stays in LocalMachine\My.' -ForegroundColor DarkGray
    Write-Host ''
} catch {
    Write-Error $_
    exit 1
}
