<#
.SYNOPSIS
    CI smoke test for the PRTG Defender Quarantine sensor and its Azure
    bootstrap helper.

.DESCRIPTION
    Stages:
      [1] AST parse both scripts to catch syntax errors.
      [2] PSScriptAnalyzer over both scripts, fail on Error severity.
      [3] Sensor functional: stub Exchange Online cmdlets, inject a fake
          message set through Get-QuarantineMetrics, assert Write-PrtgOutput
          emits valid PRTG XML with the expected channels and NO limit tags.
      [4] Azure helper functional: stub Invoke-DeviceCodeFlow +
          Invoke-GraphRequest + EXO cmdlets, exercise Save-ProfileJson, and
          round-trip a helper-produced profile JSON through the sensor's
          Invoke-ImportProfile -> Import-ProfileObject (DPAPI encrypt +
          decrypt) to prove the hand-off contract holds.

    Designed to run on a Windows GitHub runner with PowerShell 5.1.
#>

param(
    [string]$RepoRoot = (Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath)))
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Assert-True {
    param([bool]$Condition,[string]$Message)
    if (-not $Condition) { throw ("Assertion failed: {0}" -f $Message) }
}

$sensor = Join-Path $RepoRoot 'Get-DefenderQuarantinePrtg.ps1'
$azure  = Join-Path $RepoRoot 'Initialize-DefenderQuarantineAzure.ps1'

foreach ($p in @($sensor, $azure)) {
    Assert-True (Test-Path -LiteralPath $p) ("Script not found: {0}" -f $p)
}

Write-Host '[1/4] Parsing scripts with PowerShell AST...' -ForegroundColor Cyan
foreach ($p in @($sensor, $azure)) {
    $tokens = $null; $errors = $null
    [System.Management.Automation.Language.Parser]::ParseFile($p, [ref]$tokens, [ref]$errors) | Out-Null
    if ($errors -and $errors.Count -gt 0) {
        $errors | ForEach-Object { Write-Host ($_.ToString()) -ForegroundColor Red }
        throw ("Parse errors in {0}" -f $p)
    }
    Write-Host ("  OK  {0}" -f (Split-Path -Leaf $p)) -ForegroundColor Green
}

Write-Host '[2/4] Running PSScriptAnalyzer...' -ForegroundColor Cyan
if (-not (Get-Module -ListAvailable -Name PSScriptAnalyzer)) {
    Install-Module -Name PSScriptAnalyzer -Scope CurrentUser -Force -AllowClobber -ErrorAction Stop
}
Import-Module PSScriptAnalyzer -ErrorAction Stop

$allIssues = @()
foreach ($p in @($sensor, $azure)) {
    $issues = Invoke-ScriptAnalyzer -Path $p -Severity @('Error','Warning')
    if ($issues) {
        $issues | Format-Table RuleName, Severity, Line, Message -AutoSize | Out-String | Write-Host
        $allIssues += $issues
    }
}
$errs = @($allIssues | Where-Object { $_.Severity -eq 'Error' })
if ($errs.Count -gt 0) {
    throw ("PSScriptAnalyzer reported {0} Error-severity issues." -f $errs.Count)
}

Write-Host '[3/4] Sensor: synthetic metrics + XML emission test...' -ForegroundColor Cyan

# Avoid name collision with the real module.
Remove-Module ExchangeOnlineManagement -ErrorAction SilentlyContinue
New-Module -Name ExchangeOnlineManagementStub -ScriptBlock {
    function Connect-ExchangeOnline     { param([Parameter(ValueFromRemainingArguments)]$Args) }
    function Disconnect-ExchangeOnline  { param([Parameter(ValueFromRemainingArguments)]$Args) }
    function Get-ConnectionInformation  { @() }
    function Get-QuarantineMessage      { param([Parameter(ValueFromRemainingArguments)]$Args) @() }
    Export-ModuleMember -Function *
} | Import-Module -Force

# Pretend we're in the default (Run) param set without actually executing main.
# We only want the function definitions.
$scriptText = Get-Content -LiteralPath $sensor -Raw
# Sensor places a "# MAIN" banner above the top-level try/catch wrapper.
# Everything above the banner is safe to dot-source (param + functions only).
$mainMarker = '# MAIN'
$cutIndex = $scriptText.IndexOf($mainMarker)
if ($cutIndex -lt 0) { throw 'Could not locate "# MAIN" marker in sensor.' }
$fnText = $scriptText.Substring(0, $cutIndex)

# Inject a stand-in param block so Set-StrictMode + script vars still work.
$tmp = Join-Path $env:TEMP ('sensor-smoke-{0}.ps1' -f ([guid]::NewGuid().ToString('N')))
Set-Content -LiteralPath $tmp -Value $fnText -Encoding UTF8
try {
    . $tmp

    $now = Get-Date
    $fake = @(
        [pscustomobject]@{ ReceivedTime=$now.AddHours(-1);  Type='HighConfPhish';         RecipientAddress='a@x.com'; SenderAddress='spammer@bad.com';  Released=$false; ReleaseStatus='NotReleased'; Expires=$now.AddDays(1);  PolicyName='Anti-Phish'; RuleName='P1'; PolicyType='AntiPhish' },
        [pscustomobject]@{ ReceivedTime=$now.AddHours(-2);  Type='Malware';               RecipientAddress='b@x.com'; SenderAddress='sender2@bad.com'; Released=$true;  ReleaseStatus='Released';    Expires=$now.AddDays(5);  PolicyName='AV';         RuleName='M1'; PolicyType='AntiMalware' },
        [pscustomobject]@{ ReceivedTime=$now.AddHours(-25); Type='Spam';                  RecipientAddress='a@x.com'; SenderAddress='junk@bad.com';    Released=$false; ReleaseStatus='NotReleased'; Expires=$now.AddHours(12); PolicyName='AS';        RuleName='S1'; PolicyType='AntiSpam' },
        [pscustomobject]@{ ReceivedTime=$now.AddDays(-8);   Type='Bulk';                  RecipientAddress='c@x.com'; SenderAddress='news@bad.com';    Released=$false; ReleaseStatus='NotReleased'; Expires=$now.AddDays(10); PolicyName='AS';        RuleName='B1'; PolicyType='AntiSpam' }
    )

    $metrics = Get-QuarantineMetrics -Messages $fake -ExpiredSoonDays 2
    Assert-True ($metrics.Total -eq 4) ("Total expected 4, got {0}" -f $metrics.Total)
    Assert-True ($metrics.Phish -eq 1) 'Phish count'
    Assert-True ($metrics.Malware -eq 1) 'Malware count'
    Assert-True ($metrics.Released24h -ge 1) 'Released in 24h'

    # Write-PrtgOutput emits to [Console]::Out directly so normal pipeline /
    # redirection capture does not work. Temporarily swap Console.Out for a
    # StringWriter to grab the bytes.
    $origOut = [Console]::Out
    $sw = New-Object System.IO.StringWriter
    try {
        [Console]::SetOut($sw)
        Write-PrtgOutput -Metrics $metrics
    } finally {
        [Console]::SetOut($origOut)
    }
    $stdout = $sw.ToString()

    Assert-True ($stdout -match '<prtg>')     'XML must contain <prtg>'
    Assert-True ($stdout -match '<result>')   'XML must contain <result>'
    Assert-True ($stdout -notmatch '<limitmode>') 'XML must NOT contain <limitmode>'
    Assert-True ($stdout -match 'Total Quarantined') 'Expected "Total Quarantined" channel'

    # Must be valid XML.
    try {
        [xml]$null = $stdout
    } catch {
        throw ("Emitted PRTG output is not valid XML: {0}" -f $_.Exception.Message)
    }

    Write-Host '  OK  synthetic metrics -> valid PRTG XML' -ForegroundColor Green
} finally {
    if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
}

Write-Host '[4/4] Azure helper: function + handoff round-trip...' -ForegroundColor Cyan

# The sensor script is already dot-sourced (we have Save-ProfileObject,
# Import-ProfileObject, Invoke-ImportProfile available in this session).
# We now stub out every external dependency of Initialize-DefenderQuarantineAzure.ps1
# and dot-source everything above its "# MAIN" banner.

Remove-Module ExchangeOnlineManagementStub -ErrorAction SilentlyContinue
New-Module -Name AzureHelperStubs -ScriptBlock {
    # The helper no longer uses the Microsoft.Graph PowerShell SDK - it talks
    # to Graph over raw HTTPS via Invoke-GraphRequest, and signs in via
    # Invoke-DeviceCodeFlow. Stubs for those two functions are installed AFTER
    # we dot-source the helper so they override the real definitions.
    # This module only needs to stub the EXO cmdlets.
    function Connect-ExchangeOnline       { param([Parameter(ValueFromRemainingArguments)]$Rest) }
    function Disconnect-ExchangeOnline    { param([Parameter(ValueFromRemainingArguments)]$Rest) }
    function Get-QuarantineMessage        { param([Parameter(ValueFromRemainingArguments)]$Rest) ,@() }
    function Get-ManagementRoleAssignment { param([Parameter(ValueFromRemainingArguments)]$Rest) ,@() }
    function New-ManagementRoleAssignment { param([Parameter(ValueFromRemainingArguments)]$Rest)
        [pscustomobject]@{ Name = 'stub-role'; Role = 'Security Reader' }
    }
    Export-ModuleMember -Function *
} | Import-Module -Force

# Dot-source the Azure helper's function block (everything above "# MAIN").
$azureText = Get-Content -LiteralPath $azure -Raw
$mainIdx   = $azureText.IndexOf('# MAIN')
if ($mainIdx -lt 0) { throw 'Could not locate "# MAIN" marker in Azure helper.' }
$tmpAz = Join-Path $env:TEMP ('azure-helper-smoke-{0}.ps1' -f ([guid]::NewGuid().ToString('N')))
Set-Content -LiteralPath $tmpAz -Value ($azureText.Substring(0, $mainIdx)) -Encoding UTF8
try {
    # The function block starts with a param() from the real script; dot-sourcing
    # a script with param() binds the caller's $args. Pass none.
    . $tmpAz

    # Override the Graph REST / device-code functions with test stubs. Because
    # the helper defines them inline, these definitions replace those in the
    # current script scope (function definitions are last-writer-wins within
    # the same scope).
    $script:StubApp = $null
    function Invoke-DeviceCodeFlow {
        param([Parameter(ValueFromRemainingArguments)]$Rest)
        [pscustomobject]@{
            AccessToken = 'stub-access-token'
            ExpiresAt   = (Get-Date).AddMinutes(60)
            TenantId    = '00000000-0000-0000-0000-000000000001'
            Account     = 'ci@contoso.onmicrosoft.com'
        }
    }
    function Invoke-GraphRequest {
        param(
            [string]$Method,
            [string]$Path,
            $Body,
            [string]$AccessToken,
            [int]$MaxRetries
        )
        switch -Regex ($Path) {
            '^/v1\.0/organization$' {
                return @{ value = @(@{ verifiedDomains = @(@{ name = 'contoso.onmicrosoft.com'; isInitial = $true }) }) }
            }
            '^/v1\.0/applications/[^/?]+$' {
                if ($Method -eq 'PATCH') { return @{} }
                if ($script:StubApp) { return $script:StubApp }
                return @{}
            }
            '^/v1\.0/applications\?' {
                return @{ value = @() }
            }
            '^/v1\.0/applications$' {
                if ($Method -eq 'POST') {
                    $dn = 'StubApp'
                    try { if ($Body -and $Body.Contains('displayName')) { $dn = [string]$Body['displayName'] } } catch {}
                    $script:StubApp = @{
                        id                      = '11111111-1111-1111-1111-111111111111'
                        appId                   = '22222222-2222-2222-2222-222222222222'
                        displayName             = $dn
                        requiredResourceAccess  = @()
                        keyCredentials          = @()
                    }
                    return $script:StubApp
                }
                return @{}
            }
            '^/v1\.0/servicePrincipals\?.*appId.*00000002' {
                return @{ value = @(@{ id = 'ee000000-0000-0000-0000-000000000002'; appId = '00000002-0000-0ff1-ce00-000000000000' }) }
            }
            '^/v1\.0/servicePrincipals\?' {
                return @{ value = @() }
            }
            '^/v1\.0/servicePrincipals$' {
                return @{ id = '33333333-3333-3333-3333-333333333333'; appId = '22222222-2222-2222-2222-222222222222' }
            }
            '^/v1\.0/servicePrincipals/[^/]+/appRoleAssignments$' {
                if ($Method -eq 'GET') { return @{ value = @() } }
                return @{ id = 'assign-stub' }
            }
            default { return @{} }
        }
    }

    # 4a. Save-ProfileJson writes a complete, well-formed profile JSON.
    $profileOut = Join-Path $env:TEMP ('ci-profile-{0}.json' -f ([guid]::NewGuid().ToString('N')))
    try {
        Save-ProfileJson -Config @{
            TenantId               = '00000000-0000-0000-0000-000000000001'
            ClientId               = '22222222-2222-2222-2222-222222222222'
            Organization           = 'contoso.onmicrosoft.com'
            CertificateThumbprint  = '1234567890ABCDEF1234567890ABCDEF12345678'
            DefaultExpiredSoonDays = 2
            CreatedUtc             = (Get-Date).ToUniversalTime().ToString('o')
            BootstrapSource        = 'smoke-test'
        } -Path $profileOut

        Assert-True (Test-Path -LiteralPath $profileOut) 'Save-ProfileJson should create the output file.'
        $loaded = Get-Content -LiteralPath $profileOut -Raw | ConvertFrom-Json
        foreach ($k in 'TenantId','ClientId','Organization','CertificateThumbprint') {
            Assert-True ([bool]$loaded.$k) ("Saved JSON missing field {0}" -f $k)
        }
        Write-Host '  OK  Save-ProfileJson wrote a valid, complete profile JSON' -ForegroundColor Green

        # 4b. Invoke-DeviceCodeFlow stub returns a usable token object.
        $tok = Invoke-DeviceCodeFlow
        Assert-True ([bool]$tok.AccessToken) 'Device-code stub should produce an AccessToken.'
        Assert-True ($tok.TenantId -eq '00000000-0000-0000-0000-000000000001') 'Device-code stub tenant id'
        Write-Host '  OK  Invoke-DeviceCodeFlow yields an access token + tenant id' -ForegroundColor Green

        # 4c. Resolve-TenantOrganization uses the stubbed tenant default domain.
        $org = Resolve-TenantOrganization -Override $null -AccessToken $tok.AccessToken
        Assert-True ($org -eq 'contoso.onmicrosoft.com') 'Resolve-TenantOrganization should prefer the initial verified domain.'
        Write-Host '  OK  Resolve-TenantOrganization honours initial domain' -ForegroundColor Green

        # 4d. New-OrGetAppRegistration POSTs to /v1.0/applications when nothing
        #     matches and returns an object with appId.
        $app = New-OrGetAppRegistration -DisplayName 'PRTG-SmokeTest' -AccessToken $tok.AccessToken
        Assert-True ($app.appId -match '^[0-9a-fA-F-]{36}$') 'New-OrGetAppRegistration must return an appId.'
        Write-Host '  OK  New-OrGetAppRegistration returns an appId' -ForegroundColor Green

        # 4e. Full hand-off round-trip: helper-JSON -> sensor Invoke-ImportProfile
        #     -> DPAPI-encrypted profile.dat -> Import-ProfileObject -> original values.
        $oldDataRoot = $Script:DataRoot
        $oldProfile  = $Script:ProfilePath
        $oldDraft    = $Script:DraftPath
        $oldLogDir   = $Script:LogDir
        $sandbox     = Join-Path $env:TEMP ('ci-sensor-state-{0}' -f ([guid]::NewGuid().ToString('N')))
        New-Item -ItemType Directory -Path $sandbox -Force | Out-Null
        $Script:DataRoot    = $sandbox
        $Script:LogDir      = Join-Path $sandbox 'Logs'
        $Script:ProfilePath = Join-Path $sandbox 'profile.dat'
        $Script:DraftPath   = Join-Path $sandbox 'profile.draft.dat'
        try {
            Invoke-ImportProfile -JsonPath $profileOut 3>$null
            Assert-True (Test-Path -LiteralPath $Script:ProfilePath) 'Invoke-ImportProfile must write the encrypted profile.dat.'
            $cfg = Import-ProfileObject -Path $Script:ProfilePath
            Assert-True ($cfg.TenantId      -eq '00000000-0000-0000-0000-000000000001') 'Round-tripped TenantId'
            Assert-True ($cfg.ClientId      -eq '22222222-2222-2222-2222-222222222222') 'Round-tripped ClientId'
            Assert-True ($cfg.Organization  -eq 'contoso.onmicrosoft.com')             'Round-tripped Organization'
            Assert-True (Test-ProfileValid $cfg) 'Round-tripped profile must pass Test-ProfileValid.'
            Write-Host '  OK  helper JSON -> sensor Invoke-ImportProfile -> DPAPI round-trip' -ForegroundColor Green

            # 4f. Invoke-Unregister with -Force: our Graph stub needs two
            #     extra routes. Extend it in-place (re-define the function),
            #     then call Invoke-Unregister and assert it doesn't throw.
            #     Track DELETEs so subsequent GETs on the same path return
            #     404, which is what the new post-delete verification
            #     (Invoke-IdempotentGraphDelete + explicit post-check in
            #     Invoke-Unregister) requires.
            $Script:DeletedPaths = @{}
            function Invoke-GraphRequest {
                param(
                    [string]$Method,
                    [string]$Path,
                    $Body,
                    [string]$AccessToken,
                    [int]$MaxRetries
                )
                if ($Method -in 'GET','DELETE' -and $Script:DeletedPaths.ContainsKey($Path)) {
                    throw ("Graph {0} {1} failed (404): Request_ResourceNotFound: Resource does not exist." -f $Method, $Path)
                }
                switch -Regex ($Path) {
                    '^/v1\.0/organization$' {
                        return @{ value = @(@{ verifiedDomains = @(@{ name = 'contoso.onmicrosoft.com'; isInitial = $true }) }) }
                    }
                    '^/v1\.0/applications/[^/?]+$' {
                        if ($Method -eq 'DELETE') { $Script:DeletedPaths[$Path] = $true; return $null }
                        return @{ id = '11111111-1111-1111-1111-111111111111'; appId = '22222222-2222-2222-2222-222222222222'; displayName = 'PRTG-SmokeTest' }
                    }
                    '^/v1\.0/applications\?' {
                        return @{ value = @(@{ id = '11111111-1111-1111-1111-111111111111'; appId = '22222222-2222-2222-2222-222222222222'; displayName = 'PRTG-SmokeTest' }) }
                    }
                    '^/v1\.0/servicePrincipals/[^/]+/appRoleAssignments/[^/]+$' {
                        if ($Method -eq 'DELETE') { $Script:DeletedPaths[$Path] = $true; return $null }
                        return @{}
                    }
                    '^/v1\.0/servicePrincipals/[^/]+/appRoleAssignments$' {
                        return @{ value = @(@{ id = 'ara-1'; resourceId = 'ee000000-0000-0000-0000-000000000002'; resourceDisplayName = 'Office 365 Exchange Online'; appRoleId = 'dc50a0fb-09a3-484d-be87-e023b12c6440' }) }
                    }
                    '^/v1\.0/servicePrincipals/[^/]+$' {
                        if ($Method -eq 'DELETE') { $Script:DeletedPaths[$Path] = $true; return $null }
                        return @{ id = '33333333-3333-3333-3333-333333333333'; appId = '22222222-2222-2222-2222-222222222222' }
                    }
                    '^/v1\.0/servicePrincipals\?.*appId.*00000002' {
                        return @{ value = @(@{ id = 'ee000000-0000-0000-0000-000000000002'; appId = '00000002-0000-0ff1-ce00-000000000000' }) }
                    }
                    '^/v1\.0/servicePrincipals\?' {
                        return @{ value = @(@{ id = '33333333-3333-3333-3333-333333333333'; appId = '22222222-2222-2222-2222-222222222222' }) }
                    }
                    default { return @{} }
                }
            }

            $unregProfile = Join-Path $env:TEMP ('ci-unreg-profile-{0}.json' -f ([guid]::NewGuid().ToString('N')))
            Set-Content -LiteralPath $unregProfile -Value '{"stub":true}' -Encoding UTF8
            try {
                Invoke-Unregister `
                    -AccessToken    'stub' `
                    -TenantId       '00000000-0000-0000-0000-000000000001' `
                    -Organization   'contoso.onmicrosoft.com' `
                    -AppDisplayName 'PRTG-SmokeTest' `
                    -CertSubject    'CN=PRTG-SmokeTest' `
                    -ExchangeRole   'Security Reader' `
                    -ProfileOutPath $unregProfile `
                    -RemoveProfileFile `
                    -SensorDataRoot $sandbox `
                    -ForceFlag 3>$null
                Assert-True (-not (Test-Path -LiteralPath $unregProfile)) 'Unregister -Force -RemoveProfileFile should delete the handoff JSON.'
                Write-Host '  OK  Invoke-Unregister -Force completes and removes the handoff JSON' -ForegroundColor Green
            } finally {
                if (Test-Path -LiteralPath $unregProfile) { Remove-Item -LiteralPath $unregProfile -Force -ErrorAction SilentlyContinue }
            }
        } finally {
            $Script:DataRoot    = $oldDataRoot
            $Script:ProfilePath = $oldProfile
            $Script:DraftPath   = $oldDraft
            $Script:LogDir      = $oldLogDir
            if (Test-Path -LiteralPath $sandbox) { Remove-Item -LiteralPath $sandbox -Recurse -Force -ErrorAction SilentlyContinue }
        }
    } finally {
        if (Test-Path -LiteralPath $profileOut) { Remove-Item -LiteralPath $profileOut -Force -ErrorAction SilentlyContinue }
    }
} finally {
    if (Test-Path -LiteralPath $tmpAz) { Remove-Item -LiteralPath $tmpAz -Force -ErrorAction SilentlyContinue }
    Remove-Module AzureHelperStubs     -ErrorAction SilentlyContinue
    Remove-Module ExchangeOnlineManagementStub -ErrorAction SilentlyContinue
}

Write-Host ''
Write-Host 'Smoke test passed.' -ForegroundColor Green
