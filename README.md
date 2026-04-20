# PRTG Defender Quarantine Sensor

[![CI status](https://github.com/tinylama/prtg-m365-quarantine-sensor/actions/workflows/release.yml/badge.svg?branch=main)](https://github.com/tinylama/prtg-m365-quarantine-sensor/actions/workflows/release.yml) [![Latest release](https://img.shields.io/github/v/release/tinylama/prtg-m365-quarantine-sensor?sort=semver&display_name=tag&label=release)](https://github.com/tinylama/prtg-m365-quarantine-sensor/releases/latest) [![Release date](https://img.shields.io/github/release-date/tinylama/prtg-m365-quarantine-sensor)](https://github.com/tinylama/prtg-m365-quarantine-sensor/releases/latest) [![PowerShell 5.1](https://img.shields.io/badge/PowerShell-5.1-5391FE?logo=powershell&logoColor=white)](https://learn.microsoft.com/en-us/powershell/scripting/windows-powershell/install/installing-windows-powershell) [![Platform Windows](https://img.shields.io/badge/platform-Windows-0078D6?logo=windows&logoColor=white)](#2-prerequisites) [![PRTG EXE Script Advanced](https://img.shields.io/badge/PRTG-EXE%2FScript%20Advanced-1B73C0)](#9-prtg-sensor-creation)

A PRTG **EXE/Script Advanced** sensor for Microsoft 365 Defender (Exchange
Online) quarantine metrics. Certificate-based app-only authentication, 21
metric channels, offline-install friendly, PowerShell 5.1 only.

> **Spelling.** Prose, comments, and user-facing messages use Australian
> English (e.g. *organisation*, *authorise*). PowerShell verbs, cmdlet
> parameter names, and config-file field names remain the approved
> American spellings (`Initialize-`*, `-Organization`) because PowerShell's
> approved-verbs list and the Exchange Online cmdlet parameters require
> it.

Script file: `[Get-DefenderQuarantinePrtg.ps1](Get-DefenderQuarantinePrtg.ps1)`

---

## 1. Overview and data flow

```
PRTG probe --EXE/Script Advanced--> Get-DefenderQuarantinePrtg.ps1
     |
     |  1. Reads encrypted profile (DPAPI LocalMachine)
     |  2. Loads cert from LocalMachine\My (or CurrentUser\My)
     |  3. Connect-ExchangeOnline (certificate, app-only)
     |  4. Get-QuarantineMessage -PageSize 1000 -Page n   (paged)
     |  5. Aggregates 21 metrics
     |  6. Emits <prtg>...</prtg> XML on stdout
     |  7. Disconnect-ExchangeOnline
     |
PRTG parses XML -> channels, charts, alerts
```

No quarantine content leaves the probe. Only the encrypted profile and
rotated logs are persisted at `C:\ProgramData\PRTG\DefenderQuarantine\`.

---

## 2. Prerequisites


| Item                   | Requirement                                                                                                                                                                  |
| ---------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| OS                     | Windows Server 2016+ / Windows 10+ (the PRTG probe host)                                                                                                                     |
| PowerShell             | 5.1 (Windows PowerShell, not PS7)                                                                                                                                            |
| Module                 | `ExchangeOnlineManagement` 3.0+ (auto-installed by `-Setup` when internet access is available; the **only** module the Azure helper needs - no `Microsoft.Graph.`* anywhere) |
| Entra app registration | Application permission `Exchange.ManageAsApp` (admin consented)                                                                                                              |
| Exchange RBAC          | A role granting `Get-QuarantineMessage` (e.g. **Security Reader** or **Quarantine**)                                                                                         |
| Certificate            | RSA >= 2048, SHA-256, public key on the app reg, private key in `LocalMachine\My` on the PRTG probe                                                                          |
| PRTG                   | v22 or newer, EXE/Script Advanced sensor support                                                                                                                             |
| Service account        | The PRTG Probe service account must have Read on the cert private key and the profile file                                                                                   |


---

## 3. Automated setup (recommended)

The repo ships a second helper script,
`[Initialize-DefenderQuarantineAzure.ps1](Initialize-DefenderQuarantineAzure.ps1)`,
that performs sections 4, 5 and 6 of this document for you. Use it when you
want the shortest possible install path, or when you're rolling out to many
PRTG probes.

### What it does

1. Signs you in via **OAuth 2.0 device code flow** - no modules required,
  just HTTPS. The script prints a short code; you open
   `https://microsoft.com/devicelogin` on any device and enter it, then the
   script resumes automatically. Application Administrator + Exchange
   Administrator are enough; Global Admin works too.
2. Creates or reuses an Entra ID app registration named
  `PRTG-DefenderQuarantine` with application permission
   `Exchange.ManageAsApp`, and grants **tenant-wide admin consent**
   (all over the Microsoft Graph REST API directly).
3. Creates or reuses a 2-year self-signed certificate, uploads the public
  key to the app, and (by default) installs the private key in
   `Cert:\LocalMachine\My` on the current host.
4. Connects to Exchange Online and assigns an RBAC management role
  (default **Security Reader**) to the new service principal.
  > **Expect a SECOND device-code sign-in here.** Exchange RBAC cmdlets
  > can't reuse the Graph token from step 1, so the script acquires an
  > EXO access token the same way - a short code appears right in this
  > PowerShell window and you enter it at
  > [https://microsoft.com/devicelogin](https://microsoft.com/devicelogin) from any device. **No browser
  > is launched by the script** (this deliberately avoids the WAM /
  > embedded-browser sign-in flows that silently fail on RDP, Server
  > Core, and hosts without a default browser). After you sign in,
  > opening a cold EXO session typically takes 30 - 90 seconds; a
  > `... still working (Ns elapsed)` heartbeat prints while it waits.
  > Sign in as an Exchange Administrator (or Global Admin) for the
  > same tenant you used in step 1.
5. Validates the full pipeline by doing an app-only `Connect-ExchangeOnline`
  - `Get-QuarantineMessage -ResultSize 1`. This step is **not**
   interactive but can retry for up to ~2 minutes while Entra / Exchange
   propagate the new role; progress is reported per attempt.
6. Writes a profile JSON (TenantId / ClientId / Organisation / Thumbprint)
  that the sensor can ingest non-interactively via `-ImportProfile`.

> The helper deliberately does **not** install or load any
> `Microsoft.Graph.`* PowerShell modules. Those modules have a known
> assembly-skew bug on Windows PowerShell 5.1 that surfaces as
> `Method 'GetTokenAsync' ... does not have an implementation`. Talking
> to Graph over raw HTTPS avoids it entirely.

### Run it

> **Run this from an elevated PowerShell.** The script refuses to run
> non-elevated unless you also pass `-InstallCertLocalMachine:$false`,
> because the private key has to go into `Cert:\LocalMachine\My` for the
> PRTG probe service to read it.

```powershell
# On the PRTG probe (elevated), after copying both scripts to EXEXML:
.\Initialize-DefenderQuarantineAzure.ps1

# Provision from a non-probe admin workstation (skip the local cert copy):
.\Initialize-DefenderQuarantineAzure.ps1 -InstallCertLocalMachine:$false

# Other optional flags:
#   -AppDisplayName    'PRTG-Quarantine-Prod'
#   -ExchangeRole      'View-Only Recipients'
#   -CertValidityYears 3
#   -TenantId          'contoso.onmicrosoft.com'
#   -SkipValidation
```

The script is **idempotent** - every step reuses existing objects by
default, so re-running from an elevated window after a non-elevated
attempt only performs the cert-import step that failed.

### Hand off to the sensor

The Azure helper prints the exact follow-up command. It's just:

```powershell
.\Get-DefenderQuarantinePrtg.ps1 `
    -ImportProfile -RemoveAfterImport `
    -ProfileJsonPath "$env:ProgramData\PRTG\DefenderQuarantine\profile.import.json"
```

This saves the encrypted profile (DPAPI) without going through the
interactive wizard. `-RemoveAfterImport` overwrites the handoff JSON with
zeroes and deletes it, so identifiers don't linger on disk. The private
key never leaves the Windows certificate store either way.

### When to avoid it

- Your Entra admins **must** review permissions manually before consent.
- You're using a CA-issued certificate instead of a self-signed one; in
that case, create the app reg via the helper but skip the cert step with
`-SkipValidation` and use `-Setup` on the sensor instead.

Sections 4 - 7 below describe the **manual** equivalent of each step in
case your process requires it.

---

## 4. Entra app registration (manual)

### Via the portal

1. Entra admin center -> **App registrations** -> **New registration**
  - Name: `PRTG Defender Quarantine Sensor`
  - Supported account types: Single tenant
2. **API permissions** -> **Add a permission**
  - APIs my organisation uses -> **Office 365 Exchange Online**
  - **Application permissions** -> `Exchange.ManageAsApp` -> **Add**
3. **Grant admin consent** for your tenant.

### Via PowerShell (alternative, requires `Microsoft.Graph`)

> This manual snippet uses the `Microsoft.Graph` PowerShell SDK. On
> Windows PowerShell 5.1 the 2.x SDK has known assembly-skew issues
> (`GetTokenAsync ... does not have an implementation`). If you hit
> them, use the automated helper in section 3 instead - it bypasses
> the SDK and talks to Graph over HTTPS directly.

```powershell
Connect-MgGraph -Scopes "Application.ReadWrite.All","AppRoleAssignment.ReadWrite.All"

$app = New-MgApplication -DisplayName "PRTG Defender Quarantine Sensor"
$sp  = New-MgServicePrincipal -AppId $app.AppId

$exoSp = Get-MgServicePrincipal -Filter "AppId eq '00000002-0000-0ff1-ce00-000000000000'"
$role  = $exoSp.AppRoles | Where-Object { $_.Value -eq 'Exchange.ManageAsApp' }

New-MgServicePrincipalAppRoleAssignment `
    -ServicePrincipalId $sp.Id `
    -PrincipalId        $sp.Id `
    -ResourceId         $exoSp.Id `
    -AppRoleId          $role.Id
```

Capture the **TenantId** and **(App) ClientId** - the Setup wizard needs both.

---

## 5. Exchange RBAC for the service principal

`Exchange.ManageAsApp` alone only opens the door. The service principal
still needs an Exchange RBAC role that includes `Get-QuarantineMessage`.

```powershell
Connect-ExchangeOnline -UserPrincipalName admin@contoso.com

New-ServicePrincipal `
    -AppId       <ClientId> `
    -ObjectId    <EnterpriseAppObjectId> `
    -DisplayName "PRTG Defender Quarantine Sensor"

New-ManagementRoleAssignment `
    -App  <ServicePrincipalObjectId> `
    -Role "Security Reader"
# "Quarantine" also works; a custom role scoped to Get-QuarantineMessage
# is the least-privilege option.
```

Verify:

```powershell
Get-ManagementRoleAssignment -RoleAssignee <SPObjectId>
```

---

## 6. Certificate lifecycle

### Create (elevated PowerShell on the PRTG probe)

```powershell
$cert = New-SelfSignedCertificate `
    -Subject           "CN=PRTG-DefenderQuarantine" `
    -CertStoreLocation "Cert:\LocalMachine\My" `
    -KeyAlgorithm      RSA -KeyLength 2048 `
    -HashAlgorithm     SHA256 `
    -NotAfter          (Get-Date).AddYears(2) `
    -KeyExportPolicy   NonExportable `
    -KeySpec           Signature

Export-Certificate -Cert $cert -FilePath C:\Temp\prtg-defquar.cer
```

### Upload

Entra app registration -> **Certificates & secrets** -> **Certificates** ->
**Upload certificate** -> select `prtg-defquar.cer`.

### Grant PRTG Probe service account read access on the private key

1. Run `certlm.msc`.
2. **Personal** -> **Certificates** -> right-click the cert.
3. **All Tasks** -> **Manage Private Keys**.
4. **Add** the PRTG Probe service account, check **Read**, uncheck everything else.

Record the **Thumbprint** - the Setup wizard needs it.

### Rotation

Before `NotAfter`, create a new cert, upload the `.cer`, re-run `-Setup`
and enter the new thumbprint. Keep the old cert installed until the new
one is confirmed working, then remove the old one from both the app reg
and the cert store.

---

## 7. Install on the PRTG probe

### Online

```powershell
Copy-Item .\Get-DefenderQuarantinePrtg.ps1 `
    "C:\Program Files (x86)\PRTG Network Monitor\Custom Sensors\EXEXML\"
Install-Module ExchangeOnlineManagement -Scope AllUsers -Force
```

Or skip `Install-Module` and let `-Setup` install it on first run.

### Offline (no internet on the PRTG probe)

On an internet-connected build box:

```powershell
.\Get-DefenderQuarantinePrtg.ps1 -ExportPackage -ExportPath C:\Temp
# produces DefenderQuarantinePRTG.zip including the script + the module
```

Copy the zip to the probe, then on the probe:

```powershell
.\Get-DefenderQuarantinePrtg.ps1 -ImportPackage `
    -PackagePath C:\Temp\DefenderQuarantinePRTG.zip
```

---

## 8. First-time configuration

From an elevated PowerShell 5.1 session on the PRTG probe, running as
the PRTG Probe service account (or an admin who can read the private
key for testing):

```powershell
cd "C:\Program Files (x86)\PRTG Network Monitor\Custom Sensors\EXEXML"
.\Get-DefenderQuarantinePrtg.ps1 -Setup
```

The wizard:

- Prompts for **TenantId** (GUID), **ClientId** (GUID), and the Exchange **Organisation** domain.
- Lists every certificate with a private key in **both** `LocalMachine\My`
and `CurrentUser\My`; pick by thumbprint.
- Saves an encrypted draft, then validates by connecting to Exchange Online
and pulling a preview (up to 5 pages).
- Displays a readable preview of the metrics so you can sanity check
before enabling the sensor in PRTG.
- Promotes the draft to the real profile on success.

Re-run `-Setup` any time to reconfigure.

---

## 9. PRTG sensor creation

Create an **EXE/Script Advanced** sensor on the probe device:


| Setting           | Value                                            |
| ----------------- | ------------------------------------------------ |
| Sensor type       | EXE/Script Advanced                              |
| EXE/Script        | `Get-DefenderQuarantinePrtg.ps1`                 |
| Parameters        | `-ExpiredSoonDays 2` (adjust, or omit)           |
| Environment       | Set placeholders as Windows Environment          |
| Security context  | Use Windows credentials of parent device         |
| Mutex name        | `DefenderQuarantine` (prevents overlapping runs) |
| Timeout (sec.)    | `300` (EXO cold-start connects can take 30-60 s) |
| Scanning interval | 5 - 15 minutes (recommended 10 minutes)          |
| Value type        | Per channel -> Absolute                          |
| If value changes  | Ignore (noisy if enabled on counter channels)    |


The parent device should be configured with the PRTG Probe service account
(or an account that can read the cert private key and the DPAPI profile).

### Channels emitted (21)

Total Quarantined, Unprocessed, Release Pending, Expired Soon,
High Confidence Phish, Phish, Malware, Spam, Bulk, Transport Rule,
Policy Hits, Named Policy Hits, Unique Recipients, Unique Senders,
New Last 24h, New Last 7d, Released Last 24h, Released Last 7d,
Top 1 Count, Top 2 Count, Top 3 Count.

---

## 10. Recommended channel alert thresholds

The sensor intentionally emits **no** `<limitmode>` in XML so each
environment sets its own thresholds. Configure in the PRTG GUI:
**Sensor -> Channel -> Enable alerting based on limits**.


| Channel               | Warning at | Error at | Rationale                                             |
| --------------------- | ---------- | -------- | ----------------------------------------------------- |
| Malware               | > 1        | > 10     | any real malware is notable                           |
| High Confidence Phish | > 5        | > 25     | sustained phishing campaign                           |
| Release Pending       | > 10       | > 50     | admin review backlog                                  |
| Unprocessed           | > 200      | > 1000   | broad backlog                                         |
| Expired Soon          | > 0        | > 5      | admin action needed (requires `-ExpiredSoonDays > 0`) |
| Total Quarantined     | > 500      | > 2000   | baseline unusual                                      |
| Released Last 24h     | > 20       | > 100    | possible false-positive wave                          |


Tune to your tenant's normal volume over a 1-week observation period.

---

## 11. Operational notes


| Aspect               | Detail                                                                      |
| -------------------- | --------------------------------------------------------------------------- |
| Log directory        | `C:\ProgramData\PRTG\DefenderQuarantine\Logs`                               |
| Log rotation         | 5 MB size / 30 day age / 20 file count caps                                 |
| Encrypted profile    | `C:\ProgramData\PRTG\DefenderQuarantine\profile.dat`                        |
| Draft (failed setup) | `C:\ProgramData\PRTG\DefenderQuarantine\profile.draft.dat`                  |
| `-DebugOutput`       | Adds `DEBUG` lines to log AND stderr. stderr is NOT mixed into the PRTG XML |
| Paging               | Up to 50 pages x 1000 messages = 50,000 per run                             |
| Setup preview        | Capped at 5 pages x 1000 (5,000) to keep the wizard responsive              |


---

## 12. Security model

- Profile at rest is protected with Windows DPAPI **LocalMachine** scope.
Any local administrator on the probe host can decrypt it. Restrict
membership of the local **Administrators** group accordingly.
- Profile file ACLs are tightened to `SYSTEM` + `BUILTIN\Administrators`
with inheritance disabled.
- Certificate private key must use a **non-exportable** key and be ACL'd
to the PRTG Probe service account with **Read** only.
- Exchange RBAC should grant the minimum role ("Security Reader" or
"Quarantine") and nothing more; a custom role is ideal.
- The sensor never writes quarantine message content to disk - only
aggregate counts.

---

## 13. Troubleshooting


| Symptom                                                                                  | Likely cause / fix                                                                                                                                                                                                        |
| ---------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Certificate ... not found`                                                              | Cert is in the wrong store or the running account cannot see it. Check `certlm.msc`.                                                                                                                                      |
| `AADSTS7000215` / `InvalidClient`                                                        | The cert **public** key is not on the app reg, or tenant mismatch.                                                                                                                                                        |
| `Unauthorized` on `Get-QuarantineMessage`                                                | Exchange RBAC role missing. Add **Security Reader** or **Quarantine** to the SP.                                                                                                                                          |
| `Organization parameter is not valid`                                                    | `Organization` must be an accepted domain of the tenant (typically `*.onmicrosoft.com`).                                                                                                                                  |
| Empty data, no error                                                                     | Tenant has no quarantined messages right now. Expected.                                                                                                                                                                   |
| Sensor hits timeout                                                                      | Raise PRTG sensor Timeout to 300 s. Cold EXO connects are slow.                                                                                                                                                           |
| PRTG parse error on sensor output                                                        | Something wrote to stdout before the XML. Check the log for stack traces.                                                                                                                                                 |
| Module install blocked (TLS 1.2)                                                         | Run first: `[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12`                                                                                                                              |
| `Method 'GetTokenAsync' ... does not have an implementation` (Azure helper)              | You're on a pre-1.2.2 helper that used the Microsoft.Graph PowerShell SDK. Close the PowerShell window (PS 5.1 can't unload the broken assembly), pull 1.2.2+, and re-run - the helper no longer touches Microsoft.Graph. |
| `Microsoft.Graph.Authentication.Core ... is already pinned into this PowerShell session` | Previous failed run loaded the buggy SDK. Close and reopen PowerShell, then re-run `Initialize-DefenderQuarantineAzure.ps1` in the fresh session.                                                                         |
| `Cannot reach login.microsoftonline.com:443`                                             | Outbound 443 to `login.microsoftonline.com` and `graph.microsoft.com` must be open on the host running the helper.                                                                                                        |
| `Access is denied. (0x80070005)` during cert import                                      | `Initialize-DefenderQuarantineAzure.ps1` was launched non-elevated. Re-run from an elevated PowerShell - the script is idempotent and will pick up where it left off.                                                     |
| `This script is running WITHOUT Administrator rights`                                    | Expected preflight stop. Either relaunch elevated, or if this host isn't the PRTG probe, run with `-InstallCertLocalMachine:$false`.                                                                                      |


---

## 14. Reset / reconfigure / uninstall


| Goal                                   | Command                                                                                                                                                      |
| -------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Reconfigure                            | `.\Get-DefenderQuarantinePrtg.ps1 -Setup`                                                                                                                    |
| Clear profile                          | `Remove-Item C:\ProgramData\PRTG\DefenderQuarantine\profile.dat`                                                                                             |
| Tear down Azure objects (interactive)  | `.\Initialize-DefenderQuarantineAzure.ps1 -Unregister`                                                                                                       |
| Tear down Azure + local cert + handoff | `.\Initialize-DefenderQuarantineAzure.ps1 -Unregister -RemoveCertificate -RemoveProfileFile` (run **elevated** if `-RemoveCertificate`)                      |
| Unattended teardown (skip all prompts) | `.\Initialize-DefenderQuarantineAzure.ps1 -Unregister -Force`                                                                                                |
| Preview without making changes         | `.\Initialize-DefenderQuarantineAzure.ps1 -Unregister -WhatIf`                                                                                               |
| Full probe removal (scripts + data)    | `Remove-Item C:\ProgramData\PRTG\DefenderQuarantine -Recurse -Force`, then delete the script from the `EXEXML` folder and delete the PRTG sensor in the GUI. |


### About `-Unregister`

`-Unregister` runs the Azure helper in tear-down mode. It signs you in
the same way (device code), then walks these steps in reverse-creation
order, **prompting before every single deletion**:

1. Exchange RBAC role assignments on the service principal
2. `appRoleAssignments` on the service principal (revokes admin consent)
3. The service principal itself
4. The app registration (moves to Entra's "Deleted items" for 30 days -
  recoverable if you change your mind)
5. Matching certificates in `Cert:\LocalMachine\My` and
  `Cert:\CurrentUser\My` (only if `-RemoveCertificate`)
6. The handoff JSON at `-ProfileOutPath` (only if `-RemoveProfileFile`)

Each prompt shows the target identifier (role name, appId, thumbprint,
etc.) and defaults to **No**, so an accidental Enter does nothing.
`-Force` skips every prompt for scripted teardown; `-WhatIf` dry-runs
the same plan without touching anything.

The encrypted **sensor** profile at
`C:\ProgramData\PRTG\DefenderQuarantine\profile.dat` is DPAPI-bound to
the probe host (it cannot be decrypted anywhere else), so it's left
alone - delete it manually on the probe if you're decommissioning.

---

## 15. Parameters reference


| Parameter            | Parameter set | Default | Description                                                                        |
| -------------------- | ------------- | ------- | ---------------------------------------------------------------------------------- |
| `-ExpiredSoonDays`   | Run / Setup   | `0`     | Count messages whose `Expires` is within N days as "Expired Soon". 0 disables.     |
| `-Setup`             | Setup         | n/a     | Run the interactive configuration wizard.                                          |
| `-ExportPackage`     | ExportPackage | n/a     | Build an offline zip (script + README + ExchangeOnlineManagement).                 |
| `-ExportPath`        | ExportPackage | cwd     | Directory to place `DefenderQuarantinePRTG.zip`.                                   |
| `-ImportPackage`     | ImportPackage | n/a     | Restore the offline zip on the PRTG probe.                                         |
| `-PackagePath`       | ImportPackage | n/a     | Path to the zip file to import.                                                    |
| `-ImportProfile`     | ImportProfile | n/a     | Ingest a profile JSON produced by `Initialize-DefenderQuarantineAzure.ps1`.        |
| `-ProfileJsonPath`   | ImportProfile | n/a     | Path to the profile JSON to import.                                                |
| `-RemoveAfterImport` | ImportProfile | off     | Overwrite and delete the handoff JSON after a successful import.                   |
| `-DebugOutput`       | all           | off     | Emit verbose log lines to the log file and stderr. Safe to leave on in production. |


### Azure helper parameters (`Initialize-DefenderQuarantineAzure.ps1`)


| Parameter                  | Default                                                     | Description                                                                                                                    |
| -------------------------- | ----------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| `-AppDisplayName`          | `PRTG-DefenderQuarantine`                                   | Display name of the Entra app registration to create / reuse / tear down.                                                      |
| `-CertSubject`             | `CN=PRTG-DefenderQuarantine`                                | Subject used to create / locate the self-signed cert.                                                                          |
| `-CertValidityYears`       | `2`                                                         | Validity (1-10) of the generated certificate.                                                                                  |
| `-ExchangeRole`            | `Security Reader`                                           | EXO RBAC role assigned to the service principal.                                                                               |
| `-Organization`            | auto                                                        | `*.onmicrosoft.com` or vanity domain. Auto-detected if omitted.                                                                |
| `-TenantId`                | `common`                                                    | Tenant GUID or domain for device-code sign-in.                                                                                 |
| `-ProfileOutPath`          | `%ProgramData%\PRTG\DefenderQuarantine\profile.import.json` | Where the sensor-ready handoff JSON is written.                                                                                |
| `-InstallCertLocalMachine` | `$true`                                                     | If true (default), copies the cert into `Cert:\LocalMachine\My`. Script refuses to run non-elevated unless you pass `:$false`. |
| `-SkipValidation`          | off                                                         | Skip the app-only `Connect-ExchangeOnline` smoke check.                                                                        |
| `-OverwriteProfile`        | off                                                         | Overwrite an existing handoff JSON at `-ProfileOutPath`.                                                                       |
| `-Unregister`              | off                                                         | Tear-down mode. Prompts before every deletion (app, SP, consent, RBAC).                                                        |
| `-RemoveCertificate`       | off                                                         | With `-Unregister`: also offer to remove matching certs from LocalMachineMy + CurrentUserMy.                                   |
| `-RemoveProfileFile`       | off                                                         | With `-Unregister`: also offer to delete the handoff JSON at `-ProfileOutPath`.                                                |
| `-Force`                   | off                                                         | Skip every confirmation prompt. Use for scripted teardown.                                                                     |
| `-WhatIf`                  | off                                                         | Dry-run the tear-down plan without making changes.                                                                             |


---

## 16. Releases and automated builds

Tagged releases are built by
`[.github/workflows/release.yml](.github/workflows/release.yml)`. The
workflow runs on every push of a `v`* tag (e.g. `v1.2.0`):

1. **Lint + smoke test** (`windows-latest`): AST-parses both scripts, runs
  PSScriptAnalyzer with fail-on-Error severity, and exercises
   `Get-QuarantineMetrics` + `Write-PrtgOutput` against a synthetic
   message set to confirm the XML is well-formed and contains the
   expected channels.
2. **Stage an offline package**: copies the sensor script, the Azure
  bootstrap helper, `README.md`, and a `QUICKSTART.txt` into a versioned
   folder, then runs `Save-Module ExchangeOnlineManagement` to drop a
   pinned copy of the module into `Modules\` beside the scripts.
3. **Zip and verify**: creates
  `DefenderQuarantinePRTG-<version>.zip` and asserts the bundled
   `Modules\ExchangeOnlineManagement` directory is present.
4. **Publish**: attaches the zip to a GitHub Release for the tag via
  `softprops/action-gh-release`, with auto-generated release notes.

### Using a release on an offline probe

Download the zip from the release page, then on the PRTG probe:

```powershell
Expand-Archive .\DefenderQuarantinePRTG-<version>.zip `
    -DestinationPath "C:\Program Files (x86)\PRTG Network Monitor\Custom Sensors\EXEXML"
```

The sensor auto-detects the bundled `Modules\ExchangeOnlineManagement`
folder on first run and copies it into `Program Files\WindowsPowerShell\Modules`,
so no internet access is required on the probe.

### Cutting a new release

```powershell
git tag v1.2.0
git push origin v1.2.0
```

---

## 17. Changelog

The full changelog lives in `[CHANGELOG.md](CHANGELOG.md)`.

- Latest release: **[v1.3.2](https://github.com/tinylama/prtg-m365-quarantine-sensor/releases/tag/v1.3.2)** -
instant zero-touch EXO RBAC via `New-ServicePrincipal`, validation
fix (`-PageSize` / `-Page` instead of non-existent `-ResultSize`),
single-line handoff command. See
`[CHANGELOG.md](CHANGELOG.md)` for every prior release.

