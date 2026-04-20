# PRTG Defender Quarantine Sensor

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
   > <https://microsoft.com/devicelogin> from any device. **No browser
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

### 1.3.2 - 2026-04-20

- **Fix: validation call used a non-existent parameter.** The
  end-to-end validation step ran
  `Get-QuarantineMessage -ResultSize 1`, but `-ResultSize` is not
  a valid parameter for this cmdlet in EXO v3. That meant the role
  assignment worked perfectly, but the *post-assignment proof* failed
  with `A parameter cannot be found that matches parameter name
  'ResultSize'` on every retry, making the bootstrap look broken
  when it was actually fine. Now uses the correct
  `-PageSize 1 -Page 1`.
- **Smarter validation retry on EXO token-cache lag.** Even after
  `New-ManagementRoleAssignment` succeeds, the app-only access
  token cache inside EXO sometimes takes 10 - 30 seconds to reflect
  the new role; the first validation call hits
  `The role assigned to application ... isn't supported in this
  scenario`. The script now waits 15 s before the first validation
  attempt and uses a longer back-off specifically when it sees that
  error message, so the common path is "attempt 1 succeeds" instead
  of "attempt 1 fails noisily, attempt 2 succeeds".
- **Handoff command is now a single line.** The "run this next"
  suggestion used a backtick line-continuation; operators pasting
  it into a fresh prompt sometimes lost the `.\` and got
  `The term '\Get-DefenderQuarantinePrtg.ps1' is not recognized`.
  It is now printed as one line you can triple-click to copy.

### 1.3.1 - 2026-04-20

- **Exchange RBAC is now truly zero-touch.** Previously the helper
  created the Entra service principal, then waited (and waited) for
  Exchange Online's background AAD -> EXO directory sync to notice
  it - typically 2 - 15 minutes, sometimes longer - before
  `New-ManagementRoleAssignment` would succeed. That manifested as a
  long retry loop with a message asking the operator to create a
  role group manually in the Exchange admin centre just to cut the
  wait.
  The helper now calls `New-ServicePrincipal -AppId <appId>
  -ServiceId <spObjectId>` inside the EXO session immediately after
  sign-in, which creates the EXO-side shadow SP directly. The
  subsequent `New-ManagementRoleAssignment -App <spObjectId>` call
  finds the SP on the first try, no sync wait, no admin-centre
  clicks. A short safety-net retry (max ~90 s total) remains for the
  rare case where EXO's internal index needs a second to catch up.
- Grant-ExoRbacRole now also accepts `-AppId` and `-AppDisplayName`
  so it can register the shadow SP on your behalf; wired through
  from the main script automatically.

### 1.3.0 - 2026-04-20

- **Recognise role group memberships, not just direct role assignments.**
  The canonical Exchange RBAC pattern for a service principal is:
  create a role group, give it the role, add the SP as a member. The
  EAC "Admin roles" UI walks you through exactly that. The script's
  old check only inspected `Get-ManagementRoleAssignment -RoleAssignee
  <spId>`, which returns direct assignments but NOT role group
  memberships - so operators who set things up "the right way" via
  EAC saw their SPs go unrecognised and the retry loop sat spinning.
  The check now also iterates role groups that carry the target role,
  pulls their members, and matches the SP by `ExternalDirectoryObjectId`
  / `Guid` / `Identity`. Membership satisfies the check and the script
  continues cleanly.
- **New `-SkipRbacAssignment` switch** lets operators bypass the
  script's RBAC creation attempt entirely when they have already set
  the SP up with equivalent rights (direct assignment, role group
  membership, custom role - whatever they prefer). The rest of the
  bootstrap (cert upload, consent, validation) still runs.
- Retry-loop skip hint now documents both the role-group path (the
  recommended one) and `-SkipRbacAssignment`.

### 1.2.9 - 2026-04-20

- **EXO RBAC retry loop now self-heals from manual role assignment.**
  The `Get-ManagementRoleAssignment` existence check runs at the start
  of *every* retry rather than once up-front. If EXO sync lag is
  taking an unusually long time (7+ minutes), the operator can open
  the Exchange admin center, add the service principal to the target
  role group by hand, and the very next retry inside the still-running
  script detects the existing assignment and exits cleanly - no need
  to Ctrl+C, re-run, or worry about duplicate role assignments.
- **Clear "skip the wait" instructions on the first retry.** The loop
  prints the Exchange admin center URL
  (`https://admin.exchange.microsoft.com/#/adminRoles`), the exact
  role name, and the service principal's Object ID the very first time
  a retry fires, so operators always have a one-click manual escape
  hatch.

### 1.2.8 - 2026-04-20

- **`New-ManagementRoleAssignment` now retries on Exchange Online
  directory-sync lag.** When bootstrap creates a brand-new service
  principal in Entra, Exchange Online's own directory replica
  typically trails Entra by 2 - 15 minutes. During that window,
  `New-ManagementRoleAssignment -App <spId>` hard-fails with
  `Couldn't find a service principal with the following identity:
  "<guid>"`. Previously this crashed the script and forced operators
  to re-run manually every few minutes until EXO caught up. The
  helper now recognises that error string, prints a clear one-time
  explanation ("This is sync lag, not a permissions issue - Exchange's
  directory typically catches up with Entra within 2 - 15 minutes"),
  and retries with exponential back-off (8s, 16s, 32s, 64s, then 90s)
  for up to 12 attempts (~12 minutes total). Real errors - bad role
  name, insufficient admin rights, etc. - still surface immediately.

### 1.2.7 - 2026-04-20

- **`Wait-GraphPropagation` now retries `POST /servicePrincipals`
  failures caused by Entra propagation lag.** Immediately after creating
  an app, the SP-creation endpoint can still return
  `Request_BadRequest: The appId '<guid>' of the service principal does
  not reference a valid application object` because it is reading from
  a replica that has not seen the write yet. The helper previously only
  retried 404 / `Request_ResourceNotFound`; it now also retries on this
  400 message and a handful of other "not there yet" variants
  (`was not found in the directory`, `no longer exists or has not yet
  been created`). Fixes an intermittent hard failure during the first
  bootstrap of a new app registration.

### 1.2.6 - 2026-04-20

- **`-Unregister` now verifies deletions instead of trusting 404s.**
  Graph occasionally returns `404 Request_ResourceNotFound` on a DELETE
  even though the resource is still live (the read replica that served
  the earlier GET has it, the write replica that got the DELETE does
  not). Previously this was reported as "Already deleted (or cascaded
  away with the service principal)", leaving an orphaned app
  registration in Entra. `Invoke-IdempotentGraphDelete` now:
  - on a 404, does a follow-up GET to confirm the object is genuinely
    gone,
  - if the GET still returns the object, retries the DELETE with
    exponential back-off (up to 4 times), and
  - if the object survives every retry, throws an explicit error
    explaining that the signed-in account most likely lacks the
    **Application Administrator / Cloud Application Administrator /
    Global Administrator** role or app ownership required to delete it.
- The verification above lives *inside* `Invoke-IdempotentGraphDelete`.
  We do **not** do a separate GET after a successful 2xx DELETE - the
  DELETE response is authoritative, and re-reading afterwards just hits
  a stale read replica that fires a false-positive "STILL visible in
  Entra" warning. Permission problems surface as a hard error out of
  the idempotent-delete helper itself, not as a post-hoc warning.
- **Sensor profile removal is now interactive during `-Unregister`.**
  The teardown always offers to remove `profile.dat` (and
  `profile.draft.dat`) from the sensor data root - answer `y` to delete
  or `N` to keep. `-RemoveProfileFile` and `-Force` both auto-answer
  `y`. Previously `profile.dat` was never touched and the script only
  printed a passive reminder.
- New `-SensorDataRoot` parameter on `Invoke-Unregister` lets CI and
  test harnesses point the profile.dat check at a sandbox instead of
  the real `%ProgramData%\PRTG\DefenderQuarantine`.

### 1.2.5 - 2026-04-20

- **EXO device-code sign-in now uses the EXO v3 REST PowerShell client
  (`fb78d390-0c51-40cd-8e17-fdbfab77341b`) and falls back gracefully.**
  The previous default (`a0c73c16-a7e3-4564-9a95-2bdf47383716`,
  "Microsoft Exchange Online Remote PowerShell") is the old RPS client
  and is now **disabled tenant-side** in most tenants as part of the
  Remote PowerShell deprecation - device-code init returned
  `AADSTS7000112: unauthorized_client ... is disabled`. The new primary
  client is the one the current `Connect-ExchangeOnline` v3 module uses
  internally for its own MSAL sign-in, and IS pre-consented for
  Exchange admin delegated scopes. If the primary client is blocked,
  the helper automatically retries the next candidate.
- **New `-ExoClientId` parameter** on `Initialize-DefenderQuarantineAzure.ps1`
  lets operators override the EXO public client for tenants that have
  restricted the first-party defaults. Point it at the Application
  (client) ID of any public client with delegated `user_impersonation`
  on Office 365 Exchange Online and "Allow public client flows" enabled.
- **Cleaner AAD error surfacing.** `Invoke-DeviceCodeFlow` now pulls
  the response body out of `$_.ErrorDetails.Message` on the initial
  `/devicecode` POST (PS 5.1 hides it from the exception message), so
  the actual AAD error code (e.g. `AADSTS7000112`) is visible and the
  fallback logic can react to it.

### 1.2.4 - 2026-04-20

- Earlier attempt to fix EXO device-code sign-in by switching to
  `a0c73c16-...` ("Microsoft Exchange Online Remote PowerShell"). See
  1.2.5 above - that client is now disabled in most tenants, superseded.
- **`-Unregister` deletes are now idempotent.** A new
  `Invoke-IdempotentGraphDelete` helper treats `404 /
  Request_ResourceNotFound` from Graph as "already gone - done" rather
  than a warning. Fixes spurious `Failed to delete app: ... (404)`
  messages when the service principal cascade or a previous partial
  run had already removed the resource.
- Unauthorized responses during `-Unregister` RBAC inspection now get a
  specific actionable warning ("The sign-in account needs Exchange
  Administrator / Global Admin") instead of a bare "UnAuthorized".
- **No more WAM / embedded-browser sign-in for Exchange Online.** Both
  the bootstrap RBAC grant **and** `-Unregister` now acquire the EXO
  access token via OAuth 2.0 device code (using the Microsoft Azure
  PowerShell public client `1950a258-227b-4e31-a9cf-717495945fc2`) and
  hand it to `Connect-ExchangeOnline -AccessToken`. No browser is
  launched; a second short code appears right in the PowerShell window
  and you enter it at <https://microsoft.com/devicelogin> on any
  device. This eliminates the silent-hang / "User canceled
  authentication" failures seen on RDP sessions, Server Core, hosts
  without a default browser, hosts with a broken WAM broker, and hosts
  missing WebView2. The new helper is `Connect-ExoInteractiveViaDeviceCode`.
- Works identically on GUI workstations and headless / Server Core
  hosts - no module version check required, no `-DisableWAM` flag
  gymnastics.
- **Better feedback on long-running steps.** The bootstrap now prints a
  prominent yellow notice before `Connect-ExchangeOnline` (both the
  interactive RBAC step *and* the cert-based validation step), warning
  that a second Microsoft sign-in window is about to open and that a
  cold EXO session takes 30 - 120 seconds. A background "heartbeat"
  thread prints `... still working (Ns elapsed)` every 15 seconds while
  the blocking call is in flight, so "slow" never looks like "hung".
- Device-code poll loop now emits a `... still waiting for browser
  sign-in (Ns elapsed, code valid for Ms more)` line every 30 seconds
  instead of sitting silent.
- Final validation retry loop prints `Validation attempt N/4...` and the
  exact back-off wait between attempts.
- "User canceled authentication" errors from `Connect-ExchangeOnline`
  are caught and rewritten into an actionable message.

### 1.2.3 - 2026-04-20

- `Initialize-DefenderQuarantineAzure.ps1` gains a tear-down mode
(`-Unregister`) that walks every object the bootstrap creates - EXO
RBAC assignments, `appRoleAssignments` (admin consent), the service
principal, the app registration, and optionally the local certificate
(`-RemoveCertificate`) and handoff JSON (`-RemoveProfileFile`) - and
prompts before every deletion. `-Force` skips the prompts for
scripted teardown, `-WhatIf` dry-runs the plan.
- Graceful elevation handling in `-Unregister`: non-elevated runs still
work but cleanly skip `LocalMachine\My` certs with a warning instead
of failing halfway through.
- Smoke test extended with a 4f stage that stubs the DELETE routes and
proves `Invoke-Unregister -Force` completes end-to-end and deletes
the handoff JSON.
- Non-elevated runs of the normal bootstrap now **hard-stop at
preflight** with a clear two-option message instead of warning and
then failing deep inside `Import-PfxCertificate`. `-InstallCertLocalMachine:$false`
lets you provision from a non-probe admin workstation.

### 1.2.2 - 2026-04-20

- `Initialize-DefenderQuarantineAzure.ps1` rewritten to use OAuth 2.0
device-code flow + direct Microsoft Graph REST calls. All
`Microsoft.Graph.`* PowerShell modules are gone from the helper's
dependency list, permanently fixing the Windows PowerShell 5.1
`Method 'GetTokenAsync' ... does not have an implementation` error
and the follow-up "cannot be replaced" error that occurred on retry.
- New preflight block in the helper: detects a stale
`Microsoft.Graph.Authentication.Core` assembly pinned from a prior
failed run (and asks you to open a fresh session), and TCP-probes
`login.microsoftonline.com:443` + `graph.microsoft.com:443` so
firewall / DNS failures surface with a clear message.
- New `-TenantId` parameter on the helper for tenants that don't want
to sign in against `/common`.
- Sensor script is unchanged in this release.
- Smoke test stage 4 updated: replaces the `Microsoft.Graph.*` stubs
with stubs for `Invoke-DeviceCodeFlow` + `Invoke-GraphRequest`;
exercises the new REST code paths.

### 1.2.1 - 2026-04-20

- Prose, comments, and user-facing messages use Australian English
(cmdlet verbs and parameter names stay American per PowerShell
conventions).
- `-ImportProfile` gains `-RemoveAfterImport` to shred and delete the
handoff JSON after a successful import.
- `Initialize-DefenderQuarantineAzure.ps1` now warns when not running
elevated while targeting `LocalMachine\My`, and refuses to overwrite
an existing profile JSON unless `-OverwriteProfile` is given.
- Smoke test expanded: stubs the (then) `Microsoft.Graph` + EXO cmdlets
and round-trips a helper-produced profile JSON through the sensor's
`Invoke-ImportProfile` to prove the hand-off contract holds.
(Stubs have since been replaced with Graph REST stubs in 1.2.2.)

### 1.2.0 - 2026-04-20

- New `Initialize-DefenderQuarantineAzure.ps1` automates Entra app
registration, admin consent, certificate creation + upload, and
Exchange RBAC assignment end to end.
- Sensor gains `-ImportProfile -ProfileJsonPath <path>` for unattended
first-run configuration (pairs with the Azure helper).
- Run-path module auto-install hardened: TLS 1.2, PSGallery reachability
probe, bundled `Modules\ExchangeOnlineManagement` fallback, and a
1-hour throttle marker to stop failed installs from repeating each
poll.
- GitHub Actions release workflow builds a signed-clean offline zip on
every `v*` tag and attaches it to a GitHub Release, with an inline
smoke test exercising the XML emitter.

### 1.1.1 - 2026-04-20

- Operator runbook split out of the script into `README.md`.
- `-ExportPackage` now bundles `README.md` (if present beside the script)
alongside a small `QUICKSTART.txt`.
- `-ImportPackage` drops `README.md` next to the script in the PRTG
`EXEXML` folder when present.

### 1.1.0 - 2026-04-20

- Setup now enumerates both `LocalMachine\My` and `CurrentUser\My`.
- Setup no longer emits PRTG XML; shows a readable metrics preview.
- First-run auto-setup from an interactive host exits after Setup instead
of falling through to XML emission.
- Channel limits removed from XML; admins configure thresholds in PRTG.

### 1.0.0 - 2026-04-20

- Initial release.

