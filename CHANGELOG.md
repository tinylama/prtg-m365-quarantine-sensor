# Changelog

All notable changes to this project are documented in this file.

The format is loosely based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
(`MAJOR.MINOR.PATCH`).

Releases are published on the
[GitHub Releases page](https://github.com/tinylama/prtg-m365-quarantine-sensor/releases)
and built automatically by `.github/workflows/release.yml` on every `v*` tag.

---

## 1.3.2 - 2026-04-20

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

## 1.3.1 - 2026-04-20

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

## 1.3.0 - 2026-04-20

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

## 1.2.9 - 2026-04-20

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

## 1.2.8 - 2026-04-20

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

## 1.2.7 - 2026-04-20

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

## 1.2.6 - 2026-04-20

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

## 1.2.5 - 2026-04-20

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

## 1.2.4 - 2026-04-20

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

## 1.2.3 - 2026-04-20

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

## 1.2.2 - 2026-04-20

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

## 1.2.1 - 2026-04-20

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

## 1.2.0 - 2026-04-20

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

## 1.1.1 - 2026-04-20

- Operator runbook split out of the script into `README.md`.
- `-ExportPackage` now bundles `README.md` (if present beside the script)
  alongside a small `QUICKSTART.txt`.
- `-ImportPackage` drops `README.md` next to the script in the PRTG
  `EXEXML` folder when present.

## 1.1.0 - 2026-04-20

- Setup now enumerates both `LocalMachine\My` and `CurrentUser\My`.
- Setup no longer emits PRTG XML; shows a readable metrics preview.
- First-run auto-setup from an interactive host exits after Setup instead
  of falling through to XML emission.
- Channel limits removed from XML; admins configure thresholds in PRTG.

## 1.0.0 - 2026-04-20

- Initial release.
