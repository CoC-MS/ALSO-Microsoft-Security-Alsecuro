# ALSecuro by ALSO Group

A local security console for MSPs. Sign in to your customers' Microsoft 365 / Entra / Azure tenants, see what needs attention across all of them on one screen, and roll out the ALSO policy baselines with your approval.

It runs **only on your computer**: a small PowerShell 7 server listens on `127.0.0.1` and opens in your browser. There is no cloud service, no account and no telemetry.

## Start

1. Double-click **`Start.cmd`**. If PowerShell 7 is missing it offers to install it **for your user only (no administrator rights needed)** into `%LOCALAPPDATA%\ALSecuro\pwsh`, after checking the download against Microsoft's published SHA-256 hash. (Or install it yourself: `winget install --id Microsoft.PowerShell`.)
2. The first start unblocks the downloaded files; your browser then opens ALSecuro.
   (You can also run `pwsh ./Start-ALSecuro.ps1` yourself.)
3. **Customers → Sign in to a customer**, or **Partner sign-in** to import your GDAP customers. Demo data: **Load demo customers**.

Everything you set up is remembered when you close and re-open the window (selected customers, last page, form fields, theme) and read-only sign-ins are remembered encrypted (see below).

## What you get

| | |
|---|---|
| **Dashboard** | One wide page: critical and high Defender alerts first, then findings sorted critical → high, then every customer sorted by risk (score, critical/high, alerts, apps with owners, tenant-setting drift, MFA, Azure, freshness). Updates itself. |
| **Customer picker** | The "N customers selected" button in the header opens a list on any page; Clone & Backup and Deep scan also show the customers directly. |
| **Customers** | Sign-in state per customer. **Re-authenticate** button for direct customers whose sign-in expired (GDAP customers use your partner sign-in and never need it). |
| **Assessment** | One score per customer from tenant-wide settings (incl. SPF/DMARC/DKIM), enterprise apps and permissions, who owns which apps, admin roles, MFA methods, inactive users/guests, sites and groups, devices, Conditional Access, licences and Defender alerts. Azure is checked automatically for customers that have subscriptions (skipped for those that do not) using the Azure REST APIs only - Azure Resource Graph and Azure Resource Manager, no PowerShell modules; the full 47-control script baseline runs with the deep scan. |
| **Alerts** | Defender XDR alerts from all customers, fetched incrementally about every 90 seconds. New high/critical alerts pop up and can raise desktop notifications. |
| **Policies & Fixes** | Compare each customer with the ALSO baseline (automatic by licence, pick packages, or **import a folder of policy JSON files** the way IntuneManagement does, with optional content comparison), tick all missing or selected, and deploy: Conditional Access policies are created OFF, Intune policies unassigned, and the groups / named locations they need are created automatically. Every customer and every deployed policy has a direct link to the Entra / Intune / Defender / Azure portal of that tenant. Also a fix plan built from the findings: and a fix plan built from the findings: policies where they exist, step-by-step manual guidance where they do not. |
| **Deployment history and undo** (Policies & Fixes) | Every deployment and tenant-wide change is listed per customer. Tick the ones that went to the wrong customer and undo: created policies are deleted, changed settings go back to their previous values. |
| **Tenant-wide settings** (Policies & Fixes) | Tick settings such as user app registration, guest access, consent, passkeys, SMS/voice, choose the value and apply to the selected customers; previous values are saved for undo. |
| **Documentation** | Setting-level documentation per customer, in the spirit of IntuneManagement: every Conditional Access policy (names resolved), every Intune / Defender policy with readable setting names and values and its assignments, tenant-wide settings and, for customers with Azure, the Azure settings. Word file plus a print-ready page (Save as PDF). Read-only. |
| **Vulnerabilities** | Critical and high CVEs from Defender Vulnerability Management across customers (read through Advanced Hunting), with a dashboard of the most important CVEs, software and devices. Customers without Defender for Endpoint / Defender Vulnerability Management are skipped. |
| **Secure Score** | The customer's own Microsoft Secure Score exactly as the Defender portal shows it (current score / maximum points), with its improvement actions, next to ALSecuro's own health score. |
| **Clone & Backup** | Snapshot a well-configured tenant, compare other tenants to it and apply the difference; back up and restore a tenant's own configuration. |
| **Deep scan** | A slower, much deeper scan on selected or all customers, only when you start it (assessments never do). Everything it needs is inside the ALSecuro folder (`vendor/zerotrust`); nothing is installed or downloaded on the PC. The page lists the roles and consents the account needs. |

Changes to a customer tenant are always: dry run first, Conditional Access policies created **off**, Intune policies unassigned, nothing deleted, restore point written, **undo** available. Changes need a separate admin sign-in per customer, which the tool opens automatically the first time you deploy or change something.

## Background refresh

Configurable in `config/app.json` → `refresh`:

- Defender alerts: every `alertsSeconds` (default 90). Only changed alerts are fetched.
- Assessments: customers older than `assessmentHours` (default 6) are re-assessed in the background while you are not running anything.
- Sign-in check: every `signInCheckMinutes` (default 60) tokens are refreshed silently; customers that need a new sign-in are flagged.

## Security

**Where things live** (also shown in the app on the **Security** page). Data folder: `%LOCALAPPDATA%\ALSecuro\`

| What | Location | Notes |
|---|---|---|
| Sign-in tokens (access tokens) | memory only | ~1 hour, never written to disk |
| Remembered sign-ins | `tokens\graph-sessions.dpapi` | **Read-only** Microsoft Graph refresh tokens, encrypted with Windows DPAPI: only your Windows account on this PC can decrypt them. Switch off or **Forget all sign-ins** on the Security page. |
| Write sign-ins (deployments), Azure sign-ins | memory only | Never stored; you sign in again each session when you want to change something. For the Azure audit window only, short-lived (about 1 hour) tokens are handed over in a file in the locked `tokens\` folder that the window deletes within seconds (leftovers are removed after 3 minutes). |
| Customer list | `store\` | Names, tenant IDs, domains, notes. |
| Assessment results, backups, restore points | `tenants\<tenant-id>\` | JSON. Sensitive: treat like customer data. |
| Reports | `reports\` | Generated HTML. |
| Golden configurations | `golden\` | Snapshots you created. |
| Policy library cache | `sources\` | ALSO policies and licensing guides. |
| Activity log | `logs\` | What the tool did. No tokens or passwords. |
| UI memory | `ui-state.json`, `local-settings.json` | Theme, page, selection, form fields. Never contains secrets and never "Dry run = off". |

The data folder is locked to your Windows account (and SYSTEM). Keep the disk encrypted with BitLocker.

**What leaves the computer**

- `login.microsoftonline.com` – Microsoft sign-in
- `graph.microsoft.com` – reading customer tenant settings (and changing them only when you deploy)
- `management.azure.com` – Azure subscriptions and the Azure baseline
- `github.com` / `codeload.github.com` – one-way download of ALSO policies and licensing guides (nothing is uploaded)
- DNS lookups of your customers' verified domains (SPF / DMARC / DKIM)

**How the local server is protected**

- Binds to `127.0.0.1` only, on a random port; unreachable from other computers.
- A one-time 256-bit secret in the start link becomes an HttpOnly, SameSite=Strict cookie; every request must carry the cookie, a matching `Host` and `Origin`, and a custom header. No CORS.
- Strict Content-Security-Policy; the UI has no external scripts, fonts or images and builds all tables with `textContent` (no HTML injection).
- Reports are served from a path-traversal-guarded folder; the server stops after 30 idle minutes; only one instance runs at a time.
- Every change to a tenant is re-checked on the server (`confirmed: true`), not just in the UI.
- Read-only by default: sign-ins use read scopes; write scopes are requested separately and only when you click **Enable changes**.
- Deep-scan components are verified against a SHA-256 manifest before every run and run with telemetry disabled.

**Entra apps (ALSecuro's own sign-in).** ALSecuro signs in with two multi-tenant public-client apps (no secrets) instead of the generic *Microsoft Graph Command Line Tools* app:

- **ALSecuro by ALSO Group Assessment** - read-only delegated Microsoft Graph permissions (assessments, alerts, reports, deep scan) plus Azure sign-in.
- **ALSecuro by ALSO Group Enforce/Delete** - delegated write permissions to deploy, change and undo/delete; used only when you enable changes.

Customers approve them once and they appear as enterprise applications in each customer tenant (the *Approval links for customers* button builds the links; GDAP customers use *Grant access*). The deep scan uses the Assessment app for Graph and Azure too; only the Exchange / Purview compliance / SharePoint admin / Azure Information Protection parts use the sign-in built into Microsoft's own modules for those services, which are bundled in `vendor/zerotrust`.

**Publisher setup (once, by ALSO) - no Microsoft tool involved.** The first time a sign-in is needed and no app IDs are configured, ALSecuro shows *Show me how*: it lists the steps and gives you the complete, paste-ready permission lists (real Microsoft Graph permission IDs from `config/graph-permissions.json`, plus Azure) for the two apps. In the Entra admin center you create the two multi-tenant public-client apps with the exact names, paste the JSON into each app's Manifest, copy the two Application (client) IDs and paste them into ALSecuro. The IDs are saved into `config/app.json` (`entraApps`): **commit that file** and nobody else ever sees any setup or the generic *Microsoft Graph Command Line Tools* app. (Optional: add ALSO as a verified publisher so customers see the blue verified badge. A fully automatic alternative exists, *Create automatically*, but it needs one sign-in with Microsoft's own Graph Command Line Tools app.)

- **ALSecuro by ALSO Group Assessment** – read-only delegated Microsoft Graph permissions (assessments, alerts, reports).
- **ALSecuro by ALSO Group Enforce/Delete** – delegated write permissions to deploy, change and undo/delete; used only when you enable changes.

No secrets are involved. In every customer tenant they appear as enterprise applications once approved: the customer's Global Administrator approves them once (the *Approval links for customers* button builds the links), or you approve through GDAP with *Grant access*. ALSecuro asks you to register the apps the first time you sign in to a customer and does not use the generic *Microsoft Graph Command Line Tools* app for its own sign-ins (the Azure baseline sign-in uses the Assessment app too). The deep scan uses the Assessment app for Microsoft Graph and Azure too (the app carries the deep scan's extra read-only permissions); only the Exchange / Purview compliance / SharePoint admin / Azure Information Protection parts use the sign-in built into Microsoft's own modules for those services, which are bundled in `vendor/zerotrust`. The permissions requested are listed on the Security page; GDAP partners need roles that cover them.

## Policy library and sync

The ALSO repositories (Conditional Access, Windows, Windows Server, Linux, macOS, iOS/iPadOS, Android, AI security for Windows 11, Purview, Attack Prevention) are **not stored in the tool's folder**. ALSecuro connects to GitHub, downloads them once into its data folder (`sources\`) and keeps them there. Sync is strictly **one way: GitHub → this computer**; nothing is uploaded.

- On start and then hourly it checks whether a repo changed and, if so, shows a banner: **Updated policies are available**. Nothing changes until you click **Update now** (or **Check for updates now** in Settings / Policies & Fixes).
- Licensing guides in the repo READMEs are re-read after every update, so a change in GitHub changes the recommendation.
- Set `"autoSync": { "mode": "auto" }` in `config/app.json` to download updates automatically instead.

Add or remove repositories in `config/app.json` → `policySources`.

## Layout

```
Start.cmd / Start-ALSecuro.ps1   launcher
src/Core         auth, store, jobs, demo transport
src/Server       local web server and JSON API
src/Web          the user interface (plain HTML/CSS/JS)
src/Assessments  read-only assessments
src/Packages     licence detection, policy packages, remediation plan
src/Clone        snapshot / compare / apply / undo engine
src/Integrations policy sync, Azure baseline, deep scan
vendor/azure     Azure audit / remediation / rollback scripts
vendor/zerotrust deep-scan components (committed by the GitHub Action, hash-verified)
config           thresholds, licence map, package map, remediation map
tests            Test-Offline.ps1, Test-Packages.ps1
```

## Known limits

- Azure **remediation and rollback** need `lib\*.ps1`, `handlers\RemediationHandlers.ps1` and `config\remediation.json` next to the scripts in `vendor/azure/` (the Deep scan page shows what is missing). The audit works without them.
- Sign-in activity needs Entra ID P1/P2, PIM data needs P2/Governance, Intune data needs Intune; sections degrade with a note.
- Deep scans need PowerShell 7.6+ (the tool offers to install it for your user if older). The deep-scan components (`vendor/zerotrust`, Microsoft's module plus dependencies) are created by the GitHub Action *Build deep-scan bundle*, which runs automatically after the first push and monthly and commits the folder; if you run from a copy without that folder, run the Action once (Actions > Build deep-scan bundle > Run workflow) and download again.
- Remembered sign-ins use Windows DPAPI; on other operating systems sign-ins stay in memory only.
- Tested against a fake Graph and the real policy content (`tests/`) and by driving the UI in a browser. **Not yet verified against live tenants on Windows**: treat first use as a smoke test.

## Credits and licences

The deep-scan engine is Microsoft's open-source *Zero Trust Assessment* module (MIT, https://github.com/microsoft/zerotrustassessment); it is presented in the tool simply as a deep scan. Policy packages come from the CoC-MS ALSO repositories. See `LICENSE`.
