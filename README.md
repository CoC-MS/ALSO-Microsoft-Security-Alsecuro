# ALSecuro by ALSO Group

A **local console** (PowerShell 7 + your browser) for MSPs to roll out, assess and re-secure Microsoft 365 / Entra / Azure
tenants across many customers. It runs on the operator's computer only: a small server bound to `127.0.0.1` (random port, per-session secret) serves the UI to your own browser. No cloud service, nothing reachable from other machines.

## Start

> **Windows security prompt on `Start.cmd`:** files downloaded from the internet are blocked by Windows. Right-click the downloaded ZIP > Properties > **Unblock** *before* extracting, or run once in PowerShell: `Get-ChildItem -Recurse <folder> | Unblock-File`. The app itself runs the PowerShell scripts with a process-level execution-policy bypass.

1. Install PowerShell 7 once: `winget install --id Microsoft.PowerShell`
2. Double-click **`Start.cmd`** (or run `./Start-ALSecuro.ps1`). Your default browser opens ALSecuro (light mode by default, dark mode toggle top-right). Use *Settings > Quit ALSecuro* to stop it.
3. **Sign in to a customer**, or **Sign in as partner (GDAP)** to import every GDAP customer, or **Try with demo data**.

## Always current: policies and licensing guides sync from your GitHub repos

On start (and every 60 minutes while open) ALSecuro checks the configured CoC-MS repositories for new commits and downloads only what changed: Conditional Access, Windows, Windows Server, Linux, macOS, iOS/iPadOS, Android and AI-Security packages, plus the Secure by Default script (a bundled copy is the offline fallback). The **licensing guides are read live from each repo's README**, so if you change a licensing table or publish a new policy, the next sync picks it up; the status bar shows what changed ("2 repos updated, 3 new, 5 changed files"). Sources are listed in `config/app.json` (`policySources`, optional commit pinning). Offline? The cached copy is used.

## Detect, Defend, Remediate

- **Detect** - read-only assessments across all customers: security assessment (engine + ALSO baseline), tenant-wide settings, apps and permissions, admin roles, MFA methods, inactive users, devices, licences, Defender alerts, Conditional Access gaps.
- **Defend** - put the ALSO baseline in place: the right policy package from your ALSO repositories per customer licence, recommended from the assessment findings and tenant-wide settings.
- **Remediate** - findings become fixes: recommended ALSO policies deploy automatically (dry run first, CA policies created off, undo available); where automatic deployment is not possible the plan lists **manual remediation steps** with portal links (`config/remediation-guides.json`), exportable as Markdown.

*Run assessment* on the Customers page runs all read-only assessments (including tenant-wide settings and licences) in the background and, ticked by default, the **Azure security baseline** (47 controls) in a console per customer for the Azure sign-in (needs the `Az.Accounts` and `Az.ResourceGraph` modules); results import automatically into the combined security assessment.

**Switched off for now:** the bundled assessment engine (`features.engine` in `config/app.json`, code and `vendor/zerotrust` tooling kept) and the Secure by Default / Stage 1 flow (UI and API removed; the script is still bundled in `vendor/sbd` and the finding-to-fix map no longer calls it).

## What it does

| Area | Source | What you get |
|---|---|---|
| **Assessments (native)** | Microsoft Graph, read-only | Enterprise apps, admin roles & PIM, authentication methods, inactive users, sites & groups, devices, Conditional Access (details below). |
| **Security assessment** | One score per customer combining the native tenant-wide settings report, the Azure security baseline and - when switched on - (1) the bundled open-source assessment engine ([microsoft/zerotrustassessment](https://github.com/microsoft/zerotrustassessment), MIT, in `vendor/zerotrust`), (2) your Secure by Default checks **where the engine has no equivalent**, and (3) the native tenant-wide settings report. One score, overlaps counted once (`config/assessment-map.json`). It runs as part of every tenant assessment. | The engine runs **from the bundled folder: nothing is installed or downloaded at run time**, files are verified against `bundle.json` (SHA256) before every run, vendor telemetry off. |
| **Azure** | Your custom 47-control audit, remediation and rollback (`vendor/azure`) | Audit, interactive remediation with snapshots, rollback. Results imported. |
| **Defender alerts** | Graph security API (`alerts_v2`, incidents), read-only | One **Alerts** page across all customers (severity, status, owner, age, link to the Defender portal), nav badge with open high-severity count, optional 15-minute auto-refresh while the app is open, KPIs on the dashboard. |
| **Clone & Backup** | Microsoft Graph (separate write sign-in) | DSC-style *configuration as code*: snapshot a golden tenant, **compare** any customer against it, **apply** the difference with dry run, restore point and **undo**; versioned **backups** with compare-with-live and restore. |
| **Licences & deployment packages** | Graph `subscribedSkus` + the licensing guides in the policy repos | Detects each tenant's plan and add-ons (Business Premium / E3 / E5 / E7, Defender Suite, Purview Suite, Agent 365, Intune Suite) and picks the right package tier per family (BP / E5 / E7 / Full, MDBS / MDES for servers) exactly as your guides define. Compare with the tenant, deploy missing policies with dry run, restore point and undo. |
| **Fixes from findings** | `config/remediation-map.json` | Every finding maps to actions: deploy the matching policies from the licence-appropriate package (e.g. *Legacy authentication not blocked* -> CA002), run the guided Stage 1 step, or show guidance. |
| **Dashboard** | local HTML, offline | Customers x KPIs matrix, health score, top findings, drill-down to detailed, searchable, sortable, CSV-exportable reports per customer and area. |

### Assessments

1. **Enterprise applications** - all third-party/custom apps: delegated + application permissions, **dangerous permissions flagged** (`config/dangerous-permissions.json`), secrets & certificates, expired / expiring / long-lived credentials, owners, apps without owners, risk score.
2. **Roles** - Entra roles **active and eligible**, **permanent vs PIM-activated**, roles via **groups and PIM-for-Groups**, guests / service principals / disabled accounts in privileged roles, Azure RBAC **active and eligible** per subscription.
3. **Authentication methods** - what every user has registered, phishing-resistant / weak-only / none, admins without MFA, tenant methods policy.
4. **Inactive users** - internal / guest / admin (separate thresholds), never signed in, pending invitations, licensed-but-inactive.
5. **Sites & groups** - inactive SharePoint sites, sites and M365 groups/Teams without owners, single/disabled/guest-only owners, empty and inactive groups.
6. **Devices** - non-compliant, inactive, unencrypted, jailbroken, stale Entra objects, registered but not in Intune.
7. **Conditional Access** - inventory, **exclusion analysis** (too many users/groups/guests/trusted locations/apps, principals excluded from many policies), **coverage gap analysis** against a baseline checklist (`config/ca-baseline.json`), and **drift** since the previous run.

8. **Tenant-wide settings** - user, guest and external-collaboration settings, app consent, admin consent workflow, security defaults vs Conditional Access, device registration MFA and LAPS, SharePoint/OneDrive sharing, groups, password policy, technical contacts, emergency access accounts - checked against `config/tenant-baseline.json` and reported as Compliant / Drift / Info with portal links; drifts map to fixes.
9. **Defender alerts** - alerts and incidents of the last 30 days (needs Defender XDR licensing), open / high / unassigned / oldest open, links to the Defender portal.

Thresholds (inactivity days, credential lifetime, exclusion limits, ...) live in `config/app.json`.

### Clone & Backup (configuration as code)

A snapshot is a declarative document (`resources: [{ name, type, properties }]`, schema `alsecuro.tenant-config/1`) in the spirit of PowerShell DSC: **Get** (snapshot) -> **Test** (compare) -> **Set** (apply). It is applied by this app's own engine over Microsoft Graph, not by the DSC runtime.

Covered areas: Conditional Access policies and named locations, tenant user/guest settings (authorization policy), authentication methods policy, admin consent workflow, Intune compliance policies, settings catalog policies, device configuration profiles, app protection (iOS/Android).

- **Golden (portable)**: tenant-specific references are removed (users, groups) or tokenised (named locations by name). CA policies that only target specific users/groups are marked *needs manual mapping* and are not applied.
- **Apply is conservative**: never deletes; new CA policies are created **report-only** (optionally excluding your break-glass group); Intune policies are created **unassigned**; drifted CA policies keep the target's own user/group references and state; a **restore point** is written first and **Undo last apply** deletes what was created and writes back the prior state. **Dry run is on by default.**
- **Backups** are exact (references kept) and stored per customer with retention (30). *Compare latest backup with live* shows what was deleted or changed since; select rows and Apply to restore (restored CA policies return report-only).
- Writes need **Enable changes (write sign-in)** - a separate sign-in with write scopes, per customer, held in memory only. Assessments never use it.
- Backups run on demand ("Back up all customers"). Unattended scheduled backups would need app-only credentials (certificate) per customer - not included, because tokens here are never persisted.
- Snapshot files can be exported/imported (e.g. keep your golden configs in a private Git repo).

## Security design

- **UI server is loopback-only**: bound to `127.0.0.1` on a random port; opened with a one-time 256-bit link that sets an `HttpOnly; SameSite=Strict` session cookie (the secret never stays in the address bar). Every request is checked for the secret, the exact `Host` (DNS-rebinding defence), `Origin` and a custom header on writes; no CORS; strict CSP and security headers; reports are served from a path-traversal-guarded folder; the server shuts itself down after 30 idle minutes.
- Destructive actions (apply, undo, enforce, wipe, remove, remediation) need an explicit confirmation that the **server** enforces, not only the UI.
- Microsoft sign-in itself uses a **one-shot `localhost` redirect** (PKCE, state-checked, closed immediately).
- Tokens are **in memory only**; never written to disk. Assessments request **read-only** Graph scopes.
- Customer data is stored under `%LOCALAPPDATA%\ALSO-SecureByDefault` (customer list, JSON results, reports, logs). `Start.cmd` also turns off PowerShell's own telemetry. Protect the profile (BitLocker); use *Remove selected* to delete a customer's data.
- Tenant-controlled strings (names etc.) are never inserted as HTML: reports embed inert JSON and render with `textContent`.
- Changes are never unattended: Stage 1 Enforce, Azure remediation and rollback open **guided consoles that ask per change**, behind an extra confirmation. The GUI does not expose `-Force`.
- Policy sources are downloaded from GitHub as zip, optionally **pinned to a commit** (`commit` in `config/app.json`). Private repos: set `ASO_GITHUB_TOKEN` in the environment (not stored).

## Layout

```
Start.cmd / Start-ALSecuro.ps1   launcher
src/Core         auth (PKCE), Graph/ARM client, store, runner (background jobs), demo transport
src/Assessments  the 8 native assessments (incl. Defender alerts)
src/Packages     licence detection, package engine, fixes from findings
src/Clone        snapshot / compare / apply / undo / backup engine
src/Reports      dashboard + detail HTML (light default, dark toggle, ALSO branding)
src/Integrations Azure baseline, assessment engine (off), GitHub policy sources, combined assessment
src/Server       local web host (loopback, hardened) + JSON API
src/Web          the UI (index.html, app.css, app.js - plain JavaScript, no external resources)
tools            Build-ZeroTrustBundle.ps1
vendor/azure     ALSO Azure audit / remediation / rollback scripts
vendor/sbd       bundled copy of Secure by Default (offline fallback; auto-updated)
vendor/zerotrust bundled assessment engine (credit below) + dependencies, built once, hash-verified
config           thresholds, dangerous permissions, CA baseline
tests            Test-Offline.ps1 (assessments, clone, backup, dashboard against a fake Graph)
                 Test-Packages.ps1 (licence guides, package conversion, deploy/undo using the real repo content)
```

## Known limits / to finish

- **Azure remediation & rollback need extra files.** The uploaded `Invoke-AzureSecurityRemediation.ps1` / `Rollback.ps1` dot-source `lib\*.ps1`, `handlers\RemediationHandlers.ps1` and `config\remediation.json`, which were not in the upload. Copy them into `vendor/azure/` (the Azure tab shows what is missing). The **audit** works now (the Standalone bundle is self-contained).
- GDAP sign-in uses the *Microsoft Graph Command Line Tools* public client; the partner needs GDAP roles that cover the read scopes. Sign-in activity needs Entra ID P1/P2; PIM data needs P2/Governance; Intune data needs Intune - sections degrade gracefully with a note.
- Site/group activity uses Graph usage reports; if "conceal names" is on, owner names are hashed (the report warns).
- Verified in a Linux container against a fake Graph (`tests/Test-Offline.ps1`, `tests/Test-Packages.ps1` with your real package content) and by driving the browser UI end to end (all pages, assessments, licence detection, package compare/dry-run, fix plan) with Playwright. **Not verified against live tenants or on Windows** - treat first use as a smoke test.
- **Assessment engine bundle:** the module needs PowerShell 7.6+ and five pinned dependencies (PSFramework, Microsoft.Graph.Authentication, Microsoft.Graph.Beta.Teams, Az.Accounts, ExchangeOnlineManagement). They can only be fetched from the PowerShell Gallery, which the build environment of this repo could not reach, so `vendor/zerotrust` is produced by `tools/Build-ZeroTrustBundle.ps1` (Settings/Zero Trust page button, or the *Build Zero Trust bundle* GitHub Action, which commits it). After that everything runs offline from the folder.

## Credits and licences

The bundled assessment engine is Microsoft's open-source *Zero Trust Assessment* PowerShell module (MIT licence, https://github.com/microsoft/zerotrustassessment); it is presented in this tool simply as the security assessment engine. The Stage 1 script and policy packages are from the CoC-MS ALSO repositories (see `vendor/sbd/LICENSE`).

## Licence detection

Base plans are recognised from SKU part numbers (`config/license-map.json`; note that `O365_BUSINESS_PREMIUM` is Microsoft 365 *Business Standard*, Business Premium is `SPB`). If no SKU matches, the plan is **inferred from the provisioned service plans** and flagged "inferred - verify". The Packages page shows what was detected (plan, add-ons, active SKUs, unrecognised SKUs, errors) so a failed detection is never silent, and the licence can be overridden per customer.
