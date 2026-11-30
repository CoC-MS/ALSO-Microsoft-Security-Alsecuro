# ALSecuro by ALSO Group

A **local desktop application** (Windows, PowerShell 7 + WPF) for MSPs to roll out, assess and re-secure Microsoft 365 / Entra / Azure
tenants across many customers - from one window. No web server, no cloud service: data stays on the operator's computer.

## Start

1. Install PowerShell 7 once: `winget install --id Microsoft.PowerShell`
2. Double-click **`Start.cmd`** (or run `./Start-ALSecuro.ps1`). The window opens in light mode (toggle dark mode top-right).
3. **Sign in to a customer**, or **Sign in as partner (GDAP)** to import every GDAP customer, or **Try with demo data**.

## What it does

| Area | Source | What you get |
|---|---|---|
| **Stage 1 - Secure new tenants** | [CoC-MS/ALSO-Microsoft-Security-SecureByDefault](https://github.com/CoC-MS/ALSO-Microsoft-Security-SecureByDefault) (synced from GitHub) | Discover (read-only), guided Enforce, re-apply to drifted steps, Wipe. One console per customer, run one after the other. Reports imported to the dashboard. |
| **Assessments (native)** | Microsoft Graph, read-only | Enterprise apps, admin roles & PIM, authentication methods, inactive users, sites & groups, devices, Conditional Access (details below). |
| **Zero Trust** | [microsoft/zerotrustassessment](https://github.com/microsoft/zerotrustassessment) | Runs Microsoft's official module per customer (installed on demand) and imports pass rate / failed tests. |
| **Azure** | Your custom 47-control audit, remediation and rollback (`vendor/azure`) | Audit, interactive remediation with snapshots, rollback. Results imported. |
| **Dashboard** | local HTML, offline | Customers x KPIs matrix, health score, top findings, drill-down to detailed, searchable, sortable, CSV-exportable reports per customer and area. |

### Assessments

1. **Enterprise applications** - all third-party/custom apps: delegated + application permissions, **dangerous permissions flagged** (`config/dangerous-permissions.json`), secrets & certificates, expired / expiring / long-lived credentials, owners, apps without owners, risk score.
2. **Roles** - Entra roles **active and eligible**, **permanent vs PIM-activated**, roles via **groups and PIM-for-Groups**, guests / service principals / disabled accounts in privileged roles, Azure RBAC **active and eligible** per subscription.
3. **Authentication methods** - what every user has registered, phishing-resistant / weak-only / none, admins without MFA, tenant methods policy.
4. **Inactive users** - internal / guest / admin (separate thresholds), never signed in, pending invitations, licensed-but-inactive.
5. **Sites & groups** - inactive SharePoint sites, sites and M365 groups/Teams without owners, single/disabled/guest-only owners, empty and inactive groups.
6. **Devices** - non-compliant, inactive, unencrypted, jailbroken, stale Entra objects, registered but not in Intune.
7. **Conditional Access** - inventory, **exclusion analysis** (too many users/groups/guests/trusted locations/apps, principals excluded from many policies), **coverage gap analysis** against a baseline checklist (`config/ca-baseline.json`), and **drift** since the previous run.

Thresholds (inactivity days, credential lifetime, exclusion limits, ...) live in `config/app.json`.

## Security design

- Local only: no listener except a **one-shot `localhost` redirect** during browser sign-in (PKCE, state-checked, closed immediately).
- Tokens are **in memory only**; never written to disk. Assessments request **read-only** Graph scopes.
- Customer data is stored under `%LOCALAPPDATA%\ALSO-SecureByDefault` (customer list, JSON results, reports, logs). Protect the profile (BitLocker); use *Remove selected* to delete a customer's data.
- Tenant-controlled strings (names etc.) are never inserted as HTML: reports embed inert JSON and render with `textContent`.
- Changes are never unattended: Stage 1 Enforce, Azure remediation and rollback open **guided consoles that ask per change**, behind an extra confirmation. The GUI does not expose `-Force`.
- Policy sources are downloaded from GitHub as zip, optionally **pinned to a commit** (`commit` in `config/app.json`). Private repos: set `ASO_GITHUB_TOKEN` in the environment (not stored).

## Layout

```
Start.cmd / Start-ALSecuro.ps1   launcher
src/Core         auth (PKCE), Graph/ARM client, store, runner (background jobs), demo transport
src/Assessments  the 7 native assessments
src/Reports      dashboard + detail HTML (light default, dark toggle, ALSO branding)
src/Integrations Stage 1, Azure, Zero Trust, GitHub policy sources
src/Gui          WPF window (MainWindow.xaml + Gui.ps1)
vendor/azure     ALSO Azure audit / remediation / rollback scripts
config           thresholds, dangerous permissions, CA baseline
tests            Test-Offline.ps1 (all assessments + dashboard against a fake Graph)
```

## Known limits / to finish

- **Azure remediation & rollback need extra files.** The uploaded `Invoke-AzureSecurityRemediation.ps1` / `Rollback.ps1` dot-source `lib\*.ps1`, `handlers\RemediationHandlers.ps1` and `config\remediation.json`, which were not in the upload. Copy them into `vendor/azure/` (the Azure tab shows what is missing). The **audit** works now (the Standalone bundle is self-contained).
- GDAP sign-in uses the *Microsoft Graph Command Line Tools* public client; the partner needs GDAP roles that cover the read scopes. Sign-in activity needs Entra ID P1/P2; PIM data needs P2/Governance; Intune data needs Intune - sections degrade gracefully with a note.
- Site/group activity uses Graph usage reports; if "conceal names" is on, owner names are hashed (the report warns).
- Verified in a Linux container: all assessments + dashboard against a fake Graph (`tests/Test-Offline.ps1`) and the report UI in a headless browser. **The WPF window itself could not be run there** (Windows only) - first launch on Windows should be treated as a smoke test.
- The dashboard is shown in the embedded browser control (IE11 engine, forced via registry for the pwsh process); "Open in browser" opens it in the default browser.
