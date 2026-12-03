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
| **Customer picker** | The "N customers selected" button in the header opens a list on any page; Clone & Backup also shows the customers directly. |
| **Customers** | Sign-in state per customer. **Re-authenticate** button for direct customers whose sign-in expired (GDAP customers use your partner sign-in and never need it). |
| **Assessment** | One score per customer from tenant-wide settings (incl. SPF/DMARC/DKIM), enterprise apps and permissions, who owns which apps, admin roles, MFA methods, inactive users/guests, sites and groups, devices, Conditional Access, licences and Defender alerts. Azure is checked automatically for customers that have subscriptions (skipped for those that do not) using the Azure REST APIs only - Azure Resource Graph and Azure Resource Manager, no PowerShell modules; the full 47-control script baseline runs with the deep scan. |
| **Alerts** | Defender XDR alerts from all customers, fetched incrementally about every 90 seconds. New high/critical alerts pop up and can raise desktop notifications. |
| **Remediation / Deployment** (formerly ALSO policy templates) | Three buttons. **Guided deployment/remediation** (step-by-step Next/Back windows: customers, what to deploy - automatic by licence or choose solutions; in both policy modes you can tick the boxes **Break-glass accounts**, **Tenant-wide settings**, **Purview** and **Azure remediation**, which then follow as their own steps - review, preview, deploy, result). **Manual deployment (JSON files)** for a downloaded policy folder. **Undo / Delete**: Undo the last deployment, or Delete in sections - Tenant-wide settings (change), Intune (all categories), Conditional Access, Entra groups, Users, Applications, Devices and Purview - showing everything that is in the tenant, ALSO template or not; a copy is saved and Undo restores what Microsoft allows (recycle bin for users and Microsoft 365 groups, recreate for policies). **Purview** deployment and removal run the ALSO Purview toolkit (repo `CoC-MS/ALSO-Microsoft-Security-Purview`, synced like the other policy repos) in the background through Microsoft's admin API (no window). Conditional Access policies are created OFF, Intune policies unassigned; the wizard asks to exclude the break-glass group from every new Conditional Access policy and can create the group and two emergency accounts first (passwords are shown once). |
| **Documentation** | Setting-level documentation per customer, in the spirit of IntuneManagement: every Conditional Access policy (names resolved), every Intune / Defender policy with readable setting names and values and its assignments, tenant-wide settings and, for customers with Azure, the Azure settings. Word file plus a print-ready page (Save as PDF). Read-only. |
| **Vulnerabilities** | Critical and high CVEs from Defender Vulnerability Management across customers (read through Advanced Hunting), with a dashboard of the most important CVEs, software and devices. Customers without Defender for Endpoint / Defender Vulnerability Management are skipped. |
| **Secure Score** | The customer's own Microsoft Secure Score exactly as the Defender portal shows it (current score / maximum points), with its improvement actions, next to ALSecuro's own health score. |
| **Clone & Backup: tenant-wide settings** | Golden snapshots, compare, apply, backup and restore also cover the tenant-wide settings of the deployment window: user & guest settings (incl. guests leaving), guest self-service sign-up, security defaults, device settings (MFA to join, Windows LAPS), SharePoint / OneDrive sharing, Application policies, Intune enrollment restrictions and PIM (authentication context on activation - only set where the target has the same context, Entra ID P2 and a Conditional Access policy that requires it). |
| **Clone & Backup: coverage** | Backups and golden snapshots read every area Microsoft Graph can read **and** write back (45 areas). Tenant-wide settings: the areas above, the authentication methods policy (registration campaign, report suspicious activity, system-preferred MFA), custom authentication strengths, authentication contexts, cross-tenant access (default and partner tenants), directory settings (Microsoft 365 group creation / guests, banned passwords, consent), Intune tenant settings (devices without a compliance policy, compliance validity period) and the default enrollment settings (device limit, Windows Hello for Business, Enrollment Status Page). Policies: Conditional Access, named locations, Intune compliance (incl. the actions for non-compliance and settings-catalog compliance), settings catalog, device configurations, administrative templates (ADMX values), app protection (iOS, Android, Windows, with their app lists), app configuration, Autopilot profiles, enrollment configurations, notification templates (with the language texts), Windows / macOS scripts and remediations (with the script content), driver / feature / quality update profiles, assignment filters, scope tags, device categories and terms and conditions. Golden snapshots leave out what belongs to the source tenant (scope tags reset to Default, directory-setting group ids, app configurations for managed devices). Areas that cannot be read are named in the result. Also included: Intune security baselines / endpoint security policies on the legacy templates (created from the same template, unassigned), custom ADMX files (uploaded before the administrative templates that use them; their setting ids are re-mapped in the target tenant) and the external collaboration allow / block list of invitation domains (best effort: Microsoft has no documented API - if it refuses, the result says where to change it in the portal). Not possible through any Microsoft API (shown as such): restricting access to the Entra admin center, 'Stay signed in?', LinkedIn account connections, Defender for Endpoint advanced features. |
| **Clone & Backup: Exchange Online and Defender for Office 365** | Read and written through Microsoft's Exchange admin API with the Exchange / Purview sign-in (no PowerShell module; one partner sign-in covers GDAP customers): anti-spam inbound and outbound (auto-forwarding), connection filter, anti-phishing, anti-malware, Safe Links, Safe Attachments, Safe Attachments for SharePoint / OneDrive / Teams, preset security policies (state and recipients), quarantine policies, mail flow rules, remote domains, DKIM, inbound / outbound connectors (backup only), organisation settings (mailbox auditing, modern authentication, MailTips, customer lockbox) and the unified audit log. A policy is created together with its recipient rule; default policies are only changed. Golden copies leave out users / groups named in rules and turn the source's own domains into the target's domains (a rule that only named users then covers all accepted domains). Settings the target's licence does not offer are left out and named in the result; areas without a licence (for example Safe Links without Defender for Office 365) show as Unsupported. Undo removes created policies and rules and writes back changed values. |
| **Clone & Backup: restore** | A restore matches every item by its object id first (a renamed policy shows as "changed (renamed)", not deleted + duplicate), puts Conditional Access policies back in the state they had (on / off / report-only) and recreates deleted Intune policies unassigned. A golden apply never changes a policy's on/off state and creates new Conditional Access policies in report-only. Nothing is deleted; every change is in a restore point for Undo. |
| **Permissions and GDAP** | Security page > Permissions and GDAP roles lists every read permission (per section, asked once at onboarding), every write permission (asked only for that kind of change) and the least-privilege GDAP role per feature. Azure is not covered by GDAP: use Azure Lighthouse or Azure RBAC on the subscriptions. |
| **Scale (many customers)** | The customer list and the dashboard are cached per customer and only rebuilt when that customer's results change; background refresh takes the oldest customers first, at most 30 per round in 3 parallel batches, and never opens a sign-in window. Defender alerts are polled incrementally every ~90 s. |
| **Dashboard boxes** | Every box (top row and category sections) comes from `config/report-categories.json`. "Customize dashboard boxes" lets each user hide, pin to the top row and reorder boxes (saved on this PC). New boxes added to the file appear automatically, marked New; unmapped results land in Microsoft 365 / Other. |
| **Tenant-wide settings** | Settings are shown and changed with Microsoft's own portal wording (state and options). Covers users, guests (access, invites, leaving, self-service sign-up), consent, sign-in methods, devices and Intune enrollment restrictions (personally owned devices), SharePoint sharing and Enterprise applications > Application policies (password / certificate / identifier URI / audience / service principal restrictions). Every change is previewed first, saved in a restore point and can be undone. Settings without a public API (collaboration restrictions, Entra admin center access, keep me signed in) are listed with the exact portal path. **PIM activation**: per customer, require a Microsoft Entra Conditional Access authentication context when Global Administrator (and other chosen Tier 0 roles) are activated - precheck for Entra ID P2, the contexts that exist and an enabled Conditional Access policy with a grant control that requires the context (for example `CAxxx AuthContext ...`); customers that fail the precheck are skipped with the reason. |
| **Purview deployment** | ALSecuro deploys its own Purview baseline natively (no ALSO toolkit, no extra modules) in the hidden Security & Compliance session - ONE Microsoft sign-in in the system browser (so passkeys and Windows Hello work), no console window - if the sign-in fails the window shows why and Try again restarts it: audit log on, sensitivity labels (Public, General, Confidential, Highly Confidential) with a label policy, a DLP policy for financial and national ID data (starts in test mode), optional 7-year mail retention. Names start with `BP-ALSO-` so the Delete window recognises them. Existing objects are skipped; the preview writes an HTML report and changes nothing. |
| **Purview undo / delete** | Inside the existing Undo / Delete windows: **Undo** has a *Purview* tab (find what the ALSO Purview baseline created, via its tag; chosen together with normal deployments, preview, type UNDO) and **Delete** has a *Purview* tab (any listed Purview object, type DELETE). Everything runs hidden in the background with the output shown in the window; a JSON copy is saved before removal. Undo of a removal = deploy the Purview baseline again. |
| **Dashboard boxes** | Every box opens its detailed report in a new window: one customer in scope -> that customer's report at the right table; several customers -> one report page with the box's table for all of them (search, sort, CSV). |
| **Azure baseline (47 controls)** | Every assessment of a customer with Azure subscriptions also runs the module-free Azure Security Baseline toolkit (`vendor/azure`: IAM, compute, networking, logging, resilience, AKS, databases, Defender coverage, plus Defender for Cloud secure score / recommendations / alerts, drift against the previous audit and waivers) in a hidden background process (at most every `refresh.azureAuditHours`, default 24 h; manual Assess always). The report is imported into the Azure report and dashboard (new boxes: Defender recommendations, alerts, new findings). Remediation lives in Remediation / Deployment > Guided deployment/remediation > Azure remediation: you tick failing controls (preview with -WhatIf first) and confirm every change in the toolkit window; rollback needs typing UNDO. |
| **Azure remediation** | Under Guided deployment/remediation > Choose solutions. Lists only the controls the toolkit can fix automatically, per customer, with what each one changes and its impact. Fields appear for the values some controls need (workspace / storage ids, contact email). **Preview** changes nothing; **Apply changes** needs a typed YES for high-impact, irreversible or paid controls (for example Defender plans). It runs unattended in the background (`-NonInteractive`) - no PowerShell window - and shows a per-finding result (Remediated / Skipped with reason / Manual). Rollback: Undo / Delete > Undo Azure remediation (also background) shows per resource what was put back or failed; after a rollback without failures the snapshot is marked as used (`RolledBack_*`) so it is never applied twice. Customers without auto-fixable findings are listed with the reason (no Azure, no audit yet, only manual fixes). |
| **Purview inventory** | The Delete window's Purview tab reads everything that exists (DLP, auto-labeling, sensitivity labels and policies, retention policies and labels, DSPM for AI, Insider Risk, communication compliance; audit log status as information), marks which came from the ALSO toolkit and removes the ticked ones (typed DELETE). |
| **Look and feel** | App and every HTML report share the Microsoft admin-portal look: neutral greys (dark mode is near-black grey), Segoe UI, a dark top bar and a left navigation (reports: Dashboard, customer overview and the customer's report pages grouped by Microsoft 365 / Azure; hidden when a report is embedded in the app). Dashboard and report boxes are ring gauges: the status colour (red / yellow / green / blue) glows around the value, percentages fill the ring. |
| **Purview scan speed** | List and removal jobs use one hidden worker per customer that stays signed in to Security & Compliance only (no Exchange Online / SharePoint sign-in, no new sign-in per step, closes after 20 idle minutes); the Delete / Undo tabs fill in area by area with progress text. |
| **Purview over Microsoft's admin API (direct and GDAP)** | Purview deploy, list and delete send each Security & Compliance cmdlet to Microsoft's admin API (`/adminapi/beta/<tenant>/InvokeCommand`, the same way CIPP does it) with ALSecuro's Purview sign-in - no PowerShell module, no hidden window, starts in seconds. The customer's regional Security & Compliance host is found automatically, results are paged. **GDAP customers:** ONE Purview sign-in with your partner account reaches all of them (needs the Compliance Administrator GDAP role; turning on the audit log also needs Exchange Administrator). The **unified audit log** is turned on through the Exchange Online admin API (where Microsoft keeps that switch). The module session is only used as a fallback when no Purview sign-in works. |
| **Azure for GDAP customers** | Customers > **Connect Azure for GDAP customers**: ONE Azure sign-in with your partner account, then every GDAP customer is checked and the **Azure** column shows who has Azure: Azure plan (CSP) subscriptions through GDAP / Admin Agents, subscriptions delegated with **Azure Lighthouse** (read from the partner tenant), or a note that a subscription bought elsewhere needs Lighthouse or an Azure role for your partner users. Azure roles, the Azure baseline and Azure remediation then use the same partner sign-in. |
| **Safe undo / delete** | Undo runs newest change first (several deployments, or several settings on one object, end at the oldest saved value) and remembers per item what was already undone, so running Undo again after a partial failure never deletes or recreates the same object twice. Delete writes the restore point to disk *before* each object is deleted and drops it again if the delete fails; users taken out of a restricted administrative unit are put back on Undo (or at once if the delete fails). Compliance policies are saved with their actions so Undo can recreate them. Every result window shows a per-customer summary first, and results belong to their own run (two runs finishing together never mix). Read errors in the Delete lists are shown, not hidden as "nothing found". |
| **Safe deploy** | One failing customer never stops the compare or deploy for the others (its reason is shown). The break-glass check runs in the background and a read error stops the deployment instead of creating a second group; existing emergency accounts that get the role or group membership added are recorded for Undo; the break-glass deploy cannot be stopped half-way (passwords are always shown). A group id typed for exclusions is only offered for a single customer and never remembered. If the PIM change fails half-way, the previous MFA requirement is put back at once. |
| **Many customers** | At most 6 background jobs run at the same time (setting `jobs.maxParallel` in config/app.json); the rest wait in line and start by themselves (the job tray shows how many are waiting). The dashboard keeps every customer's part in memory and rebuilds only customers whose data changed. |
| **Clickable boxes** | Every box is clickable, also future ones: in the app dashboard a box opens its own detail list or, when it has none, the findings of its category / sub-category; in reports a box on the overview opens that area's detailed report, a box on a detail page jumps to the matching table, a box on the dashboard page jumps to the customer table. Boxes added to `config/report-categories.json` need no extra work. |
| **Message center** | The bell button in the header keeps a history of every message, error and job result (also from earlier sessions): filter by errors / jobs / messages, search, expand long error texts, copy, mark as read or clear. Stored on this PC; job texts never contain tokens. |
| **Clone & Backup** | Big-button page with Next / Back windows like the policy templates: (1) create a golden tenant snapshot, (2) choose a golden configuration + customers, compare and apply the difference (preview first), (3) back up customers to a location you choose (folder browser + "trusted location" confirmation), (4) restore a chosen customer from a chosen backup. Undo (typed UNDO) and golden import/export/delete (typed DELETE) are on the same page. |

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
| Assessment results, backups, restore points | `tenants\<tenant-id>\` | JSON. Sensitive: treat like customer data. Backup files can be moved to a trusted folder of your choice (Clone & Backup > Back up customers); restore points always stay here so Undo keeps working. |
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

**Permissions model (v2).** Onboarding asks ONCE for the full set of READ-ONLY Microsoft Graph permissions (about 27, no write scope), so assessments, compare and deployment previews never interrupt you with extra prompts; if something is missing it is requested once, all together. WRITE permissions are asked only when you deploy, undo or delete, and only for the policy types you chose. Every consent window reports its real outcome (approved, cancelled, partly granted, error with advice) in the window you are working in - no silent loops. Azure problems are never sign-in errors: each customer shows an Azure status (Connected / No subscriptions / No access / Not connected) with an explanation and a Connect / Re-check button.

**Sign-in and permissions (least privilege, on demand).** ALSecuro signs in with Microsoft's own public clients (*Microsoft Graph Command Line Tools* for Graph, *Azure PowerShell* for Azure); nothing has to be registered in any tenant. The first sign-in asks only for `Organization.Read.All` and `Directory.Read.All`. Every section asks for its own read-only permissions the first time you use it (for example *Vulnerabilities* adds `ThreatHunting.Read.All`, *Secure Score* adds `SecurityEvents.Read.All`, *Admin roles & PIM* adds the PIM role permissions); an approval dialog lists exactly what is added and why, and you can skip a section instead. Background refreshes never ask: they only run the sections that are already approved. Changes (deploy, tenant-wide settings, undo) ask for the single write permission of that kind of policy (e.g. Conditional Access only `Policy.ReadWrite.ConditionalAccess`), in a separate session that is never stored. The complete list is on the *Security info* page.

The optional own-app mode (`entraApps.enabled` in `config/app.json`, default `false`) is kept for publishers who prefer branded apps; it is off unless you turn it on.

## Policy library and sync

The ALSO repositories (Conditional Access, Windows, Windows Server, Linux, macOS, iOS/iPadOS, Android, AI security for Windows 11) are **not stored in the tool's folder**. ALSecuro connects to GitHub, downloads them once into its data folder (`sources\`) and keeps them there. Sync is strictly **one way: GitHub → this computer**; nothing is uploaded.

- On start and then hourly it checks whether a repo changed and, if so, shows a banner: **Updated policies are available**. Nothing changes until you click **Update now** (or **Check for updates now** in Settings / ALSO policy templates).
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
src/Integrations policy sync, Azure baseline, Purview
vendor/azure     Azure audit / remediation / rollback scripts
vendor/zerotrust PowerShell modules shipped with the tool (Exchange Online, Az ...), reused by the Purview toolkit and the Azure audit
config           thresholds, licence map, package map, remediation map
tests            Test-Offline.ps1, Test-Packages.ps1
```

## Known limits

- Azure **remediation and rollback** need `lib\*.ps1`, `handlers\RemediationHandlers.ps1` and `config\remediation.json` next to the scripts in `vendor/azure/`. The audit works without them.
- Sign-in activity needs Entra ID P1/P2, PIM data needs P2/Governance, Intune data needs Intune; sections degrade with a note.
- Remembered sign-ins use Windows DPAPI; on other operating systems sign-ins stay in memory only.
- Tested against a fake Graph and the real policy content (`tests/`) and by driving the UI in a browser. **Not yet verified against live tenants on Windows**: treat first use as a smoke test.

## Credits and licences

Policy packages come from the CoC-MS ALSO repositories. See `LICENSE`.


**Dashboard and reports in two sections.** The Dashboard and the customer reports are grouped as **Microsoft 365** (Identity, Devices, Apps, Data) and **Azure** (sub-categories by area), with filters for category, sub-category and customer. The top strip "Security posture across your customers" holds four score cards: Microsoft Secure Score, Cloud Secure Score (Defender for Cloud), ALSecuro Score M365 and ALSecuro Score Cloud (custom Azure script). Findings and alerts are shown per category in a "findings and alerts" block: Microsoft 365 (Critical, High, High alerts) and Azure (custom baseline findings, Defender for Cloud recommendations, Defender for Cloud alerts). Every card opens its list; the list has sub-category buttons that filter it. Azure custom-script findings are placed in Compute / Networking / Storage / Key Vault / Databases by the script's area (`areaRules`) or, where an area spans several services, by control id (`controlRules`) in `config/report-categories.json`. Devices include encryption per OS and devices not updated (behind the newest OS version in the same customer) next to the Intune and vulnerability data. The grouping lives in `config/report-categories.json` - move a result, an area, a control or a tile to another category there; no re-assessment is needed. A tile with `"defaultHidden": true` is off until a user ticks it in "Customize dashboard boxes".

**Alerts** can be filtered like the Defender portal: customer, status, severity, service source, detection source, category, classification, determination, assigned to, tags, impacted asset, incident ID and time range, with removable filter chips, presets and CSV export.
