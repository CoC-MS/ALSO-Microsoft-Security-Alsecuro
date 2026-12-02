# Azure Security Baseline Toolkit (v2.0)

Standalone, Defender-independent custom Azure security baseline audit, interactive remediation, waiver governance, drift tracking, and executable rollback toolkit built in PowerShell (`5.1+` / `7+`, Windows, Linux, Azure Cloud Shell).

- **Scope:** Strictly Azure control plane (**Azure Resource Graph**, **ARM REST API**, optional **Microsoft Graph**). Does **not** inspect guest OS, SQL data plane, storage contents, or Kubernetes API internals. The 47 baseline controls have **zero dependency** on Microsoft Defender for Cloud (MDC) assessments or Azure Policy; an optional, informational **Defender for Cloud** section (see below) reports MDC data separately.
- **Safety:** Human-in-the-loop interactive remediation only (no unattended bulk auto-remediation), native `-WhatIf`, pre-change restore snapshots, post-write ARM verification polling, and explicit `Type YES` confirmation for `Irreversible`, `Paid`, and `HighImpact` actions.

---

## 1. Repository Layout

```text
azure-security-baseline-rest/
├── Connect-AzureSecurity.ps1            # Module-free sign-in (device code / SP / MI / az CLI / token)
├── Invoke-AzureSecurityAudit.ps1        # Multi-sub / Management Group audit runner
├── Invoke-AzureSecurityRemediation.ps1  # Interactive review, remediation, waivers & checkpoint/resume
├── Invoke-AzureSecurityRollback.ps1     # Executable rollback runner for RemediationSnapshot_*.json
├── Build-CloudShellBundle.ps1           # Generates space-free .zip & standalone single-file audit .ps1
├── config/
│   ├── baseline.json                    # Tunable thresholds, break-glass IDs, exclusions & disabledControls
│   ├── remediation.json                 # Remediation defaults (TLS, retention, lock name, poll limits)
│   └── waivers.sample.json              # Sample expiry-enforced waiver register (SchemaVersion 2.0)
├── lib/
│   ├── RestAuth.ps1                     # REST HTTP client + OAuth token acquisition (replaces Az.Accounts)
│   ├── CoreApi.ps1                      # ARG (REST) quota pacing, ARM/Graph HTTP 429/5xx retry & token cache
│   ├── SchemaAndState.ps1               # 47-control registry, waivers, drift engine, scoring & snapshots
│   ├── HtmlReporter.ps1                 # Shared dual-tier offline HTML report engine (XSS-encoded)
│   └── DefenderInsights.ps1             # Defender for Cloud secure score, recommendations & alerts (REST)
├── checks/
│   ├── 01-AccessIdentity.ps1            # IAM-01 .. IAM-07
│   ├── 02-Compute.ps1                   # CMP-01 .. CMP-08
│   ├── 03-InfraNetworking.ps1           # NET-01 .. NET-08
│   ├── 04-LoggingAuditing.ps1           # LOG-01 .. LOG-05
│   ├── 05-ResilienceRecovery.ps1        # RES-01 .. RES-07
│   ├── 06-Clusters.ps1                  # AKS-01 .. AKS-05
│   ├── 07-Databases.ps1                 # DB-01  .. DB-05
│   └── 08-DefenderCoverage.ps1          # MDC-01 .. MDC-02
├── handlers/
│   └── RemediationHandlers.ps1          # 20 auto-remediable handlers + post-write ARM verification
├── tests/                               # Pester test suite (mocked ARG, ARM REST, Graph)
├── dist/                                # Built Cloud Shell bundles
└── reports/                             # Generated JSON, CSV, HTML, Snapshots & Checkpoints
```

---

## 2. Prerequisites (No PowerShell Modules Required)

This edition (`azure-security-baseline-rest`) needs **no `Az.*` or other PowerShell modules**. All calls use plain REST (`System.Net.Http`): Azure Resource Graph, ARM, Microsoft Entra token endpoints and optional Microsoft Graph. Only Windows PowerShell 5.1 or PowerShell 7+ is required.

### Authentication (`-AuthMethod`)
| Method | How it works | Typical use |
|---|---|---|
| `Auto` (default) | Reuses an existing session; otherwise AccessToken > ServicePrincipal > ManagedIdentity > AzCli (if `az` is signed in) > DeviceCode | Anything |
| `DeviceCode` | Browser sign-in with a one-time code (works in headless shells) | Interactive users |
| `ServicePrincipal` | `-TenantId -ClientId -ClientSecret` (SecureString) | Automation |
| `ManagedIdentity` | Azure VM / App Service / Cloud Shell identity; `-ManagedIdentityClientId` for user-assigned | Azure-hosted runs |
| `AzCli` | Borrows tokens from an already signed-in `az` CLI (CLI is only used as a token source) | Existing `az login` |
| `AccessToken` | Supply `-AccessToken` (ARM) and optional `-GraphAccessToken` | Bring your own token |

Tokens are kept in memory only. Sign in once and reuse the session across all three scripts:

```powershell
.\Connect-AzureSecurity.ps1                                   # or -AuthMethod DeviceCode -TenantId <tenant>
.\Invoke-AzureSecurityAudit.ps1 -SubscriptionId <id>
.\Connect-AzureSecurity.ps1 -Disconnect                       # clear the session
```

Limitations: one tenant per session; certificate-based service principals and Azure Arc managed identity are not supported.

### Minimum Permissions Summary
- **Audit (Read-Only):**
  - Azure RBAC: `Reader` at subscription or Management Group scope.
  - Microsoft Entra ID *(optional, for `IAM-03` & `IAM-06`)*: `Directory.Read.All` (group member expansion) + `Reports Reader` & `Security Reader` (`AuditLog.Read.All`, `Policy.Read.All`). If absent, those controls degrade gracefully to `Manual` without failing the run or skewing the compliance score.
- **Interactive Remediation & Rollback:**
  - `Contributor` on target subscriptions / resource groups.
  - `Owner` or `User Access Administrator` only if applying/rolling back `RES-05` (`CanNotDelete` management locks).
  - `Security Admin` (or `Owner`) only if updating `MDC-01` / `MDC-02`.

---

## 3. Usage Workflows

### A. Multi-Subscription & Management Group Audit
```powershell
.\Connect-AzureSecurity.ps1     # optional: audit can also sign in itself via -AuthMethod / -TenantId

# Single subscription (active session)
.\Invoke-AzureSecurityAudit.ps1

# Multiple explicit subscriptions with expiry-enforced waivers & drift comparison
.\Invoke-AzureSecurityAudit.ps1 `
    -SubscriptionId '11111111-1111-1111-1111-111111111111', '22222222-2222-2222-2222-222222222222' `
    -WaiverPath .\config\waivers.json `
    -PreviousReportPath .\reports\AzureSecurityAudit_MultiSub_20261120.json

# Entire Management Group (excluding sandbox subscriptions) + Cloud Shell ZIP
.\Invoke-AzureSecurityAudit.ps1 `
    -ManagementGroupId 'mg-production' `
    -ExcludeSubscriptionId '99999999-9999-9999-9999-999999999999' `
    -CreateDownloadZip
```

**Microsoft Defender for Cloud section (informational, no Az modules):** every audit also collects, per subscription, the MDC **Secure Score** (overall and per control), open **Recommendations** (unhealthy assessments, grouped by recommendation with affected resources) and **Security Alerts** (last 30 days). Data is read via Azure Resource Graph (`securityresources`) and the `Microsoft.Security/pricings` REST API. If MDC is not in use (no Defender plans, secure score, recommendations or alerts) the section shows **Not Applicable**. It appears in the console summary, the HTML report (*Defender for Cloud* tab) and the JSON report (`DefenderForCloud`), and never changes the compliance score. Use `-SkipDefenderInsights` to turn it off; it runs when `-Area` is omitted or includes `Defender for Cloud`. Needs only `Reader` (Security Reader for alert details).

### B. Interactive Review, Remediation & Waiver Persistence
```powershell
# Interactive review (prompts per NonCompliant finding; no bulk auto-remediation)
.\Invoke-AzureSecurityRemediation.ps1 `
    -AuditReportPath .\reports\AzureSecurityAudit_Sub_20261126.json `
    -WaiverPath .\config\waivers.json

# Dry-run the full interactive flow with zero Azure writes
.\Invoke-AzureSecurityRemediation.ps1 `
    -AuditReportPath .\reports\AzureSecurityAudit_Sub_20261126.json `
    -WhatIf

# Resume a review session paused with [Q]
.\Invoke-AzureSecurityRemediation.ps1 `
    -ResumeFromCheckpoint .\reports\RemediationCheckpoint_Sub_20261126.json
```

**Interactive choices per finding:**
- `[Y]` Remediate this item (validates ARM Resource IDs before write, saves pre-change snapshot, polls ARM to verify convergence).
- `[A]` Remediate ALL remaining items for the same `ControlId` *(disabled for `Irreversible`, `Paid`, and `HighImpact` controls: `RES-01`, `MDC-01`, `NET-07`)*.
- `[N]` Decline remediation -> classify as `[R] Risk Accepted`, `[F] False Positive` (saved to `waivers.json` with expiry date & optional ticket ref), or `[K] Keep Non-Compliant`.
- `[S]` Skip all remaining items for the current `ControlId`.
- `[Q]` Quit early, write `RemediationCheckpoint_*.json`, and still generate partial reports + rollback snapshot.

### C. Executable Rollback
```powershell
# Preview rollback first (-WhatIf)
.\Invoke-AzureSecurityRollback.ps1 -SnapshotPath .\reports\RemediationSnapshot_Sub_20261126.json -WhatIf

# Roll back only NET-07 (Storage Shared Key) changes
.\Invoke-AzureSecurityRollback.ps1 -SnapshotPath .\reports\RemediationSnapshot_Sub_20261126.json -ControlId 'NET-07'
```
- `RES-05` locks are rolled back **first** so restored properties on locked resources are never blocked.
- Irreversible entries (`RES-01` Key Vault Purge Protection, `AKS-05`) are cleanly marked `SkippedIrreversible`.

### D. Azure Cloud Shell Workflow
```powershell
# Build release artifacts locally
.\Build-CloudShellBundle.ps1

# Option 1: Upload dist\azure-security-baseline-v2.0.0.zip to Cloud Shell
Expand-Archive -Path ./azure-security-baseline-v2.0.0.zip -DestinationPath ~ -Force
cd ~/azure-security-baseline
./Invoke-AzureSecurityAudit.ps1 -CreateDownloadZip
download ~/audit-reports-<timestamp>.zip

# Option 2: Single-file audit upload (dist\Invoke-AzureSecurityAudit.Standalone.ps1)
./Invoke-AzureSecurityAudit.Standalone.ps1 -CreateDownloadZip
```

---

## 4. Control Catalog & RBAC / API Surface Matrix (47 Controls)

| ControlId | Area | Check | Sev | API Surface | Audit Permissions | Remediation Permissions | Auto | Impact |
| :--- | :--- | :--- | :---: | :---: | :--- | :--- | :---: | :---: |
| `IAM-01` | Access & Identity | Subscription Owner count (principal-type breakdown + break-glass exclusions) | High | `ARM` | Subscription Reader | Owner / UAA (Manual) | No | HighImpact |
| `IAM-02` | Access & Identity | No custom RBAC roles with wildcard / near-wildcard actions (`*`, `*/*`, `*/write`, `Microsoft.Authorization/*`) | High | `ARM` | Subscription Reader | Owner / UAA (Manual) | No | HighImpact |
| `IAM-03` | Access & Identity | No Guest (`#EXT#`) accounts with Owner/Contributor (direct, transitive group, or PIM eligible) | High | `ARM+Graph` | Subscription Reader + Entra Directory.Read.All (opt) | Owner / UAA (Manual) | No | HighImpact |
| `IAM-04` | Access & Identity | Key Vault uses Azure RBAC permission model | Med | `ARG` | Subscription Reader | KV Contributor + UAA (Manual) | No | HighImpact |
| `IAM-05` | Access & Identity | Privileged RBAC roles activated via PIM (no standing permanent human access) | High | `ARM` | Subscription Reader (PIM schedule read) | Owner / UAA + Entra P2 (Manual) | No | HighImpact |
| `IAM-06` | Access & Identity | MFA registered for privileged users & enforcement enabled (CA / Security Defaults; excludes break-glass) | High | `ARM+Graph` | Subscription Reader + Entra Reports & Security Reader | CA / Auth Admin (Manual) | No | HighImpact |
| `IAM-07` | Access & Identity | No Classic Administrators (`ServiceAdministrator` / `CoAdministrator`) present | High | `ARM` | Subscription Reader | Service Admin / Owner (Manual) | No | HighImpact |
| `CMP-01` | Compute | Virtual Machines have no directly attached Public IP | High | `ARG` | Subscription Reader | Network Contributor (Manual) | No | HighImpact |
| `CMP-02` | Compute | Managed Disks disable public network access (`DenyAll` / `AllowPrivate`) | Med | `ARG` | Subscription Reader | Contributor (`disks/write`) | Yes | Safe |
| `CMP-03` | Compute | Virtual Machines have Managed Identity enabled | Med | `ARG` | Subscription Reader | Contributor (`virtualMachines/write`) | Yes | Safe |
| `CMP-04` | Compute | App Services & Function Apps enforce HTTPS Only | High | `ARG` | Subscription Reader | Contributor (`sites/write`) | Yes | Safe |
| `CMP-05` | Compute | App Services enforce Min TLS 1.2 & FTPS-only/Disabled | High | `ARG+ARM` | Subscription Reader | Contributor (`sites/config/write`) | Yes | Safe |
| `CMP-06` | Compute | Managed Disks encrypted at rest (`Any` or strict `CMKOrADE` via `baseline.json`) | High | `ARG` | Subscription Reader | Contributor + KV Crypto (Manual) | No | Moderate |
| `CMP-07` | Compute | Virtual Machines have Encryption at Host enabled | Med | `ARG` | Subscription Reader | VM Contributor (Manual) | No | HighImpact |
| `CMP-08` | Compute | Container Registries disable local admin user & restrict public network access | High | `ARG` | Subscription Reader | Contributor (`registries/write` for admin user) | Yes* | Moderate |
| `NET-01` | Infra & Networking | NSGs block inbound Internet/`*` access to management & DB ports | High | `ARG` | Subscription Reader | Network Contributor (Manual) | No | HighImpact |
| `NET-02` | Infra & Networking | Non-exempt Subnets have an NSG attached | Med | `ARG` | Subscription Reader | Network Contributor (Manual) | No | HighImpact |
| `NET-03` | Infra & Networking | Storage Accounts enforce HTTPS Only & Min TLS 1.2 | High | `ARG` | Subscription Reader | Contributor (`storageAccounts/write`) | Yes | Safe |
| `NET-04` | Infra & Networking | Storage Accounts disable anonymous public blob access | High | `ARG` | Subscription Reader | Contributor (`storageAccounts/write`) | Yes | Safe |
| `NET-05` | Infra & Networking | Storage Accounts restrict public network access (`Disabled` or `defaultAction=Deny`) | Med | `ARG` | Subscription Reader | Storage Contributor (Manual) | No | HighImpact |
| `NET-06` | Infra & Networking | Azure SQL Servers enforce Min TLS 1.2 & block open firewall rules | High | `ARG+ARM` | Subscription Reader | SQL Security Manager (Manual) | No | HighImpact |
| `NET-07` | Infra & Networking | Storage Accounts disable Shared Key authorization (`allowSharedKeyAccess=false`) | High | `ARG` | Subscription Reader | Contributor (`storageAccounts/write`) | Yes | **HighImpact** |
| `NET-08` | Infra & Networking | Non-VM-NIC Public IP inventory (flags Basic SKU, orphaned, or unapproved attachment types) | Med | `ARG` | Subscription Reader | Network Contributor (Manual) | No | Moderate |
| `LOG-01` | Logging & Auditing | Subscription Activity Log exported via Diagnostic Setting | High | `ARM` | Subscription Reader | Monitoring Contributor | Yes | Safe |
| `LOG-02` | Logging & Auditing | Key Vault `AuditEvent` diagnostic logging enabled | High | `ARG+ARM` | Subscription Reader | Monitoring Contributor | Yes | Safe |
| `LOG-03` | Logging & Auditing | Virtual Networks have active VNet Flow Logs enabled | Med | `ARG` | Subscription Reader | Network + Storage Contributor | Yes | Moderate |
| `LOG-04` | Logging & Auditing | Log Analytics Workspace retention meets minimum days (default 90) | Med | `ARG` | Subscription Reader | Log Analytics Contributor | Yes | Moderate |
| `LOG-05` | Logging & Auditing | Activity Log Alert Rules configured for critical operations | Med | `ARM` | Subscription Reader | Monitoring Contributor (Manual) | No | Safe |
| `RES-01` | Resilience & Recovery | Key Vault Purge Protection enabled | High | `ARG` | Subscription Reader | Key Vault Contributor | Yes | **Irreversible** |
| `RES-02` | Resilience & Recovery | Storage Account Blob Soft Delete enabled (default >= 7 days) | Med | `ARG+ARM` | Subscription Reader | Storage Account Contributor | Yes | Safe |
| `RES-03` | Resilience & Recovery | Storage Account uses zone or geo-redundant replication | Med | `ARG` | Subscription Reader | Storage Contributor (Manual) | No | Moderate |
| `RES-04` | Resilience & Recovery | Virtual Machines protected by Azure Backup | High | `ARG` | Subscription Reader | Backup Contributor (Manual) | No | Moderate |
| `RES-05` | Resilience & Recovery | `CanNotDelete` lock applied to critical resources (supports RG/Sub inheritance) | Med | `ARG+ARM` | Subscription Reader | Owner / User Access Admin | Yes | Moderate |
| `RES-06` | Resilience & Recovery | Key Vault Soft Delete enabled & Network ACLs restrict public access | High | `ARG` | Subscription Reader | KV Contributor (Manual) | No | HighImpact |
| `RES-07` | Resilience & Recovery | Recovery Services Vault redundancy, Soft Delete, and Immutability | Med | `ARG+ARM` | Subscription Reader | Backup Contributor (Manual) | No | Moderate |
| `AKS-01` | Clusters (AKS) | AKS enforces RBAC, Managed Entra ID, and disables local accounts | High | `ARG` | Subscription Reader | AKS Admin / Contributor (Manual) | No | HighImpact |
| `AKS-02` | Clusters (AKS) | AKS API server access restricted (Private Cluster or Authorized IP Ranges) | High | `ARG` | Subscription Reader | Contributor (Manual) | No | HighImpact |
| `AKS-03` | Clusters (AKS) | AKS clusters have a Network Policy configured | Med | `ARG` | Subscription Reader | Contributor (Manual) | No | HighImpact |
| `AKS-04` | Clusters (AKS) | AKS clusters use Managed Identity | Med | `ARG` | Subscription Reader | Contributor (Manual) | No | HighImpact |
| `AKS-05` | Clusters (AKS) | AKS clusters have Container Monitoring enabled | Med | `ARG` | Subscription Reader | Contributor + Monitoring Contributor | Yes | Moderate |
| `DB-01` | Databases | Azure SQL Databases have Transparent Data Encryption (TDE) enabled | High | `ARG+ARM` | Subscription Reader | SQL DB Contributor | Yes | Safe |
| `DB-02` | Databases | Azure SQL Servers have Auditing enabled | High | `ARG+ARM` | Subscription Reader | SQL Security Manager | Yes | Safe |
| `DB-03` | Databases | Azure SQL Servers enforce Microsoft Entra-only authentication | Med | `ARG` | Subscription Reader | SQL Security Manager (Manual) | No | HighImpact |
| `DB-04` | Databases | PostgreSQL & MySQL Flexible Servers enforce TLS, private access & Entra auth | High | `ARG+ARM` | Subscription Reader | Contributor (Manual) | No | HighImpact |
| `DB-05` | Databases | Cosmos DB disables local auth, enforces Min TLS 1.2 & restricts public access | High | `ARG` | Subscription Reader | Cosmos DB Operator (Manual) | No | HighImpact |
| `MDC-01` | Defender for Cloud | Defender for Cloud plan coverage status (`Standard` vs `Free`) | Med | `ARG+ARM` | Subscription / Security Reader | Security Admin / Owner | Yes | **Paid** |
| `MDC-02` | Defender for Cloud | Security contact email & alert notifications configured (Free tier) | Med | `ARM` | Subscription / Security Reader | Security Admin / Owner | Yes | Safe |

\* `CMP-08` auto-remediates `adminUserEnabled = false`; restricting `publicNetworkAccess` remains manual to avoid interrupting CI/CD runners.

---

## 5. Scoring Formulas & JSON v2.0 Schemas

- **Evaluated Denominator:** `Compliant + RemediatedVerified + RemediatedPendingVerification + WhatIf + RiskAccepted + FalsePositive + NonCompliant + ManualActionRequired + RemediationVerificationFailed + Failed`
- **Excluded from Score Denominator (reported transparently):** `NotApplicable`, `Manual` (permission-limited audit checks), `Error`, `Unreviewed`.
- **Raw Technical Score:** `(Compliant + Remediated) / Evaluated * 100`
- **Effective (Waiver-Adjusted) Score:** `(Compliant + Remediated + RiskAccepted + FalsePositive) / Evaluated * 100`

### JSON v2.0 Artifacts
- **Audit Report (`AzureSecurityAudit_*.json`):** `{ Metadata, Summary, WaiversApplied, Drift, BaselineConfig, Results[] }`
- **Waiver Register (`waivers.json`):** `{ SchemaVersion: "2.0", UpdatedUtc, Waivers: [{ SubscriptionId, ControlId, ResourceId, ResourceName, Decision, Justification, ApprovedBy, ApprovedUtc, ExpiresUtc, TicketRef }] }`
- **Rollback Snapshot (`RemediationSnapshot_*.json`):** `{ SchemaVersion: "2.0", CapturedUtc, ExecutedBy, AuditSource, Resources: { "<key>": { SubscriptionId, ControlId, ResourceId, ResourceName, Reversible, RestoreMethod, RestorePath, ApiVersion, PriorPayload, Notes } } }`
- **Checkpoint (`RemediationCheckpoint_*.json`):** `{ SchemaVersion: "2.0", SavedUtc, AuditReportPath, Reviewer, CompletedKeys[], ReviewedResults[], Snapshots, SessionOptions }`

---

## 6. Running Automated Tests & Static Analysis

```powershell
# Static analysis
Invoke-ScriptAnalyzer -Path . -Recurse -Severity Error, Warning

# Pester test suite (Pester v5/v6)
Invoke-Pester -Path .\tests -Output Detailed
```
