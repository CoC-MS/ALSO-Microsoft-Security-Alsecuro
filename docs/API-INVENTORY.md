# ALSecuro – Microsoft API inventory and review (1.1.11)

This document lists every Microsoft interface ALSecuro calls, how it authenticates, what it reads and writes, how failures are handled, and the known risks. It goes with the 1.1.11 API review. Nothing here is a promise about Microsoft behaviour that was not verified; open points are listed at the end.

## 1. Interfaces

| Integration | Interface | Auth | Reads | Writes | Retry / safety |
|---|---|---|---|---|---|
| Microsoft Graph | REST via `Invoke-AsoHttp` → `Invoke-AsoGraph`, `Invoke-AsoGraphBatch` (`src/Core/Graph.ps1`) | Auth code + PKCE per customer, or the partner (GDAP) token with the customer as authority. Read client and separate write client. | Assessments 01–18, inventory, documentation, alerts_v2, incidents, secure scores, advanced hunting | Conditional Access, Intune, tenant settings, groups/AUs (packages, clone, restore, undo) | 429/503/504 with Retry-After on all methods; status 0 and 408 retried for GET only (max 2). One token refresh on 401. `$batch` of 20; throttled items are re-sent together after one wait (max 3 rounds), the rest are fetched one by one or reported as missing data. |
| Purview / Security & Compliance | REST `https://…/adminapi/beta/{tenantId}/InvokeCommand` (`src/Integrations/PurviewRest.ps1`) | Refresh token of Microsoft's Exchange Online PowerShell public client, per customer | DLP, sensitivity labels and label policies, retention, auto-labeling, Insider Risk and Communication Compliance (list), DSPM for AI, audit config | Audit config, labels, label policy, DLP (test mode), retention policy + rule, clone, removal | Read cmdlets (`Get/Test/Search/Export/Read-*`) retry 429/5xx. Write cmdlets retry **only on 429**. On 5xx/timeout a `New-*` is checked with `Get-* -Identity <name>` before it is reported; otherwise the result says it may still have been carried out. One re-auth on 401. Token refresh is serialised per session (no refresh-token race). |
| Purview fallback | ExchangeOnlineManagement module, `Connect-IPPSSession -AccessToken` in a hidden pwsh (`src/Integrations/Purview.ps1`) | Same token | as above | as above | Used when ALSecuro holds no Purview token for the customer (no Purview sign-in yet); the module then signs in itself. Uses the installed module (no version pin); the script checks that `Connect-IPPSSession` has `-AccessToken`. Customer names are escaped with `CodeGeneration.EscapeSingleQuotedStringContent`. Removal writes each object's safety copy **before** removing it. |
| Exchange Online | Same `InvokeCommand` REST | Same token | EXO settings for assessments and clone | Clone / apply of EXO objects | As Purview. |
| Defender for Endpoint | `api.securitycenter.microsoft.com`, failover `api.security.microsoft.com` (`src/Integrations/Defender.ps1`) | Per-customer token | Indicators, machines, vulnerabilities | Indicator import (500 per call) and delete | Own retry loop; POST retried on 5xx (indicators are matched by value, so a repeat is idempotent). Counted in API diagnostics. |
| Azure (app) | ARM via `Invoke-AsoArm`; Resource Graph via `Invoke-AsoResourceGraph` (`src/Assessments/12-AzureNative.ps1`) | `arm` / `armwrite` tokens per customer | Subscriptions, role assignments, Resource Graph queries | none (writes go through the toolkit below) | Same transport as Graph. Resource Graph stops at 20,000 rows and now logs a warning and adds a "partial data" note. |
| Azure toolkit (`vendor/azure`) | Own HttpClient, `Invoke-ArmRestRaw` / `Invoke-ArgQuery` | Token file written by ALSecuro (freshly issued before every run since 1.1.11) | Azure baseline audit | Remediation (WhatIf → GET → snapshot → PATCH/PUT → GET verify), rollback | Runs in a child process. 1.1.11: 3 h timeout, process end without the done marker is reported as not completed, token expiry during a run is pointed out in the log. |

### API versions used by the app (ARM)
`2022-04-01`, `2022-10-01` (Resource Graph), `2022-12-01`, `2023-01-01`, `2023-09-01`, `2024-01-01`. The bundled toolkit also uses `2015-07-01`, `2018-02-01`, `2019-08-01`, `2020-01-01-preview`, `2020-05-01`, `2020-10-01`, `2021-05-01-preview`, `2021-11-01` (see section 4).

## 2. Graph beta dependencies

About 75 calls use the Graph **beta** endpoint. Beta can change without notice; there is no v1.0 equivalent today for most of them.

| Area | Files | Why beta |
|---|---|---|
| Intune settings catalog, ADMX (group policy definitions and uploaded files), intents (security baselines), assignment filters, scope tags, enrollment configurations | `src/Clone/Clone.ps1`, `src/Clone/CloneGraphExt.ps1`, `src/Assessments/15-IntuneConfig.ps1`, `src/Reports/Docs.ps1` | Not in v1.0 |
| Some tenant policies (authorization policy details, role management policies, authentication strength) | `src/Assessments/09-TenantSettings.ps1`, `src/Clone/*` | Properties only in beta |
| Purview label reads through Graph | `src/Integrations/PurviewRest.ps1` (one call) | Labels are beta in Graph |
| Server routes (documentation, tenant reports) | `src/Server/Api.ps1` | as above |

Recommendation: no forced migration. When Microsoft moves an area to v1.0, switch that area and keep its tests.

## 3. Known risks

- **`adminapi/beta/InvokeCommand` is not a documented public API.** It is the transport Microsoft's own ExchangeOnlineManagement v3 module uses internally. ALSecuro keeps it because removing it would break working Purview and Exchange features. The supported path (the module with `Connect-IPPSSession`) exists as fallback; switching the default is a product decision. Real 5xx behaviour of this endpoint for write cmdlets could not be verified here.
- **No delta queries.** Assessments need a full, consistent snapshot; delta only helps users and groups and needs stored state plus recovery after `410 Gone`. Recommended only when API diagnostics show user or group reads are the bottleneck.
- **`$select` not added** to `userRegistrationDetails`, `directoryAudits` and `oauth2PermissionGrants`. Microsoft's v1.0 documentation for these list operations documents `$filter` (and for directoryAudits `$top`, `$orderby`, `skiptoken`) but not `$select`, so ALSecuro does not rely on it.
- **Out of scope:** eDiscovery and records management are not implemented. Insider Risk and Communication Compliance policies are list / remove only.

## 4. Findings for the owner of `vendor/azure` (not changed in ALSecuro)

1. Old api-versions (2015-07-01 … 2021-11-01, two previews). Move each to the current GA version of its resource provider and re-test the checks.
2. Writes send no ETag / `If-Match`; a concurrent change between the GET and the PATCH/PUT is overwritten.
3. Rollback is not confirmed with a GET after the write.
4. The token is read from a file and cannot be refreshed; runs longer than the token lifetime fail part-way (ALSecuro now issues a fresh token before each run and points out expiry in the log).
5. Async-operation headers (`Azure-AsyncOperation`, `Location` with 202) are not followed, so a long-running write is reported before it finishes.
6. CMP-02 (`checks/02-Compute.ps1`): a disk counts as compliant when `networkAccessPolicy` is DenyAll/AllowPrivate **or** `publicNetworkAccess` is Disabled, while the expected value names both. Decide whether both are required.
7. `dist/*.Standalone.ps1` is a copy of the modules and can drift from them; generate it in the build.

## 5. Diagnostics

`GET /api/diagnostics/api` (Settings → API diagnostics) shows, since the app started: calls, failures, average and slowest duration, 4xx / 5xx / 429 / network errors and retries per service (graph, arm, compliance, outlook, mde, …), per customer (top 25) and the 10 slowest calls (method and path without query, ids replaced by `{id}`). Kept in memory only; no data, no tokens. Microsoft `request-id` / `client-request-id` values are added to error texts for support cases.

## 6. Verification status

| Item | How verified |
|---|---|
| Injection escaping, Purview write retry rules, confirm-after-5xx, 401 re-auth, safety copy before removal, partial clone recorded for undo, token refresh lock, job outcome partial/failed, separate stop flags, metrics without query or token, Resource Graph cap warning, GET-only network retry, batch throttling rounds | Automated, with mocked HTTP (`tests/Test-Offline.ps1`) |
| Wait-loop recovery and give-up, hidden-tab polling, API diagnostics in Settings, all pages without errors | Playwright against the demo server (fake data) |
| Real InvokeCommand behaviour on 5xx, real Azure token lifetime during long runs, real throttling patterns | **Not verified** – needs a dedicated test tenant. No tests were run against production tenants. |
