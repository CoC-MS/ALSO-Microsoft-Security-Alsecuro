# Partner self-hosted Docker edition: implementation plan

**Status:** proposal only; no container edition exists yet.

## Goal and boundaries

ALSO supplies a versioned container image (for example via GitHub Container Registry), a sample Docker Compose deployment and a setup/operations guide. Each partner runs one independent ALSecuro instance on its own server or cloud, provides its own HTTPS endpoint and Entra app registration, and owns its data volume, encryption key and backups. ALSO hosts no instance and receives no partner or customer data. Image distribution must not introduce telemetry or an ALSO-operated runtime dependency.

Docker is a second run mode of the same code, not a replacement for the existing Windows desktop mode. Preserve the desktop's loopback-only security, startup, sign-ins and existing data behavior. The first supported hosted deployment should be a single Linux container instance per partner, behind a partner-operated HTTPS reverse proxy; high availability, multi-replica shared storage and ALSO-managed hosting are out of scope initially.

## Proposed architecture

```mermaid
flowchart LR
    T[Partner technicians] -->|HTTPS| P[Partner reverse proxy]
    P -->|Private network| A[ALSecuro container]
    A --> E[Microsoft Entra and APIs]
    A --> V[Partner data volume]
    K[Partner secret store] --> A
    V --> B[Partner backups]
    R[ALSO image registry] -->|Versioned image| A
```

The browser authenticates each technician with the partner's Entra tenant; ALSecuro keeps a server-side session and checks permissions on every request. Customer and GDAP Microsoft authorizations are a separate flow and must be bound to the initiating technician and intended customer. Microsoft APIs and partner-selected notification destinations remain external data recipients; the promise is that ALSO receives no runtime data, not that the instance has no network access.

## Current code and implications

| Area | Verified starting point | Hosted-mode work |
| --- | --- | --- |
| Entry and HTTP | `Start-ALSecuro.ps1` uses a per-user named mutex; `src/Server/Server.ps1` listens on `127.0.0.1`, defaults to a random port, opens a local browser, and exchanges `?t=` for a shared cookie. It checks loopback Host/Origin and may shut down after browser inactivity. | Add an explicit headless mode, fixed configurable port and container-network listener; do not reuse the desktop token as hosted authentication. Keep the desktop path unchanged. Replace the idle shutdown and single-user instance discovery in hosted mode. |
| Technician identity | `Server.ps1` authorizes with one process-wide secret; `src/Core/Auth.ps1` uses shared script-level authentication state, including sign-in/cancellation state. | Introduce per-technician Entra identity, server-side sessions and authorization; isolate user, customer and sign-in state rather than merely putting a login page in front of shared privileges. |
| Customer sign-in | `Invoke-AsoBrowserSignIn` in `src/Core/Auth.ps1` opens the server machine's browser and waits on a temporary localhost listener. It already uses authorization code, PKCE and state. | Redirect the user's browser through a registered HTTPS callback on the hosted URL. Retain PKCE and bind one-time, expiring state and verifier to the initiating session, flow and tenant. Validate issuer, audience, tenant and nonce where applicable; prevent callback replay and cross-user mix-ups. |
| Credentials | `Save-AsoTokenCache` and `Restore-AsoTokenCache` persist selected read sessions with Windows DPAPI only; write sessions are not persisted. `src/Core/Notify.ps1` keeps webhook secrets only in memory on non-Windows. `src/Integrations/AzureBaseline.ps1` uses DPAPI on Windows but can write token handoff/renewal material as plaintext on non-Windows. | Design a hosted secret store using authenticated encryption and a partner-supplied key; cover every persisted credential and temporary token handoff, not just the cache. Do not retain write credentials by default. |
| Files and permissions | `Get-AsoDataDir` in `src/Core/Common.ps1` supports `ASO_DATA_DIR`; `Protect-AsoFolder` uses Windows `icacls`. | Mount a partner-owned volume and enforce Linux ownership/mode and container access controls. Inventory all writable paths, including reports, jobs, temporary files, backups and configuration overrides. |
| Desktop integration | `src/Server/Api.ps1` uses a Windows Startup shortcut via `WScript.Shell`; notifications and folder/drive selection have desktop assumptions. `src/Integrations/ChildProcess.ps1` starts interactive or background `pwsh` children, with hidden windows only on Windows. | Hide or replace desktop-only controls with explicit hosted alternatives; never expose arbitrary server filesystem browsing. Test process launching, token handoff, cancellation, output and cleanup on Linux. |
| Jobs and modules | `src/Server/Api.ps1` tracks active jobs and queues in process memory and advances work in its tick loop. `vendor/` includes Zero Trust modules; `vendor/azure` and other integrations also need assessment. | Decouple jobs from browser lifetime, define restart recovery and test actual Linux functionality per feature. Some Exchange/Purview paths use REST rather than modules: verify the real dependency path before declaring a feature unsupported. |

Existing local DPAPI files are tied to the Windows user and cannot simply be mounted in Linux. Offer a deliberate, documented export/import design only if needed; otherwise require fresh customer sign-in. Never silently copy or downgrade credentials.

## Implementation roadmap

Estimates are rough engineering person-days for one experienced developer, excluding external reviews and partner approval. Phases overlap only where their dependencies permit; actual scope depends on the Linux compatibility spike.

### 1. Headless demo and compatibility spike — 4–7 days

- Add an explicit hosted startup path with a fixed port, no browser launch or desktop mutex, graceful signal handling and no idle shutdown. Preserve the default desktop path.
- Build a minimal Linux image and sample deployment for **synthetic demo data only**, on an isolated local network. No production data or public exposure: this phase has no hosted authentication.
- Inventory runtime dependencies, writable paths and Linux support for Graph, Azure, Exchange, Purview and Zero Trust paths, including vendored module licensing and supported versions. Exercise process execution, exports and file paths; mark unsupported functions clearly.
- **Exit:** demo loads through a local proxy, continues after browser disconnect and restarts cleanly; existing Windows startup and offline tests still pass. Publish a compatibility matrix and revised estimate.

### 2. Hosted identity and customer consent — 10–16 days

- Register the partner-owned Entra application and configure an exact HTTPS public base URL and callback. Use authorization code with PKCE and a supported OIDC implementation; restrict technician access to the configured partner tenant and assigned users/groups or roles. Validate signatures, issuer, audience, expiry, tenant and nonce. Define separate client credentials or registrations if required for technician login and customer delegated access.
- Replace the hosted shared `?t=` secret with individual, expiring, revocable server-side sessions. Use `Secure`, `HttpOnly`, appropriately `SameSite` cookies, session rotation on login, CSRF defenses, logout and idle/absolute expiry. Never put access or refresh tokens in browser storage or logs.
- Route customer/GDAP sign-ins through the hosted callback, bind transactions and cancellation to the correct technician and customer, and handle consent, expiry and reauthentication. Investigate existing Microsoft public-client IDs and loopback-only redirect registrations: where a hosted callback cannot be registered, use a supported partner-owned app/flow or explicitly disable the affected feature rather than assuming it works.
- Restrict the backend to the proxy network. Configure canonical public origin and trusted proxies; accept forwarded headers only from those proxies, validate Host/Origin and reject spoofed headers. Do not weaken the desktop checks.
- **Exit:** concurrent sign-ins cannot cross sessions; unauthorized tenants, invalid tokens, CSRF, spoofed hosts, replayed callbacks and direct backend access are rejected. Feature-specific Microsoft consent flows work in a test tenant without changing production customers.

### 3. Secrets, data and operations — 8–13 days

- Use a reviewed authenticated-encryption scheme with a partner-supplied key injected via a mounted secret or supported secret manager, never baked into the image or volume. Fail closed on missing/wrong keys; define key generation, rotation, recovery and loss. Protect encryption metadata and credential scope, and encrypt or eliminate plaintext child-process token files; clean up on success, failure and restart.
- Use a non-root container and least-privilege volume permissions. Separate persistent data from ephemeral files; constrain uploads, downloads and exports to authorized paths. Document data inventory, retention, access and secure deletion.
- Provide sample Compose and a setup guide for proxy/TLS, app registration, secrets, volume, ports, resource limits, outbound Microsoft endpoints, and local backup/restore. State clearly that the partner operates all infrastructure.
- Add liveness and readiness checks without secrets or customer data; log operational failures to stdout/stderr with sensitive values redacted. Document version pinning, startup validation, backup consistency, restore drills, migrations, rollback and compatibility. Back up the key separately from encrypted data; restore both together.
- **Exit:** restart and restore into a fresh instance preserve permitted data; wrong/missing keys fail visibly, token files are not exposed, and upgrade/rollback is tested against representative data. Desktop DPAPI behavior remains intact.

### 4. Multi-technician isolation and audit — 10–18 days

- Define least-privilege roles and customer-scoped grants, with server-side authorization on every API, report/download, job and mutation. Distinguish viewer, operator and administrator capabilities; enforce Microsoft delegated permissions independently of ALSecuro permissions. Deny by default.
- Refactor shared `AsoAuthState`, sign-in wait/cancel state, cached tokens, UI state and job ownership so one technician cannot use another's credentials, cancel their sign-in or read their results without an explicit authorized sharing model. Decide how background schedules obtain authorized access without silently borrowing an individual's elevated session; require fresh approval where necessary.
- Record who viewed or changed which customer, action, result, timestamp and correlation/job ID in a partner-owned audit log. Cover sensitive reads, exports, failed access and background actions; protect integrity and restrict access without logging tokens, secrets or unnecessary customer content. Define retention and failure behavior.
- Make jobs independent of browser disconnects, expose authorized status/cancellation and persist enough state to report interruption after restart. Never blindly replay a partially applied or destructive change; require reconciliation or explicit retry.
- **Exit:** simultaneous technicians with different customer grants cannot cross-read, cross-write or reuse tokens; audit entries identify actors and outcomes, and disconnect/restart tests do not duplicate changes.

### 5. Release hardening — 5–9 days

- Test the supported feature matrix on Linux and Windows, with representative Graph, Azure, Exchange/Purview and Zero Trust scenarios; surface unsupported features instead of silent failure. Include proxy, session, permissions, storage, job recovery and backup/restore integration tests.
- Pin base image and dependencies, generate an SBOM, scan dependencies and image, sign the image and publish immutable version tags/digests with release notes and a vulnerability/update policy. Verify signatures and provenance in the partner guide.
- Conduct an independent security review and pilot with a partner before production release. Document incident response, key rotation, updates, rollback, backup restoration and support boundaries without requiring data transfer to ALSO.
- **Exit:** security findings blocking production are resolved, pilot acceptance is recorded, and a partner can install, upgrade and restore without ALSO hosting or accessing the instance.

**Indicative total:** 37–63 person-days, plus review, pilot and any substantial upstream/module replacement. Phases 1–3 are not a production release: multi-user authorization, audit and hardening are mandatory before partner use with real data.

## Risks and decisions

1. **Credential ownership:** Are customer tokens private to the technician, or may a partner explicitly share a read-only connection for scheduled work? Define revocation, technician departure, consent and audit attribution before implementation. Never share write privileges implicitly.
2. **Access model:** Which roles and customer-level assignments are required, and may guest users be admitted? Default proposal: assigned members of the partner tenant only, with explicit customer grants and separate administrative rights.
3. **Microsoft app registrations:** Confirm partner-owned registrations, consent and supported redirect URI/authentication flows for every API, particularly Exchange/Purview and GDAP. Some existing Microsoft client IDs may not accept a partner-hosted callback.
4. **Linux feature parity:** Which features must be available at first release if a vendor module or external toolkit is Windows-only? Budget for replacement or documented exclusion; do not infer support from the image building successfully.
5. **Operations and data:** Agree backup frequency, audit retention, key custody/rotation, supported OS/architectures, upgrade window and support expectations. A lost encryption key may make stored credentials unrecoverable; customer data and logs also require appropriate protection.
6. **Concurrency and recovery:** The current shared state and in-memory queues are not a multi-user boundary or durable job system. Decide conflict handling for simultaneous changes to a customer and safe reconciliation after interruptions.

## Acceptance criteria

A partner can deploy a pinned, signed image with its own HTTPS, Entra registration, secret and persistent volume; multiple authorized technicians can use only their allowed customers, with attributable audit and safe customer sign-in. Jobs survive browser disconnects and report interruptions safely after restart. The partner can back up, restore and upgrade independently; ALSO receives no runtime partner/customer data. Existing Windows desktop behavior remains functional, and unsupported Linux features are visible rather than silently degraded.
