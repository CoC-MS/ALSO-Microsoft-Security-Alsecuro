# ALSecuro patches to the vendored Azure Security Baseline Toolkit

Re-apply these after updating the toolkit from its own repository. Each one is marked `ALSECURO PATCH` in the code.

## lib/RestAuth.ps1 - token renewal for long runs (ALSecuro 1.1.45)
ALSecuro hands the toolkit one access token (`-AuthMethod AccessToken`). A token lasts about 60-90 minutes, so a long audit or
remediation ended with HTTP 401 errors.

- New function `Get-AzSecRenewedToken`: reads `{ arm, graph }` from the file named in the environment variable
  `ALSECURO_TOKEN_RENEW_FILE` (plain JSON, or DPAPI text on Windows).
- `Request-AzSecToken`, branch `AccessToken`: uses the token from that file when there is one. The toolkit already asks for a
  token again 5 minutes before the current one ends, so no other change is needed for the normal case.
- `Invoke-ArmHttp`: with the environment variable set, an HTTP 401 is retried once (it was never retried for `AccessToken`).

Without the environment variable the toolkit behaves exactly as before. ALSecuro keeps the file fresh while a run is alive
(`Update-AsoAzRenewFiles`, `Invoke-AsoTick`) and removes it afterwards. The file never contains a refresh token.

`dist/Invoke-AzureSecurityAudit.Standalone.ps1` is not started by ALSecuro and is left unpatched.

## lib/DefenderInsights.ps1 - MDC metadata categories, statuses & sub-assessments (Vulnerabilities / Secrets)
Uses the existing read-only Azure Resource Graph ARM token (no new permissions required):

- Section 3 (`microsoft.security/assessments`): also projects `properties.metadata.categories`, `description`, and `remediationDescription`, and retains `Status` (`Unhealthy`, `Healthy`, `NotApplicable`) so the Azure dashboard can map recommendations accurately and offer portal-style Status filtering.
- Section 3b (`microsoft.security/assessments/subassessments`): read-only query for Defender for Cloud vulnerability and secret-scanning sub-assessments (`SubAssessmentsCollected`, `SubAssessments`). Explicitly omits secret values and code snippets — only safe metadata (`SecretType`, `SecretLocation`, CVE IDs, software/product, installed/fixed version, CVSS) is projected.



## Invoke-AzureSecurityRemediation.ps1 - exact resource selection (ALSECURO PATCH)
New `-SelectedResource <string[]>` (entries `CONTROL|resourceId`). A control that has entries is limited to exactly those ResourceIds; a control without entries is unrestricted. ALSecuro validates the ids against the customer's own findings before passing them.
