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
