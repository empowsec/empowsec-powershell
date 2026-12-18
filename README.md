# EmpowSec PowerShell module

`EmpowSec` is a PowerShell module for the [EmpowSec](https://empowsec.com) Partner API and Company API. It
lets IT administrators and MSPs script what they otherwise click through in the EmpowSec app: create and
suspend client companies, manage seats, add and remove users, import users in bulk from CSV or Active
Directory, and pull training, phishing, risk score and mail-security governance data for reports and audits.

- Covers every operation of the public API description
  ([OpenAPI](https://app.empowsec.com/docs/api/openapi.yaml)): 29 Partner API and 22 Company API operations.
- Works on Windows PowerShell 5.1 and PowerShell 7 on Windows, Linux and macOS. No dependencies.
- Pipeline-friendly: IDs bind by property name, lists page automatically with `-All` or `-First`.
- Safe by default: `-WhatIf` and `-Confirm` on every change, confirmation for deletes and suspensions,
  secrets kept as `SecureString` and never logged, HTTPS only, automatic retries on rate limits.

Developed and maintained by EmpowSec Corporation. MIT licensed.

## Who is it for?

| You are | Use the | Credential |
|---|---|---|
| An MSP or reseller managing several client companies | Partner API (`/api/v1/reseller`) | Partner API key (`rsk_...`) or partner OAuth client |
| An IT team managing one organization | Company API (`/api/v1/company`) | Company API key (`csk_...`) or company OAuth client |

API access must be part of your EmpowSec plan; otherwise every call answers `403 API_NOT_INCLUDED`.

## Install

From GitHub (until the module is on the PowerShell Gallery):

```powershell
git clone https://github.com/empowsec/empowsec-powershell.git
Import-Module ./empowsec-powershell/EmpowSec/EmpowSec.psd1
```

To load it automatically, copy the `EmpowSec` folder into a folder of `$env:PSModulePath`, for example
`Documents\WindowsPowerShell\Modules\EmpowSec` (5.1) or `Documents\PowerShell\Modules\EmpowSec` (7).

Once it is published to the PowerShell Gallery:

```powershell
Install-Module EmpowSec -Scope CurrentUser
```

## Authentication

Create the credential in the EmpowSec app:

- Partner API: partner portal > API Access (API Keys / OAuth). A Partner Admin creates it.
- Company API: company settings > API. A Company Admin (or someone allowed to manage settings) creates it.

Select only the scopes your script needs (see the table below). Keys and secrets are shown once; store them in
a secret store, not in scripts.

```powershell
# API key, typed or from a secret store (Microsoft.PowerShell.SecretManagement)
Connect-EmpowSec -ApiKey (Read-Host -AsSecureString -Prompt 'EmpowSec API key')
Connect-EmpowSec -ApiKey (Get-Secret -Name EmpowSecApiKey)

# OAuth client (client credentials). The access token is renewed automatically.
Connect-EmpowSec -Api Partner -Credential (Get-Credential -Message 'Client ID / client secret')
Connect-EmpowSec -Api Company -ClientId $clientId -ClientSecret (Get-Secret -Name EmpowSecClientSecret) -Scope 'users:read', 'training:read'

# Environment variables (scheduled tasks, CI)
$env:EMPOWSEC_API_KEY = '...'   # set by your scheduler or secret store, never in the script
Connect-EmpowSec
```

The API (Partner or Company) is taken from the key prefix (`rsk_` / `csk_`). OAuth clients need `-Api` (or
`EMPOWSEC_API`). `Get-EmpowSecConnection` shows the connection without secrets; `Disconnect-EmpowSec` forgets
it.

### Scopes

**Partner API**

| Scope | Allows |
|---|---|
| `companies:read` | View companies. |
| `companies:write` | Create and update companies, suspend and unsuspend. |
| `companies:delete` | Delete companies. |
| `seats:read` | View seat allocations. |
| `seats:write` | Change seat allocations, recount seats. |
| `users:read` | View users across companies. |
| `users:write` | Create and update users; dismiss and reactivate dead-account findings. |
| `users:delete` | Remove users; remove dead accounts now. |
| `reports:read` | Usage, training, phishing, SMS and voice reports; dead-account findings. |
| `*` | Everything above. |

**Company API**

| Scope | Allows |
|---|---|
| `users:read` | Read users. |
| `users:write` | Create and update users (also bulk import). |
| `users:assign_management_roles` | With `users:write`: give custom roles with management permissions, and change or remove their holders. Not included in `*`. |
| `users:delete` | Remove users. |
| `training:read` | Training assignments, progress and the training report. |
| `phishing:read` | Phishing results, the phishing reports and risk scores. |
| `reports:read` | Aggregate reports (training, phishing, risk scores, governance report). |
| `governance:read` / `mail_security.governance:read` | Governance evidence, compliance packs, SIEM connectors, their health and deliveries, evidence exports and their download. |
| `governance:write` / `mail_security.governance:write` | Test SIEM connectors, create evidence exports. |
| `governance.siem:write` | Manage SIEM connectors: list, create, change, pause, resume, test, delete and retry failed deliveries. |
| `*` | Everything except `users:assign_management_roles`. |

The governance cmdlets also need the mail security capability on the company (403 otherwise).

## Quick start

```powershell
Import-Module EmpowSec
Connect-EmpowSec -ApiKey (Get-Secret -Name EmpowSecCompanyKey)

# Who is in the company?
Get-EmpowSecUser -All | Format-Table

# Add new hires from a CSV file (name,email,department,job_title), 100 per request
Import-EmpowSecUser -Path .\new-hires.csv -SendInvite

# Training completion per department this quarter
(Get-EmpowSecTrainingReport -StartDate 2026-10-01).by_department | Sort-Object completion_rate
```

## Examples

### MSPs (Partner API)

```powershell
Connect-EmpowSec -ApiKey (Get-Secret -Name EmpowSecPartnerKey)

# Onboard a client company and its first admin
$company = New-EmpowSecCompany -Name 'Example Manufacturing' -ContactEmail it-admin@example.com -SeatLimitType hard -SeatLimit 50
New-EmpowSecCompanyUser -CompanyId $company.id -Name 'Jane Example' -Email jane@example.com `
    -Role 'Company Admin' -Password (Read-Host -AsSecureString -Prompt 'Initial password')

# Seat use per company for PSA billing
Get-EmpowSecCompany -All | Get-EmpowSecCompanySeat |
    Select-Object company_name, seats_used, seat_limit, utilization_percent |
    Export-Csv .\seats-2026-12.csv -NoTypeInformation

# Companies over their limit, and a recount
Get-EmpowSecCompany -All | Get-EmpowSecCompanySeat | Where-Object is_over_limit
Get-EmpowSecCompany -Id 101 | Sync-EmpowSecCompanySeat

# Company Admins of every client
Get-EmpowSecCompany -All | Get-EmpowSecCompanyUser -Role 'Company Admin' -All | Select-Object CompanyId, name, email

# Dead accounts: review, then dismiss false positives or remove
Get-EmpowSecDeadAccount -All | Format-Table
Deny-EmpowSecDeadAccount -Id 42                      # a shared mailbox, not dead
Get-EmpowSecDeadAccount -Status inactive -All | Where-Object { $_.available_actions.remove_now } | Remove-EmpowSecDeadAccount -WhatIf

# Suspend and resume (asks for confirmation)
Suspend-EmpowSecCompany -Id 101 -Reason 'Contract on hold until the renewal is signed.'
Resume-EmpowSecCompany -Id 101
```

### IT teams (Company API)

```powershell
Connect-EmpowSec -ApiKey (Get-Secret -Name EmpowSecCompanyKey)

# Sync enabled Active Directory accounts of an OU (preview first)
Get-ADUser -Filter 'Enabled -eq $true' -SearchBase 'OU=Staff,DC=example,DC=com' -Properties mail, title, department |
    ForEach-Object { @{ name = $_.Name; email = $_.mail; job_title = $_.title; department = $_.department } } |
    Import-EmpowSecUser -WhatIf

# Leavers: deactivate, or remove
Get-EmpowSecUser -Search 'john.roe@example.com' | Set-EmpowSecUser -Active $false
Remove-EmpowSecUser -Id 43 -Confirm:$false

# Users with overdue training
Get-EmpowSecUser -Active $true -All | Get-EmpowSecUserTraining | Where-Object { $_.summary.overdue -gt 0 }

# Risk scores
Get-EmpowSecRiskScore | Select-Object -ExpandProperty summary
(Get-EmpowSecRiskScore).top_risk_users | Format-Table name, department, risk_score

# Phishing simulations by channel
Get-EmpowSecPhishingReport -Channel Email -StartDate 2026-01-01
Get-EmpowSecPhishingReport -Channel Sms
Get-EmpowSecPhishingReport -Channel Voice

# Audit and cyber insurance evidence
Get-EmpowSecGovernanceReport -Mode cyber_insurance
Get-EmpowSecGovernanceEvidence -From 2026-11-01 -To 2026-12-01 -Limit 250 | Export-Csv .\evidence-november.csv -NoTypeInformation
Get-EmpowSecCompliancePack | Where-Object enabled
New-EmpowSecEvidenceExport -From 2026-10-01 -To 2026-12-31   # a date alone for -To includes that whole day
Get-EmpowSecEvidenceExport | Where-Object status -eq 'ready' | Save-EmpowSecEvidenceExport -Path .\audit

# SIEM connectors (scope governance.siem:write)
$token = Read-Host -AsSecureString -Prompt 'Splunk HEC token'
New-EmpowSecSiemConnector -Name 'Splunk production' -Type splunk_hec `
    -EndpointUrl 'https://splunk.example.com:8088/services/collector/event' -Token $token -Severity warning, critical
Get-EmpowSecSiemConnector | Test-EmpowSecSiemConnector | Format-Table ConnectorId, Passed, error_code, error

# Pause the feed during SIEM maintenance, then resume (waiting events are kept and sent on resume)
Get-EmpowSecSiemConnector | Where-Object type -eq 'splunk_hec' | Suspend-EmpowSecSiemConnector -Force
Get-EmpowSecSiemConnector | Where-Object status -eq 'paused' | Resume-EmpowSecSiemConnector

# Monitoring and recovery of failed deliveries
Get-EmpowSecSiemConnector | Where-Object { $_.status -eq 'failing' -or $_.failed_count -gt 0 }
Get-EmpowSecSiemDelivery -ConnectorId 7 -Status dead_letter | Format-Table id, event_type, response_status, last_error
Restart-EmpowSecSiemDelivery -ConnectorId 7
```

Secrets of SIEM connectors (`-Token`, `-AuthorizationHeader`, `-SigningSecret`) are `SecureString` values and are
never returned by the API. The saved address is never shown in full either (`endpoint_url` is
`scheme://host[:port]/...`), so `Set-EmpowSecSiemConnector -EndpointUrl` takes the full new address together
with the saved `-Token` or `-AuthorizationHeader` again; without it the cmdlet stops with `CredentialRequired`.

`Save-EmpowSecEvidenceExport` writes the file exactly as received and only after its SHA-256 matches the
`X-EmpowSec-Checksum-SHA256` header (the export's `checksum_sha256`); it does not overwrite a file without
`-Force`.

`Get-Help <cmdlet> -Full` shows the parameters and more examples of every cmdlet.

## Cmdlets and API operations

Every cmdlet calls one operation of the [OpenAPI description](https://app.empowsec.com/docs/api/openapi.yaml)
(a copy is in [`spec/`](spec)). The test suite checks this table against the spec.

**Connection**

| Cmdlet | What it does |
|---|---|
| Connect-EmpowSec | Connects with an API key or OAuth client (calls the token endpoint below for OAuth). |
| Disconnect-EmpowSec | Forgets the credential. |
| Get-EmpowSecConnection | Shows the connection, granted scopes and rate limit state. |

**Partner API**

| Cmdlet | Method and path | Scope |
|---|---|---|
| Connect-EmpowSec (OAuth client) | `POST /api/v1/reseller/oauth/token` | (none) |
| Get-EmpowSecCompany | `GET /api/v1/reseller/companies` | `companies:read` |
| New-EmpowSecCompany | `POST /api/v1/reseller/companies` | `companies:write` |
| Get-EmpowSecCompany -Id | `GET /api/v1/reseller/companies/{company}` | `companies:read` |
| Set-EmpowSecCompany -Method Put | `PUT /api/v1/reseller/companies/{company}` | `companies:write` |
| Set-EmpowSecCompany | `PATCH /api/v1/reseller/companies/{company}` | `companies:write` |
| Remove-EmpowSecCompany | `DELETE /api/v1/reseller/companies/{company}` | `companies:delete` |
| Suspend-EmpowSecCompany | `POST /api/v1/reseller/companies/{company}/suspend` | `companies:write` |
| Resume-EmpowSecCompany | `POST /api/v1/reseller/companies/{company}/unsuspend` | `companies:write` |
| Get-EmpowSecSeatSummary | `GET /api/v1/reseller/seats/summary` | `seats:read` |
| Get-EmpowSecCompanySeat | `GET /api/v1/reseller/companies/{company}/seats` | `seats:read` |
| Set-EmpowSecCompanySeat | `PATCH /api/v1/reseller/companies/{company}/seats` | `seats:write` |
| Sync-EmpowSecCompanySeat | `POST /api/v1/reseller/companies/{company}/seats/sync` | `seats:write` |
| Get-EmpowSecCompanyUser | `GET /api/v1/reseller/companies/{company}/users` | `users:read` |
| New-EmpowSecCompanyUser | `POST /api/v1/reseller/companies/{company}/users` | `users:write` |
| Get-EmpowSecCompanyUser -Id | `GET /api/v1/reseller/companies/{company}/users/{user}` | `users:read` |
| Set-EmpowSecCompanyUser -Method Put | `PUT /api/v1/reseller/companies/{company}/users/{user}` | `users:write` |
| Set-EmpowSecCompanyUser | `PATCH /api/v1/reseller/companies/{company}/users/{user}` | `users:write` |
| Remove-EmpowSecCompanyUser | `DELETE /api/v1/reseller/companies/{company}/users/{user}` | `users:delete` |
| Get-EmpowSecUsageReport | `GET /api/v1/reseller/reports/usage` | `reports:read` |
| Get-EmpowSecTrainingReport | `GET /api/v1/reseller/reports/training` | `reports:read` |
| Get-EmpowSecPhishingReport | `GET /api/v1/reseller/reports/phishing` | `reports:read` |
| Get-EmpowSecPhishingReport -Channel Sms | `GET /api/v1/reseller/reports/phishing-sms` | `reports:read` |
| Get-EmpowSecPhishingReport -Channel Voice | `GET /api/v1/reseller/reports/phishing-voice` | `reports:read` |
| Get-EmpowSecDeadAccount | `GET /api/v1/reseller/dead-accounts` | `reports:read` |
| Get-EmpowSecDeadAccount -Id | `GET /api/v1/reseller/dead-accounts/{lifecycle}` | `reports:read` |
| Deny-EmpowSecDeadAccount | `POST /api/v1/reseller/dead-accounts/{lifecycle}/dismiss` | `users:write` |
| Restore-EmpowSecDeadAccount | `POST /api/v1/reseller/dead-accounts/{lifecycle}/reactivate` | `users:write` |
| Remove-EmpowSecDeadAccount | `DELETE /api/v1/reseller/dead-accounts/{lifecycle}/remove-now` | `users:delete` |

**Company API**

| Cmdlet | Method and path | Scope |
|---|---|---|
| Connect-EmpowSec (OAuth client) | `POST /api/v1/company/oauth/token` | (none) |
| Get-EmpowSecUser | `GET /api/v1/company/users` | `users:read` |
| New-EmpowSecUser | `POST /api/v1/company/users` | `users:write` |
| Import-EmpowSecUser | `POST /api/v1/company/users/bulk` | `users:write` |
| Get-EmpowSecUser -Id | `GET /api/v1/company/users/{user}` | `users:read` |
| Set-EmpowSecUser | `PUT /api/v1/company/users/{user}` | `users:write` |
| Remove-EmpowSecUser | `DELETE /api/v1/company/users/{user}` | `users:delete` |
| Get-EmpowSecUserTraining | `GET /api/v1/company/users/{user}/training` | `users:read` or `training:read` |
| Get-EmpowSecTrainingReport | `GET /api/v1/company/reports/training` | `reports:read` or `training:read` |
| Get-EmpowSecUserPhishingResult | `GET /api/v1/company/users/{user}/phishing` | `users:read` or `phishing:read` |
| Get-EmpowSecPhishingReport | `GET /api/v1/company/reports/phishing` | `reports:read` or `phishing:read` |
| Get-EmpowSecPhishingReport -Channel Sms | `GET /api/v1/company/reports/phishing-sms` | `reports:read` or `phishing:read` |
| Get-EmpowSecPhishingReport -Channel Voice | `GET /api/v1/company/reports/phishing-voice` | `reports:read` or `phishing:read` |
| Get-EmpowSecRiskScore | `GET /api/v1/company/reports/risk-scores` | `reports:read` or `phishing:read` |
| Get-EmpowSecGovernanceReport | `GET /api/v1/company/reports/governance` | `reports:read` or `mail_security.governance:read` |
| Get-EmpowSecGovernanceEvidence | `GET /api/v1/company/governance/evidence` | `governance:read` or `mail_security.governance:read` |
| Get-EmpowSecCompliancePack | `GET /api/v1/company/governance/compliance-packs` | `governance:read` or `mail_security.governance:read` |
| Get-EmpowSecComplianceControlEvidence | `GET /api/v1/company/governance/compliance-controls/{control}/evidence` | `governance:read` or `mail_security.governance:read` |
| Get-EmpowSecSiemConnector | `GET /api/v1/company/governance/siem-connectors` | `governance.siem:write` or `governance:read` or `mail_security.governance:read` |
| New-EmpowSecSiemConnector | `POST /api/v1/company/governance/siem-connectors` | `governance.siem:write` |
| Get-EmpowSecSiemConnectorHealth | `GET /api/v1/company/governance/siem-connectors/health` | `governance:read` or `mail_security.governance:read` |
| Get-EmpowSecSiemConnector -Id | `GET /api/v1/company/governance/siem-connectors/{connector}` | `governance.siem:write` or `governance:read` or `mail_security.governance:read` |
| Set-EmpowSecSiemConnector | `PATCH /api/v1/company/governance/siem-connectors/{connector}` | `governance.siem:write` |
| Remove-EmpowSecSiemConnector | `DELETE /api/v1/company/governance/siem-connectors/{connector}` | `governance.siem:write` |
| Suspend-EmpowSecSiemConnector | `POST /api/v1/company/governance/siem-connectors/{connector}/pause` | `governance.siem:write` |
| Resume-EmpowSecSiemConnector | `POST /api/v1/company/governance/siem-connectors/{connector}/resume` | `governance.siem:write` |
| Get-EmpowSecSiemDelivery | `GET /api/v1/company/governance/siem-connectors/{connector}/deliveries` | `governance.siem:write` or `governance:read` or `mail_security.governance:read` |
| Restart-EmpowSecSiemDelivery | `POST /api/v1/company/governance/siem-connectors/{connector}/deliveries/retry` | `governance.siem:write` |
| Restart-EmpowSecSiemDelivery -DeliveryId | `POST /api/v1/company/governance/siem-connectors/{connector}/deliveries/{delivery}/retry` | `governance.siem:write` |
| Test-EmpowSecSiemConnector | `POST /api/v1/company/governance/siem-connectors/{connector}/test` | `governance.siem:write` or `governance:write` or `mail_security.governance:write` |
| Get-EmpowSecEvidenceExport | `GET /api/v1/company/governance/evidence-exports` | `governance:read` or `mail_security.governance:read` |
| New-EmpowSecEvidenceExport | `POST /api/v1/company/governance/evidence-exports` | `governance:write` or `mail_security.governance:write` |
| Save-EmpowSecEvidenceExport | `GET /api/v1/company/governance/evidence-exports/{export}/download` | `governance:read` or `mail_security.governance:read` |

`Get-EmpowSecTrainingReport` and `Get-EmpowSecPhishingReport` use the API of the current connection. The
aliases `Get-EmpowSecCompanySeats`, `Set-EmpowSecCompanySeats` and `Sync-EmpowSecCompanySeats` point to the
singular cmdlets.

## Behaviour

- **Output**: typed objects (`EmpowSec.Company`, `EmpowSec.User`, `EmpowSec.CompanyUser`,
  `EmpowSec.DeadAccount`, `EmpowSec.BulkUserResult`, `EmpowSec.GovernanceEvidence`, ...) with the API's field
  names, and table views for the common ones. Top-level timestamps (fields ending in `_at`) are UTC
  `DateTime` values on every PowerShell edition. `Set-*`, `Suspend-*`, `Resume-*`, `Deny-*` and `Restore-*`
  return nothing unless `-PassThru`.
- **Pipeline**: IDs bind by property name. Companies carry a `CompanyId` property and users of client
  companies carry `CompanyId`, so `Get-EmpowSecCompany | Get-EmpowSecCompanyUser -All | Set-EmpowSecCompanyUser ...`
  works.
- **Paging**: list cmdlets return one page (`-Page`, `-PerPage`) by default; `-All` reads every page, and
  `-First`, `-Skip` and `-IncludeTotalCount` read the pages needed. The governance evidence list uses
  `-Limit` (up to 250) as the API does.
- **Changes**: every cmdlet that changes data (also `Test-EmpowSecSiemConnector`, which sends a real test
  event, and `Save-EmpowSecEvidenceExport`, which writes a file) supports `-WhatIf` and `-Confirm`.
  `Remove-*` and `Suspend-*` ask for confirmation (ConfirmImpact High); add `-Force` or `-Confirm:$false` in
  unattended scripts.
- **Dates**: `-From`/`-To` of the governance evidence and evidence exports take a date or a date and time. A
  `DateTime` without a time of day is sent as `YYYY-MM-DD`: `-From` then starts at 00:00 UTC and `-To` includes
  the whole day (UTC). Any other value is sent as an ISO 8601 UTC timestamp and used as given.
- **Errors**: API errors are written as non-terminating errors (use `-ErrorAction Stop` to stop). The error
  ID starts with the API error code (`$_.FullyQualifiedErrorId`, for example `SEAT_LIMIT_REACHED,New-EmpowSecUser`),
  and `$_.TargetObject` carries `StatusCode`, `Code`, `Message`, `Details` and the validation `Errors`.
- **Retries**: 429 and 503 are retried for every request, honouring `Retry-After`; 500, 502, 504 and network
  errors are retried for GET, PUT, PATCH and DELETE only, so a POST is never sent twice. Without
  `Retry-After` the wait grows 2, 4, 8 seconds (up to 30).
- **Logging**: `-Verbose` shows the method and URL of each request (no secrets); `-Debug` shows the request
  headers with `Authorization` redacted. The module sends no telemetry.

## Configuration

| Setting | Parameter of Connect-EmpowSec | Environment variable | Default |
|---|---|---|---|
| API key | `-ApiKey` (SecureString) | `EMPOWSEC_API_KEY` | |
| OAuth client ID | `-ClientId` or `-Credential` user name | `EMPOWSEC_CLIENT_ID` | |
| OAuth client secret | `-ClientSecret` (SecureString) or `-Credential` password | `EMPOWSEC_CLIENT_SECRET` | |
| API | `-Api Partner` or `-Api Company` | `EMPOWSEC_API` | from the key prefix |
| OAuth scopes | `-Scope` | | all scopes of the client |
| Base URL | `-BaseUri` | `EMPOWSEC_BASE_URL` | `https://app.empowsec.com` |
| Request timeout | `-TimeoutSec` | | 100 seconds |
| Retries | `-MaximumRetryCount` | | 3 |
| Longest wait before a retry | `-MaximumRetryDelaySec` | | 120 seconds |

The base URL must use HTTPS; plain HTTP is accepted only for `localhost` (local test servers). TLS
certificates are always validated.

## Troubleshooting

| Error | Meaning | What to do |
|---|---|---|
| `NotConnected` | No connection in this session. | Run `Connect-EmpowSec`. |
| `WrongApi` | A Partner API cmdlet on a Company API connection, or the other way round. | Connect with a credential of the right API. |
| `401 UNAUTHORIZED` | The key or token is wrong, revoked or expired, or belongs to the other API. | Check the credential in the app and connect again. OAuth tokens are renewed automatically once. |
| `401 invalid_client` | Wrong OAuth client ID or secret, or the client is inactive. | Check the client; regenerate the secret if needed. |
| `403 FORBIDDEN` "Missing required scope: x" | The credential lacks the scope. | Add the scope to the key or OAuth client (see `$_.ErrorDetails.RecommendedAction`). |
| `403 API_NOT_INCLUDED` | API access is not part of the plan. | Contact your EmpowSec administrator or partner. |
| `403` on governance cmdlets | The company does not have mail security, or the credential lacks the governance scope. | Governance data needs the mail security capability; managing SIEM connectors needs `governance.siem:write`. |
| `422 SIEM_CONNECTOR_LIMIT_REACHED` | The organization already has 10 SIEM connectors. | Remove one with `Remove-EmpowSecSiemConnector` first. |
| `CredentialRequired` | `Set-EmpowSecSiemConnector -EndpointUrl` without the saved credential. | Give `-Token` (Splunk, Elastic) or `-AuthorizationHeader` with the new address. |
| `409 EXPORT_NOT_READY` / `410 EXPORT_EXPIRED` / `410 EXPORT_FILE_UNAVAILABLE` | The evidence export is pending or failed, or its file is gone. | Check `Get-EmpowSecEvidenceExport`; create a new export with `New-EmpowSecEvidenceExport`. |
| `ChecksumMismatch` / `ChecksumMissing` | The downloaded file did not match `X-EmpowSec-Checksum-SHA256`; nothing was written. | Download it again; report it to support@empowsec.com if it repeats. |
| `422 ...` | The API refused the change; the code says why (for example `SEAT_LIMIT_REACHED`, `INVITATION_SENT`, `ADMIN_PROTECTED`). | See `$_.TargetObject.Details` and `$_.TargetObject.Errors`, and the [error codes](https://www.empowsec.com/docs/errors). |
| `429 TOO_MANY_REQUESTS` | More than 60 requests a minute for this credential (20 a minute on the token endpoint). | The module already waited and retried. Slow the script down, or raise `-MaximumRetryCount` / `-MaximumRetryDelaySec`. `(Get-EmpowSecConnection).RateLimitRemaining` shows what is left. |
| `Timeout` / `TransportError` | No answer or no connection. | Check the network or proxy; raise `-TimeoutSec`. |

## Documentation

- API documentation: https://app.empowsec.com/docs
- OpenAPI description: https://app.empowsec.com/docs/api/openapi.yaml (also `.json`)
- Error codes: https://www.empowsec.com/docs/errors

## Development

```powershell
./tools/Invoke-Tests.ps1          # Pester tests (offline) and PSScriptAnalyzer when installed
./tools/Update-Spec.ps1           # refresh spec/ from https://app.empowsec.com/docs/api/openapi.yaml
./tools/Get-OperationTable.ps1    # print the table above from the operation registry
```

The tests never call an EmpowSec server: the HTTP transport is replaced by a mock that answers with the
examples of `spec/empowsec-api.json`, and the transport itself is tested against a local listener on
127.0.0.1. They run on Pester 5 (CI) and on the Pester 3.4 that ships with Windows PowerShell 5.1.

To add an API operation: add it to `EmpowSec/Private/Operations.ps1`, write the cmdlet in `EmpowSec/Public`,
export it in `EmpowSec.psd1` and `EmpowSec.psm1`, add its invocation to `tests/Parity.Tests.ps1` and its row
to the table above. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Publishing to the PowerShell Gallery (maintainers)

The module is not on the PowerShell Gallery yet. To publish a release:

1. The EmpowSec Corporation owner account creates a PowerShell Gallery account (https://www.powershellgallery.com)
   and an API key scoped to push the `EmpowSec` package. Store it as the repository secret `PSGALLERY_API_KEY`
   (or keep it in a secret store for a manual release); never commit it.
2. Update `ModuleVersion` in `EmpowSec/EmpowSec.psd1` and `CHANGELOG.md`, run `./tools/Invoke-Tests.ps1`
   on Windows PowerShell 5.1 and PowerShell 7, and tag the release (`v0.1.0`).
3. Publish from a clean checkout:

   ```powershell
   Test-ModuleManifest ./EmpowSec/EmpowSec.psd1
   Publish-Module -Path ./EmpowSec -NuGetApiKey (Get-Secret -Name PSGalleryApiKey -AsPlainText) -Repository PSGallery
   ```

4. Check the package page and `Install-Module EmpowSec` from a clean session, then update the install section
   above.

## Security

Report vulnerabilities to support@empowsec.com; see [SECURITY.md](SECURITY.md). Do not open public issues for
them.

## License

MIT. Copyright (c) 2026 EmpowSec Corporation. See [LICENSE](LICENSE). Use of the EmpowSec API itself is
governed by the [EmpowSec Terms of Service](https://www.empowsec.com/en/terms).
