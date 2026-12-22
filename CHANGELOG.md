# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [0.1.1] - 2026-12-22

### Changed

- Brand name written as empowsec.

## [0.1.0] - 2026-12-18

### Added

- First release of the `EmpowSec` module for Windows PowerShell 5.1 and PowerShell 7.
- `Connect-EmpowSec` with API keys (Partner and Company API) and OAuth client credentials with automatic token
  renewal; `Disconnect-EmpowSec`, `Get-EmpowSecConnection`.
- Partner API: companies (`Get-`, `New-`, `Set-`, `Remove-`, `Suspend-`, `Resume-EmpowSecCompany`), seats
  (`Get-EmpowSecSeatSummary`, `Get-`, `Set-`, `Sync-EmpowSecCompanySeat`), company users
  (`Get-`, `New-`, `Set-`, `Remove-EmpowSecCompanyUser`), usage report, dead accounts
  (`Get-`, `Deny-`, `Restore-`, `Remove-EmpowSecDeadAccount`).
- Company API: users (`Get-`, `New-`, `Set-`, `Remove-EmpowSecUser`, bulk `Import-EmpowSecUser`), user training
  and phishing results, risk scores, governance report and evidence, compliance packs and control evidence,
  evidence exports (`Get-`, `New-EmpowSecEvidenceExport`) and their download with SHA-256 check
  (`Save-EmpowSecEvidenceExport`).
- SIEM connectors of the governance evidence feed: `Get-`, `New-`, `Set-`, `Remove-`, `Suspend-`, `Resume-`,
  `Test-EmpowSecSiemConnector`, `Get-EmpowSecSiemConnectorHealth`, `Get-EmpowSecSiemDelivery` and
  `Restart-EmpowSecSiemDelivery` (retry one or all failed deliveries). Secrets are `SecureString` parameters.
- Covers all 62 operations of the EmpowSec OpenAPI description 1.4.0 (`spec/`).
- Training and phishing (e-mail, SMS, voice) reports for both APIs.
- Automatic paging (`-All`, `-First`, `-Skip`, `-IncludeTotalCount`), `-WhatIf`/`-Confirm`, typed output with
  table views, API error codes in error records, retries on 429/5xx honouring `Retry-After`.
- Offline Pester tests including a parity test against the OpenAPI description.

[0.1.1]: https://github.com/empowsec/empowsec-powershell/releases/tag/v0.1.1
[0.1.0]: https://github.com/empowsec/empowsec-powershell/releases/tag/v0.1.0
