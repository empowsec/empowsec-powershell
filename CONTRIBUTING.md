# Contributing

Thank you for helping to improve the EmpowSec PowerShell module. Issues and pull requests are welcome.

## Before you start

- Security problems: do not open an issue; see [SECURITY.md](SECURITY.md).
- For larger changes, open an issue first to agree on the approach.
- The module covers the public EmpowSec API as described in
  [the OpenAPI description](https://app.empowsec.com/docs/api/openapi.yaml). Only operations in that
  description can be added.

## Development setup

- Windows PowerShell 5.1 and/or PowerShell 7.2 or later.
- Pester 5 (`Install-Module Pester -MinimumVersion 5.5.0 -Scope CurrentUser`) and PSScriptAnalyzer
  (`Install-Module PSScriptAnalyzer -Scope CurrentUser`). The tests also run on the Pester 3.4 that ships
  with Windows PowerShell 5.1.

```powershell
./tools/Invoke-Tests.ps1
```

The tests run offline. They never call an EmpowSec server and need no credentials: the HTTP transport is
replaced by a mock that answers with the examples in `spec/empowsec-api.json`, and the transport itself is
tested against a listener on 127.0.0.1. Please keep it that way.

## Guidelines

- Approved verbs (`Get-Verb`), singular nouns with the `EmpowSec` prefix.
- Every cmdlet that changes data supports `-WhatIf`/`-Confirm`; deletes and suspensions use
  `ConfirmImpact = 'High'` and offer `-Force`.
- Comment-based help with a synopsis, a description, every parameter and at least one example.
- Secrets only as `SecureString` or from environment variables; never log them.
- ASCII-only sources with LF line endings; examples use `example.com` addresses and names like
  "Jane Example".
- Run `./tools/Invoke-Tests.ps1` on Windows PowerShell 5.1 or PowerShell 7 before opening a pull request.

## Adding an API operation

1. Refresh the spec: `./tools/Update-Spec.ps1`.
2. Add the operation to `EmpowSec/Private/Operations.ps1` (operationId, method, path, scopes, cmdlet).
3. Write or extend the cmdlet in `EmpowSec/Public` and export it in `EmpowSec/EmpowSec.psd1` and
   `EmpowSec/EmpowSec.psm1`.
4. Add its invocation to `tests/Parity.Tests.ps1` and its row to the README table
   (`./tools/Get-OperationTable.ps1` prints it).
5. Add behaviour tests and a `CHANGELOG.md` entry.

## Licence

By contributing you agree that your contribution is published under the [MIT License](LICENSE) of this
project.
