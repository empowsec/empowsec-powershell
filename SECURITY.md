# Security policy

## Reporting a vulnerability

Please report security vulnerabilities in this module, or in the empowsec API it calls, by e-mail to
**support@empowsec.com**. Do not open public GitHub or GitLab issues, pull requests or discussions for them.

Include what you found, how to reproduce it, the module version (`(Get-Module EmpowSec).Version`) and the
PowerShell version (`$PSVersionTable`). Never send real API keys, OAuth secrets or customer data; redact them
from logs and screenshots.

empowsec Corporation confirms receipt, investigates, and coordinates the fix and its disclosure with you.

## Supported versions

Security fixes are made for the latest released version.

## Handling credentials

- Pass API keys and OAuth secrets as `SecureString` (`Read-Host -AsSecureString`, `Get-Secret`) or through the
  environment variables `EMPOWSEC_API_KEY`, `EMPOWSEC_CLIENT_ID` and `EMPOWSEC_CLIENT_SECRET` set by your
  scheduler or secret store. Never hard-code them in scripts.
- The module keeps secrets in memory only, never writes them to output, verbose or debug streams, and sends
  them over HTTPS only (plain HTTP is accepted for localhost test servers). TLS certificates are always
  validated. The module sends no telemetry.
- Give each credential only the scopes it needs, and revoke it in the empowsec app when it is no longer used
  or may have leaked.
