<#
.SYNOPSIS
    Refreshes spec/ from the public empowsec OpenAPI description.

.DESCRIPTION
    Downloads https://app.empowsec.com/docs/api/openapi.yaml and openapi.json (or another base URL) into
    spec/empowsec-api.yaml and spec/empowsec-api.json with LF line endings. Run the tests afterwards: the
    parity test shows operations that are new, changed or gone.

.PARAMETER BaseUri
    Where the description is published. Default https://app.empowsec.com.

.EXAMPLE
    ./tools/Update-Spec.ps1
    ./tools/Invoke-Tests.ps1
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string] $BaseUri = 'https://app.empowsec.com'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$specFolder = Join-Path $root 'spec'
$utf8 = New-Object System.Text.UTF8Encoding $false

if ($PSVersionTable.PSVersion.Major -lt 6) {
    [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
}

foreach ($extension in 'yaml', 'json') {
    $source = '{0}/docs/api/openapi.{1}' -f $BaseUri.TrimEnd('/'), $extension
    $target = Join-Path $specFolder ('empowsec-api.{0}' -f $extension)
    if (-not $PSCmdlet.ShouldProcess($target, "Download $source")) { continue }

    $response = Invoke-WebRequest -Uri $source -UseBasicParsing -TimeoutSec 60
    # Decode as UTF-8 whatever the server declares, and store with LF line endings.
    $text = $utf8.GetString($response.RawContentStream.ToArray())
    # Fail before writing anything that is not the description.
    if ($extension -eq 'json') { $null = ConvertFrom-Json -InputObject $text }
    elseif ($text -notmatch '(?m)^openapi:') { throw "$source is not an OpenAPI YAML document." }
    $text = $text -replace "`r`n", "`n"
    if (-not $text.EndsWith("`n")) { $text += "`n" }
    [System.IO.File]::WriteAllText($target, $text, $utf8)
    Write-Output "Updated $target"
}
