<#
.SYNOPSIS
    Runs the Pester tests (offline) and, when installed, PSScriptAnalyzer.

.DESCRIPTION
    Works with Pester 5 (used in CI) and with Pester 3.4, which ships with Windows PowerShell 5.1.
    Exits with a non-zero code when a test or an analyzer rule fails.

.PARAMETER Path
    Test files or folder. Default: the tests folder.

.PARAMETER SkipAnalyzer
    Does not run PSScriptAnalyzer.

.EXAMPLE
    ./tools/Invoke-Tests.ps1
#>
[CmdletBinding()]
param(
    [string[]] $Path,

    [switch] $SkipAnalyzer
)

$ErrorActionPreference = 'Stop'
# $PSScriptRoot is not set in param() defaults on Windows PowerShell 5.1.
$root = Split-Path -Parent $PSScriptRoot
if (-not $Path) { $Path = @(Join-Path $root 'tests') }
$failed = 0

$pester = Get-Module -ListAvailable -Name Pester | Sort-Object -Property Version -Descending | Select-Object -First 1
if ($null -eq $pester) { throw 'Pester is not installed. Install-Module Pester -MinimumVersion 5.5.0 -Scope CurrentUser' }
Import-Module $pester -Force
Write-Host ('PowerShell {0} ({1}), Pester {2}' -f $PSVersionTable.PSVersion, $PSVersionTable.PSEdition, $pester.Version)

if ($pester.Version.Major -ge 5) {
    $configuration = New-PesterConfiguration
    $configuration.Run.Path = $Path
    $configuration.Run.PassThru = $true
    $configuration.Output.Verbosity = 'Detailed'
    $configuration.TestResult.Enabled = $true
    $configuration.TestResult.OutputPath = Join-Path $root 'testResults.xml'
    $result = Invoke-Pester -Configuration $configuration
    $failed += $result.FailedCount
}
else {
    $result = Invoke-Pester -Script $Path -PassThru -OutputFile (Join-Path $root 'testResults.xml') -OutputFormat NUnitXml
    $failed += $result.FailedCount
}

if (-not $SkipAnalyzer) {
    $analyzer = Get-Module -ListAvailable -Name PSScriptAnalyzer | Sort-Object -Property Version -Descending | Select-Object -First 1
    if ($null -eq $analyzer) {
        Write-Warning 'PSScriptAnalyzer is not installed; skipping it. Install-Module PSScriptAnalyzer -Scope CurrentUser'
    }
    else {
        Import-Module $analyzer -Force
        $settings = Join-Path $root 'PSScriptAnalyzerSettings.psd1'
        $findings = @(Invoke-ScriptAnalyzer -Path (Join-Path $root 'EmpowSec') -Recurse -Settings $settings)
        if ($findings.Count -gt 0) {
            $findings | Format-Table -AutoSize -Property Severity, RuleName, ScriptName, Line, Message | Out-String -Width 200 | Write-Host
            $failed += $findings.Count
        }
        else {
            Write-Host "PSScriptAnalyzer $($analyzer.Version): no findings."
        }
    }
}

if ($failed -gt 0) {
    Write-Host "$failed failure(s)."
    exit 1
}
Write-Host 'All checks passed.'
