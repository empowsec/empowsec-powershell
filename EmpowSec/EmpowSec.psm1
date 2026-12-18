# EmpowSec PowerShell module: cmdlets for the EmpowSec Partner API and Company API.
# Copyright (c) 2026 EmpowSec Corporation. MIT License.

$script:EmpowSecModuleVersion = [string] $ExecutionContext.SessionState.Module.Version
if ([string]::IsNullOrEmpty($script:EmpowSecModuleVersion) -or $script:EmpowSecModuleVersion -eq '0.0') { $script:EmpowSecModuleVersion = '0.1.0' }

# HttpClient lives in System.Net.Http, which Windows PowerShell 5.1 does not load by default.
Add-Type -AssemblyName System.Net.Http

# Windows PowerShell 5.1 on older .NET Framework builds may not offer TLS 1.2 by default. Add it without
# removing anything, and leave the operating system default (0) alone.
if ($PSVersionTable.PSVersion.Major -lt 6) {
    $protocols = [System.Net.ServicePointManager]::SecurityProtocol
    if ([int] $protocols -ne 0 -and -not ($protocols -band [System.Net.SecurityProtocolType]::Tls12)) {
        [System.Net.ServicePointManager]::SecurityProtocol = $protocols -bor [System.Net.SecurityProtocolType]::Tls12
    }
}

foreach ($folder in 'Private', 'Public') {
    $folderPath = Join-Path -Path $PSScriptRoot -ChildPath $folder
    foreach ($file in (Get-ChildItem -Path $folderPath -Filter '*.ps1' | Sort-Object -Property Name)) {
        . $file.FullName
    }
}

# The plural forms read naturally for seats; the cmdlets themselves use singular nouns.
Set-Alias -Name Get-EmpowSecCompanySeats -Value Get-EmpowSecCompanySeat
Set-Alias -Name Set-EmpowSecCompanySeats -Value Set-EmpowSecCompanySeat
Set-Alias -Name Sync-EmpowSecCompanySeats -Value Sync-EmpowSecCompanySeat

$ExecutionContext.SessionState.Module.OnRemove = {
    if ($null -ne $script:EmpowSecHttpClient) { $script:EmpowSecHttpClient.Dispose() }
    $script:EmpowSecConnection = $null
}

Export-ModuleMember -Function @(
    'Connect-EmpowSec'
    'Disconnect-EmpowSec'
    'Get-EmpowSecConnection'
    'Get-EmpowSecCompany'
    'New-EmpowSecCompany'
    'Set-EmpowSecCompany'
    'Remove-EmpowSecCompany'
    'Suspend-EmpowSecCompany'
    'Resume-EmpowSecCompany'
    'Get-EmpowSecSeatSummary'
    'Get-EmpowSecCompanySeat'
    'Set-EmpowSecCompanySeat'
    'Sync-EmpowSecCompanySeat'
    'Get-EmpowSecCompanyUser'
    'New-EmpowSecCompanyUser'
    'Set-EmpowSecCompanyUser'
    'Remove-EmpowSecCompanyUser'
    'Get-EmpowSecUsageReport'
    'Get-EmpowSecTrainingReport'
    'Get-EmpowSecPhishingReport'
    'Get-EmpowSecDeadAccount'
    'Deny-EmpowSecDeadAccount'
    'Restore-EmpowSecDeadAccount'
    'Remove-EmpowSecDeadAccount'
    'Get-EmpowSecUser'
    'New-EmpowSecUser'
    'Import-EmpowSecUser'
    'Set-EmpowSecUser'
    'Remove-EmpowSecUser'
    'Get-EmpowSecUserTraining'
    'Get-EmpowSecUserPhishingResult'
    'Get-EmpowSecRiskScore'
    'Get-EmpowSecGovernanceReport'
    'Get-EmpowSecGovernanceEvidence'
    'Get-EmpowSecCompliancePack'
    'Get-EmpowSecComplianceControlEvidence'
    'Get-EmpowSecSiemConnector'
    'Get-EmpowSecSiemConnectorHealth'
    'New-EmpowSecSiemConnector'
    'Set-EmpowSecSiemConnector'
    'Remove-EmpowSecSiemConnector'
    'Suspend-EmpowSecSiemConnector'
    'Resume-EmpowSecSiemConnector'
    'Test-EmpowSecSiemConnector'
    'Get-EmpowSecSiemDelivery'
    'Restart-EmpowSecSiemDelivery'
    'Get-EmpowSecEvidenceExport'
    'New-EmpowSecEvidenceExport'
    'Save-EmpowSecEvidenceExport'
) -Alias @(
    'Get-EmpowSecCompanySeats'
    'Set-EmpowSecCompanySeats'
    'Sync-EmpowSecCompanySeats'
)
