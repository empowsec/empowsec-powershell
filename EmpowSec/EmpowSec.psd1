@{
    RootModule           = 'EmpowSec.psm1'
    ModuleVersion        = '0.1.1'
    CompatiblePSEditions = @('Desktop', 'Core')
    GUID                 = '7482d883-19f5-4b5f-89dc-ee12d40e081d'
    Author               = 'empowsec Corporation'
    CompanyName          = 'empowsec Corporation'
    Copyright            = '(c) 2026 empowsec Corporation. MIT License.'
    Description          = 'Cmdlets for the empowsec Partner API and Company API: manage client companies, seats and users, import users in bulk, pull training, phishing, risk score and mail-security governance reports, manage SIEM connectors and download evidence exports. For IT administrators and MSPs. Works on Windows PowerShell 5.1 and PowerShell 7 on Windows, Linux and macOS.'
    PowerShellVersion    = '5.1'
    FormatsToProcess     = @('EmpowSec.Format.ps1xml')
    FunctionsToExport    = @(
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
    )
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @(
        'Get-EmpowSecCompanySeats'
        'Set-EmpowSecCompanySeats'
        'Sync-EmpowSecCompanySeats'
    )
    PrivateData          = @{
        PSData = @{
            Tags         = @('EmpowSec', 'SecurityAwareness', 'Phishing', 'PhishingSimulation', 'SecurityTraining', 'MSP', 'Partner', 'API', 'Compliance', 'Governance', 'MailSecurity', 'SIEM', 'Windows', 'Linux', 'MacOS', 'PSEdition_Desktop', 'PSEdition_Core')
            LicenseUri   = 'https://github.com/empowsec/empowsec-powershell/blob/main/LICENSE'
            ProjectUri   = 'https://github.com/empowsec/empowsec-powershell'
            IconUri      = 'https://avatars.githubusercontent.com/u/267045020?v=4'
            ReleaseNotes = 'https://github.com/empowsec/empowsec-powershell/blob/main/CHANGELOG.md'
        }
    }
}
