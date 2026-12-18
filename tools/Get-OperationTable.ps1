<#
.SYNOPSIS
    Prints the cmdlet-to-operation table of the README from the module's operation registry.

.DESCRIPTION
    Maintainer tool. Run it after adding an operation and paste the output into README.md
    (section "Cmdlets and API operations"). tests/Parity.Tests.ps1 checks that the README lists every operation.

.EXAMPLE
    ./tools/Get-OperationTable.ps1 | Set-Clipboard
#>
[CmdletBinding()]
param()

$root = Split-Path -Parent $PSScriptRoot
$module = Import-Module (Join-Path $root 'EmpowSec/EmpowSec.psd1') -Force -PassThru
$operations = & $module { $script:EmpowSecOperations }

foreach ($api in 'Partner', 'Company') {
    ''
    '**{0} API**' -f $api
    ''
    '| Cmdlet | Method and path | Scope |'
    '|---|---|---|'
    foreach ($operation in ($operations | Where-Object { $_.Api -eq $api })) {
        $scopes = '(none)'
        if (@($operation.Scopes).Count -gt 0) { $scopes = (@($operation.Scopes) | ForEach-Object { '`' + $_ + '`' }) -join ' or ' }
        $command = $operation.Command
        switch ($operation.Id) {
            'partnerIssueToken' { $command = 'Connect-EmpowSec (OAuth client)' }
            'companyIssueToken' { $command = 'Connect-EmpowSec (OAuth client)' }
            'partnerUpdateCompany' { $command = 'Set-EmpowSecCompany -Method Put' }
            'partnerPatchCompany' { $command = 'Set-EmpowSecCompany' }
            'partnerGetCompany' { $command = 'Get-EmpowSecCompany -Id' }
            'partnerUpdateUser' { $command = 'Set-EmpowSecCompanyUser -Method Put' }
            'partnerGetUser' { $command = 'Get-EmpowSecCompanyUser -Id' }
            'partnerGetDeadAccount' { $command = 'Get-EmpowSecDeadAccount -Id' }
            'companyGetUser' { $command = 'Get-EmpowSecUser -Id' }
            'companyGetSiemConnector' { $command = 'Get-EmpowSecSiemConnector -Id' }
            'companyRetrySiemDelivery' { $command = 'Restart-EmpowSecSiemDelivery -DeliveryId' }
            'partnerSmsReport' { $command = 'Get-EmpowSecPhishingReport -Channel Sms' }
            'partnerVoiceReport' { $command = 'Get-EmpowSecPhishingReport -Channel Voice' }
            'companySmsReport' { $command = 'Get-EmpowSecPhishingReport -Channel Sms' }
            'companyVoiceReport' { $command = 'Get-EmpowSecPhishingReport -Channel Voice' }
        }
        '| {0} | `{1} {2}` | {3} |' -f $command, $operation.Method, $operation.Path, $scopes
    }
}
Remove-Module $module
