# Parity between the OpenAPI description (spec/empowsec-api.yaml) and the module: every operation of the
# spec is in the operation registry with the same method, path and scopes, and the cmdlet named for it
# sends exactly that request.

Describe 'Spec parity' {
    BeforeAll {
        . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
        Import-EmpowSecTestModule
        Initialize-EmpowSecMockServer
        Mock -ModuleName EmpowSec Send-EmpowSecHttpRequest { Invoke-EmpowSecMockServer -Method $Method -Uri $Uri -Headers $Headers -Body $Body }
        Mock -ModuleName EmpowSec Wait-EmpowSecRetryDelay { $global:EmpowSecMock.Delays.Add($Seconds) }

        $specOperations = @(Get-EmpowSecSpecOperationFromYaml)
        $registry = @(& (Get-Module EmpowSec) { $script:EmpowSecOperations })
        $password = New-EmpowSecTestSecureString 'Example-Passw0rd'

        # How each operation is called through its cmdlet. Example IDs come from the spec.
        $invocations = @{
            partnerIssueToken             = { Connect-EmpowSec -Api Partner -ClientId 'example-client' -ClientSecret (New-EmpowSecTestSecureString 'EXAMPLE-client-secret') -BaseUri 'https://api.example.test' }
            partnerListCompanies          = { Get-EmpowSecCompany }
            partnerCreateCompany          = { New-EmpowSecCompany -Name 'Example Corp' -ContactEmail 'it-admin@example.com' -SeatLimitType hard -SeatLimit 10 }
            partnerGetCompany             = { Get-EmpowSecCompany -Id 101 }
            partnerUpdateCompany          = { Set-EmpowSecCompany -Id 101 -SeatLimit 120 -Method Put }
            partnerPatchCompany           = { Set-EmpowSecCompany -Id 101 -SeatLimit 120 }
            partnerDeleteCompany          = { Remove-EmpowSecCompany -Id 101 -Force }
            partnerSuspendCompany         = { Suspend-EmpowSecCompany -Id 101 -Reason 'Example reason' -Force }
            partnerUnsuspendCompany       = { Resume-EmpowSecCompany -Id 101 }
            partnerGetSeatSummary         = { Get-EmpowSecSeatSummary }
            partnerGetCompanySeats        = { Get-EmpowSecCompanySeat -CompanyId 101 }
            partnerUpdateCompanySeats     = { Set-EmpowSecCompanySeat -CompanyId 101 -SeatLimit 150 -SeatLimitType hard }
            partnerSyncCompanySeats       = { Sync-EmpowSecCompanySeat -CompanyId 101 }
            partnerListUsers              = { Get-EmpowSecCompanyUser -CompanyId 101 }
            partnerCreateUser             = { New-EmpowSecCompanyUser -CompanyId 101 -Name 'Jane Example' -Email 'jane@example.com' -Password $password }
            partnerGetUser                = { Get-EmpowSecCompanyUser -CompanyId 101 -Id 5501 }
            partnerUpdateUser             = { Set-EmpowSecCompanyUser -CompanyId 101 -Id 5501 -JobTitle 'Analyst' -Method Put }
            partnerPatchUser              = { Set-EmpowSecCompanyUser -CompanyId 101 -Id 5501 -JobTitle 'Analyst' }
            partnerRemoveUser             = { Remove-EmpowSecCompanyUser -CompanyId 101 -Id 5501 -Force }
            partnerUsageReport            = { Get-EmpowSecUsageReport }
            partnerTrainingReport         = { Get-EmpowSecTrainingReport }
            partnerPhishingReport         = { Get-EmpowSecPhishingReport }
            partnerSmsReport              = { Get-EmpowSecPhishingReport -Channel Sms }
            partnerVoiceReport            = { Get-EmpowSecPhishingReport -Channel Voice }
            partnerListDeadAccounts       = { Get-EmpowSecDeadAccount }
            partnerGetDeadAccount         = { Get-EmpowSecDeadAccount -Id 42 }
            partnerDismissDeadAccount     = { Deny-EmpowSecDeadAccount -Id 42 }
            partnerReactivateDeadAccount  = { Restore-EmpowSecDeadAccount -Id 42 }
            partnerRemoveDeadAccountNow   = { Remove-EmpowSecDeadAccount -Id 42 -Force }
            companyIssueToken             = { Connect-EmpowSec -Api Company -ClientId 'example-client' -ClientSecret (New-EmpowSecTestSecureString 'EXAMPLE-client-secret') -BaseUri 'https://api.example.test' }
            companyListUsers              = { Get-EmpowSecUser }
            companyCreateUser             = { New-EmpowSecUser -Name 'Jane Example' -Email 'jane@example.com' }
            companyBulkCreateUsers        = { Import-EmpowSecUser -InputObject @(@{ name = 'Jane Example'; email = 'jane@example.com' }) }
            companyGetUser                = { Get-EmpowSecUser -Id 42 }
            companyUpdateUser             = { Set-EmpowSecUser -Id 42 -Department 'Finance' }
            companyRemoveUser             = { Remove-EmpowSecUser -Id 42 -Force }
            companyGetUserTraining        = { Get-EmpowSecUserTraining -UserId 42 }
            companyTrainingReport         = { Get-EmpowSecTrainingReport }
            companyGetUserPhishing        = { Get-EmpowSecUserPhishingResult -UserId 42 }
            companyPhishingReport         = { Get-EmpowSecPhishingReport }
            companySmsReport              = { Get-EmpowSecPhishingReport -Channel Sms }
            companyVoiceReport            = { Get-EmpowSecPhishingReport -Channel Voice }
            companyRiskScores             = { Get-EmpowSecRiskScore }
            companyGovernanceReport       = { Get-EmpowSecGovernanceReport }
            companyListGovernanceEvidence = { Get-EmpowSecGovernanceEvidence }
            companyListCompliancePacks    = { Get-EmpowSecCompliancePack }
            companyGetControlEvidence     = { Get-EmpowSecComplianceControlEvidence -ControlId 31 }
            companyListSiemConnectors     = { Get-EmpowSecSiemConnector }
            companyCreateSiemConnector    = { New-EmpowSecSiemConnector -Name 'Splunk production' -Type splunk_hec -EndpointUrl 'https://splunk.example.com:8088/services/collector/event' -Token (New-EmpowSecTestSecureString 'EXAMPLE-hec-token') }
            companySiemHealth             = { Get-EmpowSecSiemConnectorHealth }
            companyGetSiemConnector       = { Get-EmpowSecSiemConnector -Id 7 }
            companyUpdateSiemConnector    = { Set-EmpowSecSiemConnector -Id 7 -Name 'Splunk EU' }
            companyDeleteSiemConnector    = { Remove-EmpowSecSiemConnector -Id 7 -Force }
            companyPauseSiemConnector     = { Suspend-EmpowSecSiemConnector -Id 7 -Force }
            companyResumeSiemConnector    = { Resume-EmpowSecSiemConnector -Id 7 }
            companyListSiemDeliveries     = { Get-EmpowSecSiemDelivery -ConnectorId 7 }
            companyRetrySiemDeliveries    = { Restart-EmpowSecSiemDelivery -ConnectorId 7 }
            companyRetrySiemDelivery      = { Restart-EmpowSecSiemDelivery -ConnectorId 7 -DeliveryId 9001 }
            companyTestSiemConnector      = { Test-EmpowSecSiemConnector -Id 7 }
            companyListEvidenceExports    = { Get-EmpowSecEvidenceExport }
            companyCreateEvidenceExport   = { New-EmpowSecEvidenceExport }
            companyDownloadEvidenceExport = {
                $bytes = [System.Text.Encoding]::UTF8.GetBytes('test')
                Add-EmpowSecMockResponse -Bytes $bytes -Headers @{ 'X-EmpowSec-Checksum-SHA256' = '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08' }
                Save-EmpowSecEvidenceExport -Id 16 -Path (Join-Path $TestDrive 'parity-export.json') -Force -ErrorAction Stop
            }
        }
    }

    AfterAll {
        Get-Module -Name EmpowSec | Remove-Module -Force
    }

    It 'reads all operations from the YAML spec' {
        Assert-True ($specOperations.Count -ge 62) "Found $($specOperations.Count) operations."
        foreach ($operation in $specOperations) {
            Assert-NotNull $operation.OperationId "$($operation.Method) $($operation.Path) has no operationId."
        }
    }

    It 'has the same operations in the JSON copy of the spec as in the YAML spec' {
        $spec = Get-EmpowSecSpecJson
        $fromJson = foreach ($pathProperty in $spec.paths.PSObject.Properties) {
            foreach ($methodProperty in $pathProperty.Value.PSObject.Properties) {
                if (@('get', 'post', 'put', 'patch', 'delete') -contains $methodProperty.Name) {
                    '{0} {1} {2}' -f $methodProperty.Name.ToUpperInvariant(), $pathProperty.Name, $methodProperty.Value.operationId
                }
            }
        }
        $fromYaml = $specOperations | ForEach-Object { '{0} {1} {2}' -f $_.Method, $_.Path, $_.OperationId }
        Assert-Equal (@($fromYaml) | Sort-Object) (@($fromJson) | Sort-Object)
    }

    It 'has every spec operation in the registry with the same method, path and scopes' {
        $problems = New-Object System.Collections.Generic.List[string]
        foreach ($operation in $specOperations) {
            $entry = $registry | Where-Object { $_.Id -eq $operation.OperationId }
            if ($null -eq $entry) { $problems.Add("missing in registry: $($operation.OperationId)"); continue }
            if ($entry.Method -ne $operation.Method) { $problems.Add("$($operation.OperationId): method $($entry.Method) <> $($operation.Method)") }
            if ($entry.Path -ne $operation.Path) { $problems.Add("$($operation.OperationId): path $($entry.Path) <> $($operation.Path)") }
            $registryScopes = (@($entry.Scopes) | Sort-Object) -join ' '
            $specScopes = (@($operation.Scopes) | Sort-Object) -join ' '
            if ($registryScopes -ne $specScopes) { $problems.Add("$($operation.OperationId): scopes '$registryScopes' <> '$specScopes'") }
        }
        foreach ($entry in $registry) {
            if (-not ($specOperations | Where-Object { $_.OperationId -eq $entry.Id })) { $problems.Add("not in the spec: $($entry.Id)") }
        }
        Assert-Equal 0 $problems.Count ($problems -join '; ')
    }

    It 'names an exported cmdlet for every registry entry' {
        $exported = @((Get-Module EmpowSec).ExportedFunctions.Keys)
        foreach ($entry in $registry) {
            Assert-True ($exported -contains $entry.Command) "$($entry.Id): $($entry.Command) is not exported."
        }
    }

    It 'sends the spec method and path for every operation through its cmdlet' {
        $problems = New-Object System.Collections.Generic.List[string]
        foreach ($operation in $specOperations) {
            $entry = $registry | Where-Object { $_.Id -eq $operation.OperationId }
            $invocation = $invocations[$operation.OperationId]
            if ($null -eq $invocation) { $problems.Add("no test invocation for $($operation.OperationId)"); continue }

            Disconnect-EmpowSec
            Reset-EmpowSecMockServer
            $api = 'Company'
            if ($operation.OperationId -like 'partner*') { $api = 'Partner' }
            if ($operation.Path -notlike '*/oauth/token') { Connect-EmpowSecTest -Api $api }

            $failure = $null
            try { $null = & $invocation } catch { $failure = $_.Exception.Message }
            if ($null -ne $failure) { $problems.Add("$($operation.OperationId): $failure"); continue }

            $requests = @(Get-EmpowSecMockRequest)
            $matching = @($requests | Where-Object { $_.Method -eq $operation.Method -and $_.OperationId -eq $operation.OperationId })
            if ($matching.Count -ne 1) {
                $seen = ($requests | ForEach-Object { '{0} {1}' -f $_.Method, $_.Path }) -join ', '
                $problems.Add("$($operation.OperationId) via $($entry.Command): expected one $($operation.Method) $($operation.Path), saw [$seen]")
            }
        }
        Disconnect-EmpowSec
        Assert-Equal 0 $problems.Count ($problems -join '; ')
    }

    It 'documents every operation in the README mapping table' {
        $readme = [System.IO.File]::ReadAllText((Join-Path $global:EmpowSecTestRoot 'README.md'))
        foreach ($operation in $specOperations) {
            $entry = $registry | Where-Object { $_.Id -eq $operation.OperationId }
            Assert-True ($readme.Contains(('`{0} {1}`' -f $operation.Method, $operation.Path))) "README misses $($operation.Method) $($operation.Path)."
            Assert-True ($readme.Contains($entry.Command)) "README misses $($entry.Command)."
        }
    }
}
