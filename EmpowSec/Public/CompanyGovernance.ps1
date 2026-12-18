# Company API: governance reports and evidence (/api/v1/company/reports/governance, /api/v1/company/governance/*).
# All of them need the mail_security capability of the company (403 otherwise).

function Get-EmpowSecGovernanceReport {
    <#
    .SYNOPSIS
        Gets the mail-security governance report of your company (Company API).

    .DESCRIPTION
        GET /api/v1/company/reports/governance: summary, control evidence, evidence matrix, operational audit
        trail and unavailable notices, for compliance reviews, cyber insurance questionnaires and framework
        crosswalks. Needs reports:read or mail_security.governance:read and the mail_security capability.

    .PARAMETER From
        First day (YYYY-MM-DD). Default 30 days ago. The range cannot exceed 366 days.

    .PARAMETER To
        Last day (YYYY-MM-DD), on or after -From. Default today; cannot be in the future.

    .PARAMETER Mode
        all (default), generic_controls, cyber_insurance or framework_crosswalk.

    .EXAMPLE
        Get-EmpowSecGovernanceReport -Mode cyber_insurance -From 2026-01-01 -To 2026-12-01

        Gets the cyber insurance view for the year so far.

    .EXAMPLE
        (Get-EmpowSecGovernanceReport).control_evidence | Format-Table id, status, score, frameworks

        Shows the status of each control.

    .OUTPUTS
        EmpowSec.GovernanceReport
    #>
    [CmdletBinding()]
    [OutputType('EmpowSec.GovernanceReport')]
    param(
        [datetime] $From,

        [datetime] $To,

        [ValidateSet('all', 'generic_controls', 'cyber_insurance', 'framework_crosswalk')]
        [string] $Mode
    )

    $query = ConvertTo-EmpowSecRequestMap -BoundParameters $PSBoundParameters -FieldMap ([ordered]@{ From = 'from'; To = 'to'; Mode = 'mode' })
    $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'companyGovernanceReport' -Query $query
    if ($null -ne $response) { ConvertTo-EmpowSecOutput -InputObject $response.data -TypeName 'EmpowSec.GovernanceReport' }
}

function Get-EmpowSecGovernanceEvidence {
    <#
    .SYNOPSIS
        Lists governance evidence events of your company (Company API).

    .DESCRIPTION
        GET /api/v1/company/governance/evidence: evidence events, newest first, up to -Limit (1-250, default
        100). Needs governance:read or mail_security.governance:read and the mail_security capability.

        -To with a date alone means the start of that day (00:00 UTC), so events later that day are left out.
        Pass the next day, or a date and time, to include the whole day. A DateTime with a time of day is sent
        as an ISO 8601 UTC timestamp.

    .PARAMETER From
        Only events on or after this date.

    .PARAMETER To
        Only events up to this moment.

    .PARAMETER Capability
        Filter by capability, for example mail_security.

    .PARAMETER EventType
        Filter by event type, for example mail.quarantine.released.

    .PARAMETER Severity
        Filter by severity, for example info.

    .PARAMETER ActorEmailHash
        Filter by the SHA-256 hash (64 hex characters) of the actor's e-mail address.

    .PARAMETER ActorEmail
        Filter by the actor's e-mail address: the cmdlet sends its SHA-256 hash (of the trimmed, lower-case
        address), never the address itself.

    .PARAMETER ResourceType
        Filter by resource type, for example quarantine_item.

    .PARAMETER RedactionProfile
        Filter by redaction profile, for example standard.

    .PARAMETER Limit
        Number of events, 1-250 (API default 100).

    .EXAMPLE
        Get-EmpowSecGovernanceEvidence -From 2026-11-01 -To 2026-12-01 -Limit 250 | Export-Csv .\evidence-november.csv -NoTypeInformation

        Exports the evidence events of November.

    .EXAMPLE
        Get-EmpowSecGovernanceEvidence -EventType mail.quarantine.released | Format-Table occurred_at, actor_type, resource_id

        Lists quarantine releases.

    .OUTPUTS
        EmpowSec.GovernanceEvidence
    #>
    [CmdletBinding(DefaultParameterSetName = 'Hash')]
    [OutputType('EmpowSec.GovernanceEvidence')]
    param(
        [datetime] $From,

        [datetime] $To,

        [ValidateLength(1, 40)]
        [string] $Capability,

        [ValidateLength(1, 120)]
        [string] $EventType,

        [ValidateLength(1, 20)]
        [string] $Severity,

        [Parameter(ParameterSetName = 'Hash')]
        [ValidatePattern('^[0-9a-fA-F]{64}$')]
        [string] $ActorEmailHash,

        [Parameter(ParameterSetName = 'Email')]
        [ValidateNotNullOrEmpty()]
        [string] $ActorEmail,

        [ValidateLength(1, 80)]
        [string] $ResourceType,

        [ValidateLength(1, 40)]
        [string] $RedactionProfile,

        [ValidateRange(1, 250)]
        [int] $Limit
    )

    $query = ConvertTo-EmpowSecRequestMap -BoundParameters $PSBoundParameters -FieldMap ([ordered]@{
            From = 'from'; Capability = 'capability'; EventType = 'event_type'; Severity = 'severity'
            ActorEmailHash = 'actor_email_hash'; ResourceType = 'resource_type'; RedactionProfile = 'redaction_profile'; Limit = 'limit'
        })
    if ($PSBoundParameters.ContainsKey('To')) { $query['to'] = Format-EmpowSecDateTimeParameter -Value $To }
    if ($PSBoundParameters.ContainsKey('ActorEmail')) {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try {
            $bytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($ActorEmail.Trim().ToLowerInvariant()))
        }
        finally {
            $sha.Dispose()
        }
        $query['actor_email_hash'] = -join ($bytes | ForEach-Object { $_.ToString('x2') })
    }

    $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'companyListGovernanceEvidence' -Query $query
    if ($null -ne $response) {
        foreach ($evidenceEvent in @($response.data)) {
            ConvertTo-EmpowSecOutput -InputObject $evidenceEvent -TypeName 'EmpowSec.GovernanceEvidence'
        }
    }
}

function Get-EmpowSecCompliancePack {
    <#
    .SYNOPSIS
        Lists the compliance packs of your company and the status of their controls (Company API).

    .DESCRIPTION
        GET /api/v1/company/governance/compliance-packs: each pack with its controls, their status, evidence
        count and evidence mappings. Needs governance:read or mail_security.governance:read.

    .EXAMPLE
        Get-EmpowSecCompliancePack | Where-Object enabled

        Lists the enabled packs.

    .EXAMPLE
        Get-EmpowSecCompliancePack | ForEach-Object controls | Where-Object status -ne 'passed' | Format-Table control_key, title, status, last_evidence_at

        Lists the controls that need attention.

    .OUTPUTS
        EmpowSec.CompliancePack
    #>
    [CmdletBinding()]
    [OutputType('EmpowSec.CompliancePack')]
    param()

    $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'companyListCompliancePacks'
    if ($null -ne $response) {
        foreach ($pack in @($response.data)) {
            ConvertTo-EmpowSecOutput -InputObject $pack -TypeName 'EmpowSec.CompliancePack'
        }
    }
}

function Get-EmpowSecComplianceControlEvidence {
    <#
    .SYNOPSIS
        Gets the evidence of one compliance control (Company API).

    .DESCRIPTION
        GET /api/v1/company/governance/compliance-controls/{control}/evidence: the control and up to 250 linked
        evidence events, newest first. Needs governance:read or mail_security.governance:read.

    .PARAMETER ControlId
        The control ID (from Get-EmpowSecCompliancePack). Accepts pipeline input by property name (id), so
        controls can be piped in.

    .EXAMPLE
        Get-EmpowSecComplianceControlEvidence -ControlId 31

        Gets the evidence of control 31.

    .EXAMPLE
        Get-EmpowSecCompliancePack | Where-Object slug -eq 'iso-27001' | ForEach-Object controls | Get-EmpowSecComplianceControlEvidence

        Gets the evidence of every control of the ISO 27001 pack.

    .OUTPUTS
        EmpowSec.ControlEvidence
    #>
    [CmdletBinding()]
    [OutputType('EmpowSec.ControlEvidence')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipelineByPropertyName = $true)]
        [Alias('Id', 'control_id')]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $ControlId
    )

    process {
        $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'companyGetControlEvidence' -PathParameter @{ control = $ControlId }
        if ($null -ne $response) { ConvertTo-EmpowSecOutput -InputObject $response.data -TypeName 'EmpowSec.ControlEvidence' }
    }
}

function Get-EmpowSecSiemConnector {
    <#
    .SYNOPSIS
        Gets the health of the SIEM connectors of your company (Company API).

    .DESCRIPTION
        GET /api/v1/company/governance/siem-connectors/health: each connector with its type, delivery state,
        last test and delivery, and the pending, failed and dead-letter delivery counts. Needs governance:read
        or mail_security.governance:read.

    .EXAMPLE
        Get-EmpowSecSiemConnector

        Lists the SIEM connectors and their health.

    .EXAMPLE
        Get-EmpowSecSiemConnector | Where-Object { $_.failed_deliveries_count -gt 0 -or $_.dead_letter_count -gt 0 }

        Lists the connectors with failed deliveries, for a monitoring check.

    .OUTPUTS
        EmpowSec.SiemConnector
    #>
    [CmdletBinding()]
    [OutputType('EmpowSec.SiemConnector')]
    param()

    $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'companySiemHealth'
    if ($null -ne $response) {
        foreach ($connector in @($response.data)) {
            ConvertTo-EmpowSecOutput -InputObject $connector -TypeName 'EmpowSec.SiemConnector'
        }
    }
}

function Test-EmpowSecSiemConnector {
    <#
    .SYNOPSIS
        Checks the configuration of a SIEM connector (Company API).

    .DESCRIPTION
        POST /api/v1/company/governance/siem-connectors/{connector}/test. The result has status 202 (accepted)
        or 422 (configuration problem) and body (the explanation); Passed is $true for 202. Needs
        governance:write or mail_security.governance:write.

    .PARAMETER Id
        The connector ID (from Get-EmpowSecSiemConnector). Accepts pipeline input by property name.

    .EXAMPLE
        Test-EmpowSecSiemConnector -Id 7

        Checks connector 7.

    .EXAMPLE
        Get-EmpowSecSiemConnector | Where-Object enabled | Test-EmpowSecSiemConnector | Where-Object { -not $_.Passed }

        Checks every enabled connector and lists the ones with a configuration problem.

    .OUTPUTS
        EmpowSec.SiemConnectorTestResult
    #>
    [CmdletBinding()]
    [OutputType('EmpowSec.SiemConnectorTestResult')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipelineByPropertyName = $true)]
        [Alias('ConnectorId')]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $Id
    )

    process {
        $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'companyTestSiemConnector' -PathParameter @{ connector = $Id }
        if ($null -ne $response) {
            ConvertTo-EmpowSecOutput -InputObject $response.data -TypeName 'EmpowSec.SiemConnectorTestResult' -AddProperty ([ordered]@{
                    ConnectorId = $Id
                    Passed      = ([int] $response.data.status -eq 202)
                })
        }
    }
}

function Get-EmpowSecEvidenceExport {
    <#
    .SYNOPSIS
        Lists the signed evidence exports of your company (Company API).

    .DESCRIPTION
        GET /api/v1/company/governance/evidence-exports: the latest 100 exports with status (pending, ready,
        failed or expired), SHA-256 checksum, generation and expiry time. Needs governance:read or
        mail_security.governance:read.

    .EXAMPLE
        Get-EmpowSecEvidenceExport | Where-Object status -eq 'ready'

        Lists the exports that are ready.

    .OUTPUTS
        EmpowSec.EvidenceExport
    #>
    [CmdletBinding()]
    [OutputType('EmpowSec.EvidenceExport')]
    param()

    $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'companyListEvidenceExports'
    if ($null -ne $response) {
        foreach ($export in @($response.data)) {
            ConvertTo-EmpowSecOutput -InputObject $export -TypeName 'EmpowSec.EvidenceExport'
        }
    }
}

function New-EmpowSecEvidenceExport {
    <#
    .SYNOPSIS
        Creates a signed evidence export for auditors (Company API).

    .DESCRIPTION
        POST /api/v1/company/governance/evidence-exports (answers 202 Accepted). Filters are optional. -To with
        a date alone means its start (00:00 UTC): evidence from later that day is left out. With -PackId the
        export covers one compliance pack, which must be enabled for your company. Needs governance:write or
        mail_security.governance:write.

    .PARAMETER From
        Only evidence on or after this date.

    .PARAMETER To
        Only evidence up to this date (00:00 UTC).

    .PARAMETER Capability
        Only evidence of this capability.

    .PARAMETER EventType
        Only evidence of this event type.

    .PARAMETER PackId
        Export for one compliance pack (from Get-EmpowSecCompliancePack). Accepts pipeline input by property
        name (id), so a pack can be piped in.

    .EXAMPLE
        New-EmpowSecEvidenceExport -From 2026-10-01 -To 2027-01-01 -Capability mail_security

        Creates an export of the mail-security evidence of the fourth quarter.

    .EXAMPLE
        Get-EmpowSecCompliancePack | Where-Object { $_.enabled -and $_.slug -eq 'iso-27001' } | New-EmpowSecEvidenceExport

        Creates an export for the ISO 27001 pack.

    .OUTPUTS
        EmpowSec.EvidenceExport
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Low')]
    [OutputType('EmpowSec.EvidenceExport')]
    param(
        [datetime] $From,

        [datetime] $To,

        [ValidateLength(1, 40)]
        [string] $Capability,

        [ValidateLength(1, 120)]
        [string] $EventType,

        [Parameter(ValueFromPipelineByPropertyName = $true)]
        [Alias('pack_id', 'Id')]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $PackId
    )

    process {
        $body = ConvertTo-EmpowSecRequestMap -BoundParameters $PSBoundParameters -FieldMap ([ordered]@{
                From = 'from'; To = 'to'; Capability = 'capability'; EventType = 'event_type'; PackId = 'pack_id'
            })
        $target = 'all evidence'
        if ($body.Count -gt 0) { $target = (@($body.Keys | ForEach-Object { '{0}={1}' -f $_, $body[$_] }) -join ', ') }
        if (-not $PSCmdlet.ShouldProcess($target, 'Create signed evidence export')) { return }

        $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'companyCreateEvidenceExport' -Body $body
        if ($null -ne $response) { ConvertTo-EmpowSecOutput -InputObject $response.data -TypeName 'EmpowSec.EvidenceExport' }
    }
}
