# Company API: SIEM connectors of the governance evidence feed (/api/v1/company/governance/siem-connectors)
# and the download of evidence exports (/api/v1/company/governance/evidence-exports/{export}/download).
# All of them need the mail_security capability of the company (403 otherwise).

function Get-EmpowSecSiemEndpointDisplay {
    <#
    .SYNOPSIS
        Returns scheme://host[:port] of an endpoint address, for confirmation prompts. Hook URLs carry their
        token in the path or query, so the rest of the address is never shown.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [AllowEmptyString()]
        [string] $Uri
    )

    $parsed = $null
    if ([string]::IsNullOrWhiteSpace($Uri) -or -not [System.Uri]::TryCreate($Uri, [System.UriKind]::Absolute, [ref] $parsed)) {
        return '(address hidden)'
    }
    $parsed.GetLeftPart([System.UriPartial]::Authority)
}

function ConvertTo-EmpowSecSiemFilter {
    <#
    .SYNOPSIS
        Builds the filters object of a SIEM connector request from the bound -Capability, -EventType and
        -Severity parameters. Returns $null when none of them is bound.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary] $BoundParameters
    )

    $filters = [ordered]@{}
    foreach ($pair in @(@('Capability', 'capabilities'), @('EventType', 'event_types'), @('Severity', 'severities'))) {
        if ($BoundParameters.ContainsKey($pair[0])) {
            $filters[$pair[1]] = @($BoundParameters[$pair[0]] | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        }
    }
    if ($filters.Count -eq 0) { return $null }
    $filters
}

function ConvertTo-EmpowSecSiemConnector {
    [CmdletBinding()]
    param(
        [AllowNull()]
        [object] $InputObject
    )

    if ($null -eq $InputObject) { return }
    $lastTestStatus = $null
    $lastTest = $InputObject.PSObject.Properties['last_test']
    if ($null -ne $lastTest -and $null -ne $lastTest.Value) {
        $lastTestStatus = $lastTest.Value.status
        $at = $lastTest.Value.PSObject.Properties['at']
        if ($null -ne $at) { $at.Value = ConvertTo-EmpowSecUtcDateTime -Value $at.Value }
    }
    ConvertTo-EmpowSecOutput -InputObject $InputObject -TypeName 'EmpowSec.SiemConnector' -AddProperty ([ordered]@{ LastTestStatus = $lastTestStatus })
}

function Get-EmpowSecSiemConnector {
    <#
    .SYNOPSIS
        Lists the SIEM connectors of your company, or gets one (Company API).

    .DESCRIPTION
        Without -Id: GET /api/v1/company/governance/siem-connectors, every connector, oldest first. With -Id:
        GET /api/v1/company/governance/siem-connectors/{connector}. Each connector has its status (active,
        paused or failing), filters, waiting and failed event counts and last test. Secrets are never
        returned: credentials only says whether one is set, and endpoint_url shows only scheme://host[:port]
        (with /... when the saved address has more). Needs governance.siem:write, governance:read or
        mail_security.governance:read.

    .PARAMETER Id
        The connector ID. Accepts pipeline input by property name.

    .EXAMPLE
        Get-EmpowSecSiemConnector

        Lists the SIEM connectors.

    .EXAMPLE
        Get-EmpowSecSiemConnector | Where-Object { $_.status -eq 'failing' -or $_.failed_count -gt 0 }

        Lists the connectors that need attention, for a monitoring check.

    .EXAMPLE
        Get-EmpowSecSiemConnector -Id 7 | Select-Object -ExpandProperty filters

        Shows which events connector 7 receives.

    .OUTPUTS
        EmpowSec.SiemConnector
    #>
    [CmdletBinding(DefaultParameterSetName = 'List')]
    [OutputType('EmpowSec.SiemConnector')]
    param(
        [Parameter(Mandatory = $true, ParameterSetName = 'Id', Position = 0, ValueFromPipelineByPropertyName = $true)]
        [Alias('ConnectorId', 'connector_id')]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $Id
    )

    process {
        if ($PSCmdlet.ParameterSetName -eq 'Id') {
            $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'companyGetSiemConnector' -PathParameter @{ connector = $Id }
            if ($null -ne $response) { ConvertTo-EmpowSecSiemConnector -InputObject $response.data }
            return
        }
        $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'companyListSiemConnectors'
        if ($null -ne $response) {
            foreach ($connector in @($response.data)) { ConvertTo-EmpowSecSiemConnector -InputObject $connector }
        }
    }
}

function Get-EmpowSecSiemConnectorHealth {
    <#
    .SYNOPSIS
        Gets the delivery health of the SIEM connectors of your company (Company API).

    .DESCRIPTION
        GET /api/v1/company/governance/siem-connectors/health: each connector with its type, delivery state,
        last test and delivery, and the pending, failed and dead-letter delivery counts. Needs governance:read
        or mail_security.governance:read.

    .EXAMPLE
        Get-EmpowSecSiemConnectorHealth

        Lists the SIEM connectors and their health.

    .EXAMPLE
        Get-EmpowSecSiemConnectorHealth | Where-Object { $_.failed_deliveries_count -gt 0 -or $_.dead_letter_count -gt 0 }

        Lists the connectors with failed deliveries, for a monitoring check.

    .OUTPUTS
        EmpowSec.SiemConnectorHealth
    #>
    [CmdletBinding()]
    [OutputType('EmpowSec.SiemConnectorHealth')]
    param()

    $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'companySiemHealth'
    if ($null -ne $response) {
        foreach ($connector in @($response.data)) {
            ConvertTo-EmpowSecOutput -InputObject $connector -TypeName 'EmpowSec.SiemConnectorHealth'
        }
    }
}

function New-EmpowSecSiemConnector {
    <#
    .SYNOPSIS
        Creates a SIEM connector for the governance evidence feed (Company API).

    .DESCRIPTION
        POST /api/v1/company/governance/siem-connectors. New events that match the filters are sent to the
        connector within seconds, one HTTPS request per event. The address must be public HTTPS; private and
        internal addresses are refused. An organization can have at most 10 connectors
        (SIEM_CONNECTOR_LIMIT_REACHED). Needs the scope governance.siem:write.

        Type and credential:
          webhook                 any HTTPS endpoint; optional -AuthorizationHeader (full header value)
          splunk_hec              https://<host>:8088/services/collector/event; -Token (HEC token)
          sentinel_log_analytics  your relay (Logic App or Azure Function); optional -AuthorizationHeader
          elastic_ecs             https://<host>/<index or data stream>/_doc; -Token (encoded API key)

        Secrets are SecureString values, turned into text only for the request and never written to the
        verbose or debug stream. Confirmation prompts show only scheme://host[:port] of the address.

    .PARAMETER Name
        Name of the connector (max 120 characters).

    .PARAMETER Type
        webhook, splunk_hec, sentinel_log_analytics or elastic_ecs.

    .PARAMETER EndpointUrl
        Public HTTPS address the events are sent to.

    .PARAMETER Token
        HEC token (splunk_hec) or encoded API key (elastic_ecs). Required for those types, not accepted for
        the others.

    .PARAMETER AuthorizationHeader
        Optional full Authorization header value for webhook and sentinel_log_analytics.

    .PARAMETER SigningSecret
        Optional, 16 to 512 characters. Each request then carries X-EmpowSec-Signature: sha256=<HMAC-SHA256 of
        the body>.

    .PARAMETER Capability
        Only events of these capabilities: phishing, training, risk, mail_security, governance. Default: all.

    .PARAMETER EventType
        Only these evidence event types, for example phishing.clicked. Default: all.

    .PARAMETER Severity
        Only events of these severities: info, warning, critical. Default: all.

    .EXAMPLE
        $token = Read-Host -AsSecureString -Prompt 'HEC token'
        New-EmpowSecSiemConnector -Name 'Splunk production' -Type splunk_hec -EndpointUrl 'https://splunk.example.com:8088/services/collector/event' -Token $token -Severity warning, critical

        Sends warning and critical events to Splunk.

    .EXAMPLE
        New-EmpowSecSiemConnector -Name 'SOC webhook' -Type webhook -EndpointUrl 'https://soc.example.com/hooks/empowsec' -SigningSecret (Get-Secret EmpowSecSigning) -Capability phishing, mail_security

        Sends phishing and mail-security events to a signed webhook (secret from the SecretManagement module).

    .OUTPUTS
        EmpowSec.SiemConnector
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('EmpowSec.SiemConnector')]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateLength(1, 120)]
        [string] $Name,

        [Parameter(Mandatory = $true)]
        [ValidateSet('webhook', 'splunk_hec', 'sentinel_log_analytics', 'elastic_ecs')]
        [string] $Type,

        [Parameter(Mandatory = $true)]
        [ValidatePattern('^(?i)https://')]
        [ValidateLength(9, 2000)]
        [string] $EndpointUrl,

        [System.Security.SecureString] $Token,

        [System.Security.SecureString] $AuthorizationHeader,

        [System.Security.SecureString] $SigningSecret,

        [ValidateSet('phishing', 'training', 'risk', 'mail_security', 'governance')]
        [string[]] $Capability,

        [ValidateLength(1, 120)]
        [string[]] $EventType,

        [ValidateSet('info', 'warning', 'critical')]
        [string[]] $Severity
    )

    process {
        $display = Get-EmpowSecSiemEndpointDisplay -Uri $EndpointUrl
        if (-not $PSCmdlet.ShouldProcess("SIEM connector '$Name' ($Type, $display)", 'Create SIEM connector')) { return }

        $body = ConvertTo-EmpowSecRequestMap -BoundParameters $PSBoundParameters -FieldMap ([ordered]@{
                Name = 'name'; Type = 'type'; EndpointUrl = 'endpoint_url'; Token = 'token'
                AuthorizationHeader = 'authorization_header'; SigningSecret = 'signing_secret'
            })
        $filters = ConvertTo-EmpowSecSiemFilter -BoundParameters $PSBoundParameters
        if ($null -ne $filters) { $body['filters'] = $filters }

        $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'companyCreateSiemConnector' -Body $body
        $body = $null
        if ($null -ne $response) { ConvertTo-EmpowSecSiemConnector -InputObject $response.data }
    }
}

function Set-EmpowSecSiemConnector {
    <#
    .SYNOPSIS
        Changes a SIEM connector (Company API).

    .DESCRIPTION
        PATCH /api/v1/company/governance/siem-connectors/{connector}. Only the given fields change; the type
        cannot be changed. A new address or credential ends the connector's wait after failures and sends
        waiting events right away. Needs the scope governance.siem:write.

        The saved address is never shown, so -EndpointUrl takes the full new address. Changing it needs the
        saved token (-Token) or Authorization header (-AuthorizationHeader) again: when the connector has one
        and neither is given, the cmdlet reads the connector and stops with the error CredentialRequired
        instead of sending the change.

        -Capability, -EventType and -Severity replace that filter list; an empty list (@()) means all.

    .PARAMETER Id
        The connector ID. Accepts pipeline input by property name.

    .PARAMETER Name
        New name (max 120 characters).

    .PARAMETER EndpointUrl
        The full new public HTTPS address.

    .PARAMETER Token
        New HEC token (splunk_hec) or encoded API key (elastic_ecs).

    .PARAMETER AuthorizationHeader
        New Authorization header value (webhook, sentinel_log_analytics).

    .PARAMETER RemoveAuthorizationHeader
        Removes the saved Authorization header.

    .PARAMETER SigningSecret
        New signing secret, 16 to 512 characters.

    .PARAMETER RemoveSigningSecret
        Removes the signing secret: requests are no longer signed.

    .PARAMETER Capability
        Only events of these capabilities: phishing, training, risk, mail_security, governance.

    .PARAMETER EventType
        Only these evidence event types.

    .PARAMETER Severity
        Only events of these severities: info, warning, critical.

    .PARAMETER PassThru
        Returns the changed connector.

    .EXAMPLE
        Set-EmpowSecSiemConnector -Id 7 -Name 'Splunk EU' -RemoveSigningSecret

        Renames connector 7 and stops signing its requests.

    .EXAMPLE
        Set-EmpowSecSiemConnector -Id 7 -EndpointUrl 'https://splunk-eu.example.com:8088/services/collector/event' -Token (Read-Host -AsSecureString -Prompt 'HEC token')

        Moves connector 7 to a new Splunk address, with its token.

    .OUTPUTS
        EmpowSec.SiemConnector, with -PassThru.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('EmpowSec.SiemConnector')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipelineByPropertyName = $true)]
        [Alias('ConnectorId', 'connector_id')]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $Id,

        [ValidateLength(1, 120)]
        [string] $Name,

        [ValidatePattern('^(?i)https://')]
        [ValidateLength(9, 2000)]
        [string] $EndpointUrl,

        [System.Security.SecureString] $Token,

        [System.Security.SecureString] $AuthorizationHeader,

        [switch] $RemoveAuthorizationHeader,

        [System.Security.SecureString] $SigningSecret,

        [switch] $RemoveSigningSecret,

        [AllowEmptyCollection()]
        [ValidateSet('phishing', 'training', 'risk', 'mail_security', 'governance')]
        [string[]] $Capability,

        [AllowEmptyCollection()]
        [string[]] $EventType,

        [AllowEmptyCollection()]
        [ValidateSet('info', 'warning', 'critical')]
        [string[]] $Severity,

        [switch] $PassThru
    )

    process {
        $fieldMap = [ordered]@{ Name = 'name'; EndpointUrl = 'endpoint_url'; Token = 'token'; AuthorizationHeader = 'authorization_header'; SigningSecret = 'signing_secret' }
        $fields = New-Object -TypeName System.Collections.Generic.List[string]
        foreach ($parameterName in $fieldMap.Keys) {
            if ($PSBoundParameters.ContainsKey($parameterName)) { $fields.Add($fieldMap[$parameterName]) }
        }
        if ($RemoveAuthorizationHeader) { $fields.Add('remove_authorization_header') }
        if ($RemoveSigningSecret) { $fields.Add('remove_signing_secret') }
        $filters = ConvertTo-EmpowSecSiemFilter -BoundParameters $PSBoundParameters
        if ($null -ne $filters) { $fields.Add('filters') }

        if ($fields.Count -eq 0) {
            $exception = New-Object -TypeName System.ArgumentException -ArgumentList 'Nothing to change. Give at least one of -Name, -EndpointUrl, -Token, -AuthorizationHeader, -RemoveAuthorizationHeader, -SigningSecret, -RemoveSigningSecret, -Capability, -EventType or -Severity.'
            $PSCmdlet.WriteError((New-Object -TypeName System.Management.Automation.ErrorRecord -ArgumentList $exception, 'NothingToChange', ([System.Management.Automation.ErrorCategory]::InvalidArgument), $Id))
            return
        }
        if (-not $PSCmdlet.ShouldProcess("SIEM connector $Id", ('Change ' + ($fields -join ', ')))) { return }

        if ($PSBoundParameters.ContainsKey('EndpointUrl') -and -not $PSBoundParameters.ContainsKey('Token') -and -not $PSBoundParameters.ContainsKey('AuthorizationHeader')) {
            $current = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'companyGetSiemConnector' -PathParameter @{ connector = $Id }
            if ($null -eq $current) { return }
            if ($null -ne $current.data.credentials -and $current.data.credentials.authorization_set -eq $true) {
                $parameterName = '-AuthorizationHeader'
                if (@('splunk_hec', 'elastic_ecs') -contains [string] $current.data.type) { $parameterName = '-Token' }
                $text = 'A new -EndpointUrl needs the credential of SIEM connector {0} again: give {1} with the new address.' -f $Id, $parameterName
                $exception = New-Object -TypeName System.ArgumentException -ArgumentList $text
                $PSCmdlet.WriteError((New-Object -TypeName System.Management.Automation.ErrorRecord -ArgumentList $exception, 'CredentialRequired', ([System.Management.Automation.ErrorCategory]::InvalidArgument), $Id))
                return
            }
        }

        $body = ConvertTo-EmpowSecRequestMap -BoundParameters $PSBoundParameters -FieldMap $fieldMap
        if ($RemoveAuthorizationHeader) { $body['remove_authorization_header'] = $true }
        if ($RemoveSigningSecret) { $body['remove_signing_secret'] = $true }
        if ($null -ne $filters) { $body['filters'] = $filters }

        $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'companyUpdateSiemConnector' -PathParameter @{ connector = $Id } -Body $body
        $body = $null
        if ($null -ne $response -and $PassThru) { ConvertTo-EmpowSecSiemConnector -InputObject $response.data }
    }
}

function Remove-EmpowSecSiemConnector {
    <#
    .SYNOPSIS
        Deletes a SIEM connector (Company API).

    .DESCRIPTION
        DELETE /api/v1/company/governance/siem-connectors/{connector}: deletes the connector and its
        credentials. Events that have not reached it yet are dropped; the record of delivered events is kept.
        Needs the scope governance.siem:write. Asks for confirmation unless -Force or -Confirm:$false.

    .PARAMETER Id
        The connector ID. Accepts pipeline input by property name.

    .PARAMETER Force
        Does not ask for confirmation.

    .EXAMPLE
        Remove-EmpowSecSiemConnector -Id 7

        Deletes connector 7 after confirmation.

    .EXAMPLE
        Get-EmpowSecSiemConnector | Where-Object name -like 'Test*' | Remove-EmpowSecSiemConnector -WhatIf

        Shows which test connectors would be deleted.

    .OUTPUTS
        None.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    [OutputType([void])]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipelineByPropertyName = $true)]
        [Alias('ConnectorId', 'connector_id')]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $Id,

        [switch] $Force
    )

    begin {
        if ($Force -and -not $PSBoundParameters.ContainsKey('Confirm')) { $ConfirmPreference = 'None' }
    }

    process {
        if (-not $PSCmdlet.ShouldProcess("SIEM connector $Id", 'Delete SIEM connector and its credentials')) { return }
        $null = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'companyDeleteSiemConnector' -PathParameter @{ connector = $Id }
    }
}

function Suspend-EmpowSecSiemConnector {
    <#
    .SYNOPSIS
        Pauses a SIEM connector (Company API).

    .DESCRIPTION
        POST /api/v1/company/governance/siem-connectors/{connector}/pause: stops sending at once, for example
        during maintenance of the SIEM. Events already waiting are kept (their attempts are not used up) and
        go out on resume; events recorded while paused are not queued for the connector. Needs the scope
        governance.siem:write. Asks for confirmation unless -Force or -Confirm:$false.

    .PARAMETER Id
        The connector ID. Accepts pipeline input by property name.

    .PARAMETER Force
        Does not ask for confirmation.

    .PARAMETER PassThru
        Returns the paused connector.

    .EXAMPLE
        Suspend-EmpowSecSiemConnector -Id 7 -Force

        Pauses connector 7 before a maintenance window.

    .EXAMPLE
        Get-EmpowSecSiemConnector | Where-Object type -eq 'splunk_hec' | Suspend-EmpowSecSiemConnector -Force -PassThru

        Pauses every Splunk connector and shows them.

    .OUTPUTS
        EmpowSec.SiemConnector, with -PassThru.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    [OutputType('EmpowSec.SiemConnector')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipelineByPropertyName = $true)]
        [Alias('ConnectorId', 'connector_id')]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $Id,

        [switch] $Force,

        [switch] $PassThru
    )

    begin {
        if ($Force -and -not $PSBoundParameters.ContainsKey('Confirm')) { $ConfirmPreference = 'None' }
    }

    process {
        if (-not $PSCmdlet.ShouldProcess("SIEM connector $Id", 'Pause SIEM connector')) { return }
        $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'companyPauseSiemConnector' -PathParameter @{ connector = $Id }
        if ($null -ne $response -and $PassThru) { ConvertTo-EmpowSecSiemConnector -InputObject $response.data }
    }
}

function Resume-EmpowSecSiemConnector {
    <#
    .SYNOPSIS
        Resumes a paused SIEM connector (Company API).

    .DESCRIPTION
        POST /api/v1/company/governance/siem-connectors/{connector}/resume: starts sending again, beginning
        with the events that waited. Needs the scope governance.siem:write.

    .PARAMETER Id
        The connector ID. Accepts pipeline input by property name.

    .PARAMETER PassThru
        Returns the connector.

    .EXAMPLE
        Resume-EmpowSecSiemConnector -Id 7 -PassThru

        Resumes connector 7 after a maintenance window and shows it.

    .EXAMPLE
        Get-EmpowSecSiemConnector | Where-Object status -eq 'paused' | Resume-EmpowSecSiemConnector

        Resumes every paused connector.

    .OUTPUTS
        EmpowSec.SiemConnector, with -PassThru.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Low')]
    [OutputType('EmpowSec.SiemConnector')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipelineByPropertyName = $true)]
        [Alias('ConnectorId', 'connector_id')]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $Id,

        [switch] $PassThru
    )

    process {
        if (-not $PSCmdlet.ShouldProcess("SIEM connector $Id", 'Resume SIEM connector')) { return }
        $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'companyResumeSiemConnector' -PathParameter @{ connector = $Id }
        if ($null -ne $response -and $PassThru) { ConvertTo-EmpowSecSiemConnector -InputObject $response.data }
    }
}

function Test-EmpowSecSiemConnector {
    <#
    .SYNOPSIS
        Sends a test event to a SIEM connector and returns the endpoint's answer (Company API).

    .DESCRIPTION
        POST /api/v1/company/governance/siem-connectors/{connector}/test sends one real event of the type
        governance.siem_test (same format, headers and signature as a real event, plus the header
        X-EmpowSec-Governance-Test: true). It is not stored as evidence and not retried. The result has ok
        (also as Passed), status (the endpoint's HTTP status, $null when nothing was sent or nothing
        answered), body, error and error_code:
          (null)        passed
          NOT_SENT      EmpowSec refused to send (address missing, not public HTTPS, private or internal)
          NO_RESPONSE   the endpoint could not be reached
          HTTP_ERROR    the endpoint answered outside 2xx
        A passing test also ends the connector's wait after failures and sends waiting events right away.
        Up to 5 tests per connector a minute and 30 per organization an hour. Needs the scope
        governance.siem:write (or governance:write, mail_security.governance:write).

    .PARAMETER Id
        The connector ID (from Get-EmpowSecSiemConnector). Accepts pipeline input by property name.

    .EXAMPLE
        Test-EmpowSecSiemConnector -Id 7

        Sends a test event to connector 7.

    .EXAMPLE
        Get-EmpowSecSiemConnector | Where-Object enabled | Test-EmpowSecSiemConnector | Where-Object { -not $_.Passed } | Format-Table ConnectorId, error_code, error

        Tests every enabled connector and lists the ones that failed, with the reason.

    .OUTPUTS
        EmpowSec.SiemConnectorTestResult
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Low')]
    [OutputType('EmpowSec.SiemConnectorTestResult')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipelineByPropertyName = $true)]
        [Alias('ConnectorId', 'connector_id')]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $Id
    )

    process {
        if (-not $PSCmdlet.ShouldProcess("SIEM connector $Id", 'Send a test event')) { return }
        $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'companyTestSiemConnector' -PathParameter @{ connector = $Id }
        if ($null -ne $response) {
            ConvertTo-EmpowSecOutput -InputObject $response.data -TypeName 'EmpowSec.SiemConnectorTestResult' -AddProperty ([ordered]@{
                    ConnectorId = $Id
                    Passed      = ($response.data.ok -eq $true)
                })
        }
    }
}

function Get-EmpowSecSiemDelivery {
    <#
    .SYNOPSIS
        Lists the deliveries of a SIEM connector (Company API).

    .DESCRIPTION
        GET /api/v1/company/governance/siem-connectors/{connector}/deliveries: the connector's deliveries,
        newest first. failed deliveries are tried again at next_attempt_at; dead_letter gave up (after the
        maximum attempts, or because the SIEM refused that one event); disabled was not sent. Retry them with
        Restart-EmpowSecSiemDelivery. Needs governance.siem:write, governance:read or
        mail_security.governance:read.

    .PARAMETER ConnectorId
        The connector ID. Accepts pipeline input by property name (id), so connectors can be piped in.

    .PARAMETER Status
        Only deliveries with this status: pending, sending, delivered, failed, dead_letter or disabled.

    .PARAMETER Limit
        Number of deliveries, 1-250 (API default 50).

    .EXAMPLE
        Get-EmpowSecSiemDelivery -ConnectorId 7 -Status dead_letter

        Lists the events connector 7 gave up on.

    .EXAMPLE
        Get-EmpowSecSiemConnector | Get-EmpowSecSiemDelivery -Status failed | Format-Table connector_id, event_type, attempt_count, last_error

        Lists the failed deliveries of every connector.

    .OUTPUTS
        EmpowSec.SiemDelivery
    #>
    [CmdletBinding()]
    [OutputType('EmpowSec.SiemDelivery')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipelineByPropertyName = $true)]
        [Alias('Id', 'connector_id')]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $ConnectorId,

        [ValidateSet('pending', 'sending', 'delivered', 'failed', 'dead_letter', 'disabled')]
        [string] $Status,

        [ValidateRange(1, 250)]
        [int] $Limit
    )

    process {
        $query = ConvertTo-EmpowSecRequestMap -BoundParameters $PSBoundParameters -FieldMap ([ordered]@{ Status = 'status'; Limit = 'limit' })
        $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'companyListSiemDeliveries' -PathParameter @{ connector = $ConnectorId } -Query $query
        if ($null -ne $response) {
            foreach ($delivery in @($response.data)) {
                ConvertTo-EmpowSecOutput -InputObject $delivery -TypeName 'EmpowSec.SiemDelivery'
            }
        }
    }
}

function Restart-EmpowSecSiemDelivery {
    <#
    .SYNOPSIS
        Queues failed SIEM deliveries again (Company API).

    .DESCRIPTION
        With -DeliveryId: POST /api/v1/company/governance/siem-connectors/{connector}/deliveries/{delivery}/retry
        queues that one failed, dead_letter or disabled delivery again with a fresh set of attempts.
        Without -DeliveryId: POST /api/v1/company/governance/siem-connectors/{connector}/deliveries/retry
        queues every failed, dead_letter and disabled delivery of the connector again. They are sent now (or
        on resume, when the connector is paused); expired events are not resent. The result's retried is
        the number of deliveries queued (0 when the delivery was not in one of those states or has expired).
        Needs the scope governance.siem:write.

    .PARAMETER ConnectorId
        The connector ID. Accepts pipeline input by property name (connector_id), so deliveries can be piped
        in.

    .PARAMETER DeliveryId
        One delivery to retry. Accepts pipeline input by property name (id). Without it, every failed
        delivery of the connector is retried.

    .EXAMPLE
        Restart-EmpowSecSiemDelivery -ConnectorId 7

        Retries every failed delivery of connector 7.

    .EXAMPLE
        Get-EmpowSecSiemDelivery -ConnectorId 7 -Status dead_letter | Where-Object event_type -like 'phishing.*' | Restart-EmpowSecSiemDelivery

        Retries the phishing events connector 7 gave up on, one by one.

    .OUTPUTS
        EmpowSec.SiemRetryResult
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Low', DefaultParameterSetName = 'All')]
    [OutputType('EmpowSec.SiemRetryResult')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipelineByPropertyName = $true)]
        [Alias('connector_id')]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $ConnectorId,

        [Parameter(Mandatory = $true, ParameterSetName = 'One', Position = 1, ValueFromPipelineByPropertyName = $true)]
        [Alias('Id')]
        [ValidateRange(1, [long]::MaxValue)]
        [long] $DeliveryId
    )

    process {
        if ($PSCmdlet.ParameterSetName -eq 'One') {
            if (-not $PSCmdlet.ShouldProcess("delivery $DeliveryId of SIEM connector $ConnectorId", 'Retry SIEM delivery')) { return }
            $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'companyRetrySiemDelivery' -PathParameter @{ connector = $ConnectorId; delivery = $DeliveryId }
            $target = $DeliveryId
        }
        else {
            if (-not $PSCmdlet.ShouldProcess("failed deliveries of SIEM connector $ConnectorId", 'Retry SIEM deliveries')) { return }
            $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'companyRetrySiemDeliveries' -PathParameter @{ connector = $ConnectorId }
            $target = $null
        }
        if ($null -ne $response) {
            $result = [pscustomobject]@{
                ConnectorId = $ConnectorId
                DeliveryId  = $target
                Retried     = [int] $response.data.retried
            }
            $result.PSObject.TypeNames.Insert(0, 'EmpowSec.SiemRetryResult')
            $result
        }
    }
}

function Save-EmpowSecEvidenceExport {
    <#
    .SYNOPSIS
        Downloads an evidence export to a file and checks its SHA-256 checksum (Company API).

    .DESCRIPTION
        GET /api/v1/company/governance/evidence-exports/{export}/download. The file is written exactly as
        received (the JSON bundle, byte for byte). Before anything is written, the SHA-256 of the received
        bytes is compared with the X-EmpowSec-Checksum-SHA256 header (the checksum_sha256 of the export
        list); on a mismatch or a missing checksum nothing is written and the error ChecksumMismatch or
        ChecksumMissing is reported. An existing file is not overwritten unless -Force is given.

        Each download is recorded as a governance.evidence_export_downloaded evidence event with your
        credential as the actor. Errors: NOT_FOUND (404), EXPORT_NOT_READY (409, pending or failed),
        EXPORT_EXPIRED and EXPORT_FILE_UNAVAILABLE (410, create a new export). Needs governance:read or
        mail_security.governance:read.

    .PARAMETER Id
        The export ID (from Get-EmpowSecEvidenceExport or New-EmpowSecEvidenceExport). Accepts pipeline input
        by property name.

    .PARAMETER Path
        The file to write, or an existing folder: the file then gets the name the API gives it
        (empowsec-evidence-export-{id}-{YYYY-MM-DD}.json).

    .PARAMETER Force
        Overwrites an existing file.

    .EXAMPLE
        Save-EmpowSecEvidenceExport -Id 16 -Path .\evidence-november.json

        Downloads export 16 and checks its checksum.

    .EXAMPLE
        New-EmpowSecEvidenceExport -From 2026-11-01 -To 2026-11-30 | Save-EmpowSecEvidenceExport -Path .\audit

        Creates an export of November and saves it into the folder .\audit.

    .OUTPUTS
        EmpowSec.EvidenceExportFile
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Low')]
    [OutputType('EmpowSec.EvidenceExportFile')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipelineByPropertyName = $true)]
        [Alias('ExportId', 'export_id')]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $Id,

        [Parameter(Mandatory = $true, Position = 1)]
        [ValidateNotNullOrEmpty()]
        [string] $Path,

        [switch] $Force
    )

    process {
        $target = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
        $isFolder = Test-Path -LiteralPath $target -PathType Container

        if (-not $isFolder -and -not $Force -and (Test-Path -LiteralPath $target -PathType Leaf)) {
            $exception = New-Object -TypeName System.IO.IOException -ArgumentList "The file '$target' already exists. Use -Force to overwrite it."
            $PSCmdlet.WriteError((New-Object -TypeName System.Management.Automation.ErrorRecord -ArgumentList $exception, 'FileExists', ([System.Management.Automation.ErrorCategory]::ResourceExists), $target))
            return
        }
        if (-not $PSCmdlet.ShouldProcess($target, "Save evidence export $Id")) { return }

        $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'companyDownloadEvidenceExport' -PathParameter @{ export = $Id } -RawContent
        if ($null -eq $response) { return }
        $bytes = [byte[]] $response.Content

        $sha = [System.Security.Cryptography.SHA256]::Create()
        try { $hash = $sha.ComputeHash($bytes) } finally { $sha.Dispose() }
        $actual = -join ($hash | ForEach-Object { $_.ToString('x2') })
        $expected = [string] $response.Headers['X-EmpowSec-Checksum-SHA256']

        if ([string]::IsNullOrWhiteSpace($expected)) {
            $exception = New-Object -TypeName System.IO.InvalidDataException -ArgumentList "The download of evidence export $Id has no X-EmpowSec-Checksum-SHA256 header, so it cannot be checked. Nothing was written."
            $PSCmdlet.WriteError((New-Object -TypeName System.Management.Automation.ErrorRecord -ArgumentList $exception, 'ChecksumMissing', ([System.Management.Automation.ErrorCategory]::InvalidResult), $Id))
            return
        }
        if ($actual -ne $expected.Trim().ToLowerInvariant()) {
            $exception = New-Object -TypeName System.IO.InvalidDataException -ArgumentList ("The download of evidence export {0} does not match its checksum (expected {1}, received {2}). Nothing was written; download it again." -f $Id, $expected.Trim(), $actual)
            $PSCmdlet.WriteError((New-Object -TypeName System.Management.Automation.ErrorRecord -ArgumentList $exception, 'ChecksumMismatch', ([System.Management.Automation.ErrorCategory]::InvalidResult), $Id))
            return
        }

        if ($isFolder) {
            $fileName = $null
            $disposition = [string] $response.Headers['Content-Disposition']
            if ($disposition -match "filename\*?\s*=\s*(?:UTF-8'')?""?([^"";]+)""?") {
                $fileName = [System.IO.Path]::GetFileName([System.Uri]::UnescapeDataString($Matches[1].Trim()))
                foreach ($character in [System.IO.Path]::GetInvalidFileNameChars()) { $fileName = $fileName.Replace([string] $character, '_') }
            }
            if ([string]::IsNullOrWhiteSpace($fileName) -or $fileName -match '^\.+$') { $fileName = "empowsec-evidence-export-$Id.json" }
            $target = Join-Path -Path $target -ChildPath $fileName
            if (-not $Force -and (Test-Path -LiteralPath $target -PathType Leaf)) {
                $exception = New-Object -TypeName System.IO.IOException -ArgumentList "The file '$target' already exists. Use -Force to overwrite it."
                $PSCmdlet.WriteError((New-Object -TypeName System.Management.Automation.ErrorRecord -ArgumentList $exception, 'FileExists', ([System.Management.Automation.ErrorCategory]::ResourceExists), $target))
                return
            }
        }

        [System.IO.File]::WriteAllBytes($target, $bytes)
        Write-Verbose ('Saved evidence export {0} to {1} ({2} bytes, SHA-256 {3}).' -f $Id, $target, $bytes.Length, $actual)

        $result = [pscustomobject]@{
            Id       = $Id
            Path     = $target
            Length   = $bytes.Length
            Sha256   = $actual
            Verified = $true
        }
        $result.PSObject.TypeNames.Insert(0, 'EmpowSec.EvidenceExportFile')
        $result
    }
}
