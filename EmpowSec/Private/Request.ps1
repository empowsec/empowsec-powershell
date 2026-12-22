# Request pipeline: URL building, authentication (API key or OAuth token with refresh), retries on 429/5xx
# honouring Retry-After, JSON parsing and errors as ErrorRecords that carry the API error code.

$script:EmpowSecConnection = $null
$script:EmpowSecDefaultBaseUri = 'https://app.empowsec.com'

function Get-EmpowSecUserAgent {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $edition = 'Desktop'
    if ($PSVersionTable.ContainsKey('PSEdition')) { $edition = [string] $PSVersionTable.PSEdition }
    $platform = [System.Environment]::OSVersion.Platform
    'EmpowSec-PowerShell/{0} PowerShell/{1} ({2}; {3})' -f $script:EmpowSecModuleVersion, $PSVersionTable.PSVersion, $edition, $platform
}

function Get-EmpowSecActiveConnection {
    <#
    .SYNOPSIS
        Returns the current connection or stops the calling cmdlet with a NotConnected error.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [System.Management.Automation.PSCmdlet] $Cmdlet
    )

    if ($null -eq $script:EmpowSecConnection) {
        $exception = New-Object -TypeName System.InvalidOperationException -ArgumentList 'Not connected to the empowsec API. Run Connect-EmpowSec first.'
        $record = New-Object -TypeName System.Management.Automation.ErrorRecord -ArgumentList $exception, 'NotConnected', ([System.Management.Automation.ErrorCategory]::ConnectionError), $null
        $Cmdlet.ThrowTerminatingError($record)
    }
    $script:EmpowSecConnection
}

function Join-EmpowSecUri {
    <#
    .SYNOPSIS
        Builds the request URL from the base URL, a path template, path values and query values.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [string] $BaseUri,

        [Parameter(Mandatory = $true)]
        [string] $Path,

        [System.Collections.IDictionary] $PathParameter,

        [System.Collections.IDictionary] $Query
    )

    $resolvedPath = $Path
    if ($null -ne $PathParameter) {
        foreach ($name in $PathParameter.Keys) {
            $value = [System.Uri]::EscapeDataString([string] $PathParameter[$name])
            $resolvedPath = $resolvedPath.Replace('{' + $name + '}', $value)
        }
    }
    if ($resolvedPath -match '\{[^}]+\}') {
        throw "Missing a path value for '$($Matches[0])' in $Path."
    }

    $uri = $BaseUri.TrimEnd('/') + $resolvedPath

    $pairs = New-Object -TypeName System.Collections.Generic.List[string]
    if ($null -ne $Query) {
        foreach ($name in $Query.Keys) {
            $value = $Query[$name]
            if ($null -eq $value) { continue }
            if ($value -is [bool]) {
                $text = $value.ToString().ToLowerInvariant()
            }
            elseif ($value -is [System.Management.Automation.SwitchParameter]) {
                $text = $value.IsPresent.ToString().ToLowerInvariant()
            }
            else {
                $text = [string] $value
            }
            $pairs.Add([System.Uri]::EscapeDataString([string] $name) + '=' + [System.Uri]::EscapeDataString($text))
        }
    }
    if ($pairs.Count -gt 0) {
        $uri = $uri + '?' + ($pairs -join '&')
    }
    $uri
}

function ConvertFrom-EmpowSecJson {
    <#
    .SYNOPSIS
        Parses a response body. Returns $null for an empty body and the raw text when it is not JSON.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()]
        [AllowEmptyString()]
        [string] $Content
    )

    if ([string]::IsNullOrWhiteSpace($Content)) { return $null }
    # Only parse what looks like JSON: a caught parse error would still show up in -ErrorVariable on 5.1.
    if ($Content -notmatch '^\s*[\{\[]') { return $Content }
    try {
        # -InputObject keeps a JSON array as one value on every PowerShell edition.
        ConvertFrom-Json -InputObject $Content -ErrorAction Stop
    }
    catch {
        $Content
    }
}

function ConvertTo-EmpowSecErrorRecord {
    <#
    .SYNOPSIS
        Turns an API error response into an ErrorRecord.
    .DESCRIPTION
        FullyQualifiedErrorId starts with the API error code (for example FORBIDDEN, NOT_FOUND,
        SEAT_LIMIT_REACHED or invalid_client); responses without a code use HTTP_<status>. TargetObject is
        an EmpowSec.ApiError object with StatusCode, Code, Message, Details, Errors, Method, Uri and RetryAfter.
    #>
    [CmdletBinding()]
    [OutputType([System.Management.Automation.ErrorRecord])]
    param(
        [Parameter(Mandatory = $true)]
        [int] $StatusCode,

        [AllowNull()]
        [object] $Body,

        [Parameter(Mandatory = $true)]
        [string] $Method,

        [Parameter(Mandatory = $true)]
        [string] $Uri,

        [AllowNull()]
        [string] $RetryAfter,

        [string] $OperationId
    )

    $code = $null
    $message = $null
    $details = $null
    $fieldErrors = $null

    if ($Body -is [psobject] -and $Body -isnot [string]) {
        $errorProperty = $Body.PSObject.Properties['error']
        if ($null -ne $errorProperty) {
            if ($errorProperty.Value -is [string]) {
                # OAuth2 format: {"error": "invalid_client", "error_description": "..."}
                $code = $errorProperty.Value
                $descriptionProperty = $Body.PSObject.Properties['error_description']
                if ($null -ne $descriptionProperty) { $message = [string] $descriptionProperty.Value }
            }
            elseif ($null -ne $errorProperty.Value) {
                $codeProperty = $errorProperty.Value.PSObject.Properties['code']
                if ($null -ne $codeProperty) { $code = [string] $codeProperty.Value }
                $messageProperty = $errorProperty.Value.PSObject.Properties['message']
                if ($null -ne $messageProperty) { $message = [string] $messageProperty.Value }
                $detailsProperty = $errorProperty.Value.PSObject.Properties['details']
                if ($null -ne $detailsProperty) { $details = $detailsProperty.Value }
            }
        }
        $errorsProperty = $Body.PSObject.Properties['errors']
        if ($null -ne $errorsProperty) { $fieldErrors = $errorsProperty.Value }
        elseif ($code -eq 'VALIDATION_ERROR' -and $null -ne $details) { $fieldErrors = $details }

        $topMessageProperty = $Body.PSObject.Properties['message']
        if ([string]::IsNullOrEmpty($message) -and $null -ne $topMessageProperty) { $message = [string] $topMessageProperty.Value }
    }
    elseif ($Body -is [string] -and $Body.Length -gt 0 -and $Body.Length -le 500) {
        $message = $Body
    }

    if ([string]::IsNullOrEmpty($code)) { $code = 'HTTP_' + $StatusCode }
    if ([string]::IsNullOrEmpty($message)) { $message = 'The empowsec API answered HTTP ' + $StatusCode + '.' }

    $fieldText = ''
    if ($null -ne $fieldErrors -and $fieldErrors -is [psobject]) {
        $parts = foreach ($field in $fieldErrors.PSObject.Properties) {
            '{0}: {1}' -f $field.Name, (@($field.Value) -join ' ')
        }
        if (@($parts).Count -gt 0) { $fieldText = ' (' + (@($parts) -join '; ') + ')' }
    }

    $category = switch ($StatusCode) {
        400 { [System.Management.Automation.ErrorCategory]::InvalidArgument }
        401 { [System.Management.Automation.ErrorCategory]::AuthenticationError }
        403 { [System.Management.Automation.ErrorCategory]::PermissionDenied }
        404 { [System.Management.Automation.ErrorCategory]::ObjectNotFound }
        409 { [System.Management.Automation.ErrorCategory]::ResourceExists }
        410 { [System.Management.Automation.ErrorCategory]::ResourceUnavailable }
        422 { [System.Management.Automation.ErrorCategory]::InvalidData }
        429 { [System.Management.Automation.ErrorCategory]::LimitsExceeded }
        default {
            if ($StatusCode -ge 500) { [System.Management.Automation.ErrorCategory]::ResourceUnavailable }
            else { [System.Management.Automation.ErrorCategory]::InvalidResult }
        }
    }

    $apiError = [pscustomobject]@{
        StatusCode  = $StatusCode
        Code        = $code
        Message     = $message
        Details     = $details
        Errors      = $fieldErrors
        Method      = $Method
        Uri         = $Uri
        RetryAfter  = $RetryAfter
        OperationId = $OperationId
    }
    $apiError.PSObject.TypeNames.Insert(0, 'EmpowSec.ApiError')

    $text = 'empowsec API error {0} (HTTP {1}): {2}{3}' -f $code, $StatusCode, $message, $fieldText
    $exception = New-Object -TypeName System.InvalidOperationException -ArgumentList $text
    $exception.Data['EmpowSec.StatusCode'] = $StatusCode
    $exception.Data['EmpowSec.ErrorCode'] = $code

    $record = New-Object -TypeName System.Management.Automation.ErrorRecord -ArgumentList $exception, $code, $category, $apiError
    $record.ErrorDetails = New-Object -TypeName System.Management.Automation.ErrorDetails -ArgumentList $text

    $recommended = switch ($StatusCode) {
        401 { 'Check that the API key or OAuth client is valid, active and belongs to this API (Partner or Company), then run Connect-EmpowSec again.' }
        403 {
            if ($message -match 'Missing required scope: (\S+)') { "Give the API key or OAuth client the scope '$($Matches[1])'." }
            elseif ($code -eq 'API_NOT_INCLUDED') { 'API access is not part of the plan. Contact your empowsec administrator or partner.' }
            else { 'Check the scopes of the credential and that API access is enabled for the account.' }
        }
        409 {
            if ($code -eq 'EXPORT_NOT_READY') { 'The evidence export is pending or failed. Check its status with Get-EmpowSecEvidenceExport.' }
            else { $null }
        }
        410 {
            if ($code -like 'EXPORT_*') { 'The evidence export is no longer available. Create a new one with New-EmpowSecEvidenceExport.' }
            else { $null }
        }
        422 {
            if ($code -eq 'SIEM_CONNECTOR_LIMIT_REACHED') { 'Your organization has the most SIEM connectors it can have. Remove one with Remove-EmpowSecSiemConnector before adding another.' }
            else { $null }
        }
        429 { 'The rate limit is 60 requests a minute per credential. Wait and try again, or raise -MaximumRetryCount on Connect-EmpowSec.' }
        default { $null }
    }
    if ($null -ne $recommended) { $record.ErrorDetails.RecommendedAction = $recommended }

    $record
}

function Test-EmpowSecRetryable {
    <#
    .SYNOPSIS
        Whether a response status (or a network error when $StatusCode is 0) may be retried for this method.
    .DESCRIPTION
        429 and 503 are retried for every method (the request was not processed). 500, 502, 504 and network
        errors are retried only for GET, PUT, PATCH and DELETE, so a POST is never sent twice by accident.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [int] $StatusCode,

        [Parameter(Mandatory = $true)]
        [string] $Method,

        [switch] $Idempotent
    )

    if ($StatusCode -eq 429 -or $StatusCode -eq 503) { return $true }
    $safe = $Idempotent.IsPresent -or (@('GET', 'PUT', 'PATCH', 'DELETE', 'HEAD') -contains $Method.ToUpperInvariant())
    if (-not $safe) { return $false }
    ($StatusCode -eq 0 -or $StatusCode -eq 500 -or $StatusCode -eq 502 -or $StatusCode -eq 504)
}

function Request-EmpowSecAccessToken {
    <#
    .SYNOPSIS
        Gets a new OAuth access token for the connection (client credentials grant). Returns $true on success;
        on failure writes the error to $Cmdlet and returns $false.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [System.Management.Automation.PSCmdlet] $Cmdlet,

        [Parameter(Mandatory = $true)]
        [psobject] $Connection,

        [switch] $Terminating
    )

    $operationId = 'companyIssueToken'
    if ($Connection.Api -eq 'Partner') { $operationId = 'partnerIssueToken' }
    $operation = $script:EmpowSecOperationIndex[$operationId]

    $body = [ordered]@{
        grant_type    = 'client_credentials'
        client_id     = $Connection.ClientId
        client_secret = (ConvertFrom-EmpowSecSecureString -SecureString $Connection.ClientSecret)
    }
    if (@($Connection.Scope).Count -gt 0) {
        $body['scope'] = (@($Connection.Scope) -join ' ')
    }

    $response = Invoke-EmpowSecRequest -Cmdlet $Cmdlet -Connection $Connection -Method $operation.Method -Path $operation.Path `
        -Body $body -Anonymous -Idempotent -OperationId $operationId -Terminating:$Terminating
    $body = $null
    if ($null -eq $response) { return $false }

    $now = [DateTime]::UtcNow
    $expiresIn = 86400
    if ($null -ne $response.PSObject.Properties['expires_in'] -and $null -ne $response.expires_in) { $expiresIn = [int] $response.expires_in }

    $Connection.AccessToken = ConvertTo-EmpowSecSecureString -String ([string] $response.access_token)
    $Connection.TokenExpiresAt = $now.AddSeconds($expiresIn)
    if ($null -ne $response.PSObject.Properties['scope']) {
        $Connection.GrantedScope = @(([string] $response.scope).Split(' ', [System.StringSplitOptions]::RemoveEmptyEntries))
    }
    Write-Verbose ('Received an OAuth access token valid until {0:u}.' -f $Connection.TokenExpiresAt)
    $true
}

function Invoke-EmpowSecRequest {
    <#
    .SYNOPSIS
        Sends one API request with authentication, retries and error handling.
    .DESCRIPTION
        Returns the parsed JSON body of a successful response. On an error response, writes an ErrorRecord
        to $Cmdlet (non-terminating, so -ErrorAction decides) and returns $null. With -IncludeResponse the
        result is an object with StatusCode, Headers and Body, and statuses listed in -AllowStatus are
        returned instead of written as errors. With -RawContent a successful response is returned as an object
        with StatusCode, Headers and Content (the body as an unchanged byte array), for file downloads.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [System.Management.Automation.PSCmdlet] $Cmdlet,

        [Parameter(Mandatory = $true)]
        [psobject] $Connection,

        [Parameter(Mandatory = $true)]
        [string] $Method,

        [Parameter(Mandatory = $true)]
        [string] $Path,

        [System.Collections.IDictionary] $PathParameter,

        [System.Collections.IDictionary] $Query,

        [AllowNull()]
        [object] $Body,

        [switch] $Anonymous,

        [switch] $Idempotent,

        [int[]] $AllowStatus = @(),

        [switch] $IncludeResponse,

        [string] $OperationId,

        [switch] $Terminating,

        [switch] $RawContent
    )

    $uri = Join-EmpowSecUri -BaseUri $Connection.BaseUri -Path $Path -PathParameter $PathParameter -Query $Query
    $json = $null
    if ($null -ne $Body) {
        $json = ConvertTo-Json -InputObject $Body -Depth 10 -Compress
    }

    $maximumRetryCount = [int] $Connection.MaximumRetryCount
    $retry = 0
    $refreshedToken = $false

    while ($true) {
        $headers = @{
            'Accept'     = 'application/json'
            'User-Agent' = (Get-EmpowSecUserAgent)
        }

        if (-not $Anonymous) {
            if ($Connection.AuthMethod -eq 'OAuth') {
                $expiresSoon = ($null -eq $Connection.TokenExpiresAt) -or ($Connection.TokenExpiresAt -le [DateTime]::UtcNow.AddSeconds(60))
                if ($null -eq $Connection.AccessToken -or $expiresSoon) {
                    Write-Verbose 'Requesting a new OAuth access token.'
                    if (-not (Request-EmpowSecAccessToken -Cmdlet $Cmdlet -Connection $Connection)) { return $null }
                }
                $headers['Authorization'] = 'Bearer ' + (ConvertFrom-EmpowSecSecureString -SecureString $Connection.AccessToken)
            }
            else {
                $headers['Authorization'] = 'Bearer ' + (ConvertFrom-EmpowSecSecureString -SecureString $Connection.ApiKey)
            }
        }

        if ($retry -eq 0) {
            Write-Verbose ('{0} {1}' -f $Method.ToUpperInvariant(), $uri)
        }
        else {
            Write-Verbose ('{0} {1} (retry {2} of {3})' -f $Method.ToUpperInvariant(), $uri, $retry, $maximumRetryCount)
        }
        $redacted = foreach ($name in ($headers.Keys | Sort-Object)) {
            if ($name -eq 'Authorization') { '{0}: [redacted]' -f $name } else { '{0}: {1}' -f $name, $headers[$name] }
        }
        Write-Debug ('Request headers: ' + ($redacted -join '; '))

        $sendParameters = @{ Method = $Method; Uri = $uri; Headers = $headers; Body = $json; TimeoutSec = [int] $Connection.TimeoutSec }
        if ($RawContent) { $sendParameters['AsBytes'] = $true }
        $response = Send-EmpowSecHttpRequest @sendParameters
        $sendParameters = $null
        $headers = $null

        $transportError = $null
        if ($null -ne $response.PSObject.Properties['TransportError']) { $transportError = $response.TransportError }
        if ($null -ne $transportError) {
            if ($retry -lt $maximumRetryCount -and (Test-EmpowSecRetryable -StatusCode 0 -Method $Method -Idempotent:$Idempotent)) {
                $retry++
                $delay = Get-EmpowSecRetryDelay -RetryAfter $null -Attempt $retry
                Write-Verbose ('{0} Retrying in {1:N1} seconds.' -f $transportError.Message, $delay)
                Wait-EmpowSecRetryDelay -Seconds $delay
                continue
            }
            $exception = $transportError
            $errorId = 'TransportError'
            $category = [System.Management.Automation.ErrorCategory]::ConnectionError
            if ($exception -is [System.TimeoutException]) {
                $errorId = 'Timeout'
                $category = [System.Management.Automation.ErrorCategory]::OperationTimeout
            }
            $record = New-Object -TypeName System.Management.Automation.ErrorRecord -ArgumentList $exception, $errorId, $category, $uri
            if ($Terminating) { $Cmdlet.ThrowTerminatingError($record) }
            $Cmdlet.WriteError($record)
            return $null
        }

        $limit = $response.Headers['X-RateLimit-Limit']
        $remaining = $response.Headers['X-RateLimit-Remaining']
        if ($null -ne $limit -and -not $Anonymous) { $Connection.RateLimitLimit = [int] $limit }
        if ($null -ne $remaining -and -not $Anonymous) { $Connection.RateLimitRemaining = [int] $remaining }

        $status = [int] $response.StatusCode

        if ($RawContent -and $status -ge 200 -and $status -lt 300) {
            $bytes = $null
            if ($null -ne $response.PSObject.Properties['ContentBytes']) { $bytes = [byte[]] $response.ContentBytes }
            if ($null -eq $bytes) { $bytes = [System.Text.Encoding]::UTF8.GetBytes([string] $response.Content) }
            return [pscustomobject]@{ StatusCode = $status; Headers = $response.Headers; Content = $bytes }
        }

        $parsed = ConvertFrom-EmpowSecJson -Content $response.Content

        if ($status -ge 200 -and $status -lt 300) {
            if ($IncludeResponse) {
                return [pscustomobject]@{ StatusCode = $status; Headers = $response.Headers; Body = $parsed }
            }
            return $parsed
        }

        if ($status -eq 401 -and -not $Anonymous -and $Connection.AuthMethod -eq 'OAuth' -and -not $refreshedToken) {
            # The token may have been revoked or expired early: get a new one once.
            Write-Verbose 'The access token was refused (401). Requesting a new token.'
            $refreshedToken = $true
            $Connection.AccessToken = $null
            continue
        }

        if ($AllowStatus -contains $status -and $IncludeResponse) {
            return [pscustomobject]@{ StatusCode = $status; Headers = $response.Headers; Body = $parsed }
        }

        $retryAfter = $response.Headers['Retry-After']
        if ($retry -lt $maximumRetryCount -and (Test-EmpowSecRetryable -StatusCode $status -Method $Method -Idempotent:$Idempotent)) {
            $delay = Get-EmpowSecRetryDelay -RetryAfter $retryAfter -Attempt ($retry + 1)
            if ($delay -le [double] $Connection.MaximumRetryDelaySec) {
                $retry++
                Write-Verbose ('HTTP {0}. Waiting {1:N1} seconds before retry {2} of {3}.' -f $status, $delay, $retry, $maximumRetryCount)
                Wait-EmpowSecRetryDelay -Seconds $delay
                continue
            }
            Write-Verbose ('HTTP {0}. Retry-After of {1:N0} seconds is longer than MaximumRetryDelaySec ({2}); not retrying.' -f $status, $delay, $Connection.MaximumRetryDelaySec)
        }

        $record = ConvertTo-EmpowSecErrorRecord -StatusCode $status -Body $parsed -Method $Method.ToUpperInvariant() -Uri $uri -RetryAfter $retryAfter -OperationId $OperationId
        if ($Terminating) { $Cmdlet.ThrowTerminatingError($record) }
        $Cmdlet.WriteError($record)
        return $null
    }
}

function Invoke-EmpowSecOperation {
    <#
    .SYNOPSIS
        Calls one operation of the registry (Operations.ps1) on the current connection.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [System.Management.Automation.PSCmdlet] $Cmdlet,

        [Parameter(Mandatory = $true)]
        [string] $OperationId,

        [System.Collections.IDictionary] $PathParameter,

        [System.Collections.IDictionary] $Query,

        [AllowNull()]
        [object] $Body,

        [int[]] $AllowStatus = @(),

        [switch] $IncludeResponse,

        [switch] $RawContent
    )

    $operation = $script:EmpowSecOperationIndex[$OperationId]
    if ($null -eq $operation) { throw "Unknown empowsec operation '$OperationId'." }

    $connection = Get-EmpowSecActiveConnection -Cmdlet $Cmdlet
    Assert-EmpowSecApi -Cmdlet $Cmdlet -Api $operation.Api

    Invoke-EmpowSecRequest -Cmdlet $Cmdlet -Connection $connection -Method $operation.Method -Path $operation.Path `
        -PathParameter $PathParameter -Query $Query -Body $Body -AllowStatus $AllowStatus -IncludeResponse:$IncludeResponse `
        -OperationId $OperationId -RawContent:$RawContent
}

function Assert-EmpowSecApi {
    <#
    .SYNOPSIS
        Stops the calling cmdlet when the current connection is not to the API it needs.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [System.Management.Automation.PSCmdlet] $Cmdlet,

        [Parameter(Mandatory = $true)]
        [ValidateSet('Partner', 'Company')]
        [string] $Api
    )

    $connection = Get-EmpowSecActiveConnection -Cmdlet $Cmdlet
    if ($connection.Api -ne $Api) {
        $text = '{0} uses the {1} API, but the current connection is to the {2} API. Run Connect-EmpowSec with -Api {1} and a {1} API credential.' -f $Cmdlet.MyInvocation.MyCommand.Name, $Api, $connection.Api
        $exception = New-Object -TypeName System.InvalidOperationException -ArgumentList $text
        $record = New-Object -TypeName System.Management.Automation.ErrorRecord -ArgumentList $exception, 'WrongApi', ([System.Management.Automation.ErrorCategory]::InvalidOperation), $connection.Api
        $Cmdlet.ThrowTerminatingError($record)
    }
}

function Invoke-EmpowSecListOperation {
    <#
    .SYNOPSIS
        Calls a paginated list operation and writes its items.
    .DESCRIPTION
        Without -All, -First or -Skip one page is returned (-Page, -PerPage). With -All every page is read;
        with -First/-Skip (the PowerShell paging parameters) the pages needed for those items are read.
        $Decorate turns each raw item into the output object.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [System.Management.Automation.PSCmdlet] $Cmdlet,

        [Parameter(Mandatory = $true)]
        [string] $OperationId,

        [System.Collections.IDictionary] $PathParameter,

        [System.Collections.IDictionary] $Query = @{},

        [switch] $All,

        [int] $Page = 1,

        [int] $PerPage = 0,

        [Parameter(Mandatory = $true)]
        [scriptblock] $Decorate
    )

    $bound = $Cmdlet.MyInvocation.BoundParameters
    $paging = $Cmdlet.PagingParameters
    $firstBound = $bound.ContainsKey('First')
    $skipBound = $bound.ContainsKey('Skip')
    $first = [uint64]::MaxValue
    $skip = [uint64] 0
    if ($firstBound) { $first = $paging.First }
    if ($skipBound) { $skip = $paging.Skip }
    $includeTotal = $bound.ContainsKey('IncludeTotalCount') -and $paging.IncludeTotalCount

    $automatic = $All.IsPresent -or $firstBound -or $skipBound
    $size = $PerPage
    if ($automatic -and $size -le 0) { $size = 100 }

    $currentPage = $Page
    $toSkipInPage = [uint64] 0
    if ($automatic) {
        $currentPage = [int] [Math]::Floor($skip / [uint64] $size) + 1
        $toSkipInPage = $skip % [uint64] $size
    }

    $written = [uint64] 0
    $reportedTotal = $false
    while ($true) {
        $pageQuery = [ordered]@{}
        foreach ($key in $Query.Keys) { $pageQuery[$key] = $Query[$key] }
        $pageQuery['page'] = $currentPage
        if ($size -gt 0) { $pageQuery['per_page'] = $size }

        $response = Invoke-EmpowSecOperation -Cmdlet $Cmdlet -OperationId $OperationId -PathParameter $PathParameter -Query $pageQuery
        if ($null -eq $response) { return }

        $meta = $response.meta
        if ($includeTotal -and -not $reportedTotal -and $null -ne $meta) {
            $paging.NewTotalCount([uint64] $meta.total, 1.0)
            $reportedTotal = $true
        }

        $index = [uint64] 0
        foreach ($item in @($response.data)) {
            if ($index -lt $toSkipInPage) { $index++; continue }
            $index++
            if ($written -ge $first) { return }
            & $Decorate $item
            $written++
        }
        $toSkipInPage = 0

        if (-not $automatic) { return }
        if ($written -ge $first) { return }
        if ($null -eq $meta -or $currentPage -ge [int] $meta.last_page -or @($response.data).Count -eq 0) { return }
        $currentPage++
    }
}
