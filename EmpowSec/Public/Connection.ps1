function Connect-EmpowSec {
    <#
    .SYNOPSIS
        Connects the session to the empowsec Partner API or Company API.

    .DESCRIPTION
        Stores the credential for the other empowsec cmdlets in this session. Two kinds of credential work
        with both APIs:

        - An API key: partner keys start with rsk_, company keys with csk_. The API is taken from the prefix.
        - An OAuth client (client credentials grant): the client ID and secret are exchanged for an access
          token at POST /api/v1/reseller/oauth/token or /api/v1/company/oauth/token. The token is renewed
          automatically shortly before it expires (after 24 hours) and when the API refuses it.

        Without credential parameters the cmdlet reads the environment variables EMPOWSEC_API_KEY, or
        EMPOWSEC_CLIENT_ID and EMPOWSEC_CLIENT_SECRET (with EMPOWSEC_API = Partner or Company). The base URL
        can be overridden with -BaseUri or EMPOWSEC_BASE_URL (HTTPS only, except for localhost when testing).

        Secrets are kept as SecureString in memory, never written to output, verbose or debug streams, and
        never saved to disk by this module.

    .PARAMETER ApiKey
        The API key as a SecureString, for example from Read-Host -AsSecureString or a secret store
        (Get-Secret). Falls back to the EMPOWSEC_API_KEY environment variable.

    .PARAMETER ClientId
        The OAuth client ID. Falls back to EMPOWSEC_CLIENT_ID.

    .PARAMETER ClientSecret
        The OAuth client secret as a SecureString. Falls back to EMPOWSEC_CLIENT_SECRET.

    .PARAMETER Credential
        The OAuth client as a PSCredential: the user name is the client ID, the password the client secret.

    .PARAMETER Api
        Partner (the /api/v1/reseller API for MSPs and resellers) or Company (the /api/v1/company API for
        one organization). Optional for API keys (taken from the rsk_/csk_ prefix); required for OAuth
        clients unless EMPOWSEC_API is set.

    .PARAMETER Scope
        OAuth only: the scopes to request, for example 'users:read', 'training:read'. Without it the token
        carries every scope of the client.

    .PARAMETER BaseUri
        The API base URL. Default https://app.empowsec.com (or EMPOWSEC_BASE_URL).

    .PARAMETER TimeoutSec
        Timeout of each HTTP request in seconds. Default 100.

    .PARAMETER MaximumRetryCount
        How often a request is retried after 429 (rate limit), 503 or, for GET/PUT/PATCH/DELETE, after
        500/502/504 or a network error. Default 3. 0 turns retries off.

    .PARAMETER MaximumRetryDelaySec
        The longest wait before a retry. A Retry-After longer than this is not waited for; the 429 error is
        returned instead. Default 120.

    .PARAMETER PassThru
        Returns the connection (Get-EmpowSecConnection).

    .EXAMPLE
        $key = Read-Host -AsSecureString -Prompt 'empowsec API key'
        Connect-EmpowSec -ApiKey $key

        Connects with an API key. The API (Partner or Company) is taken from the key prefix.

    .EXAMPLE
        $env:EMPOWSEC_API_KEY = (Get-Secret -Name EmpowSecCompanyKey -AsPlainText)
        Connect-EmpowSec

        Connects with the key in the EMPOWSEC_API_KEY environment variable, for example in a scheduled task
        or a CI job that gets the key from a secret store.

    .EXAMPLE
        $client = Get-Credential -Message 'Client ID as user name, client secret as password'
        Connect-EmpowSec -Api Partner -Credential $client -Scope 'companies:read', 'seats:read'

        Connects to the Partner API with an OAuth client and asks for two scopes.

    .EXAMPLE
        Connect-EmpowSec -Api Company -ClientId $env:EMPOWSEC_CLIENT_ID -ClientSecret (Get-Secret EmpowSecClientSecret) -PassThru

        Connects to the Company API with an OAuth client and shows the connection.

    .OUTPUTS
        EmpowSec.Connection, with -PassThru.

    .LINK
        https://app.empowsec.com/docs
    #>
    [CmdletBinding(DefaultParameterSetName = 'ApiKey')]
    [OutputType('EmpowSec.Connection')]
    param(
        [Parameter(ParameterSetName = 'ApiKey')]
        [System.Security.SecureString] $ApiKey,

        [Parameter(ParameterSetName = 'OAuth', Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string] $ClientId,

        [Parameter(ParameterSetName = 'OAuth')]
        [System.Security.SecureString] $ClientSecret,

        [Parameter(ParameterSetName = 'Credential', Mandatory = $true)]
        [System.Management.Automation.PSCredential]
        [System.Management.Automation.Credential()]
        $Credential,

        [ValidateSet('Partner', 'Company')]
        [string] $Api,

        [Parameter(ParameterSetName = 'OAuth')]
        [Parameter(ParameterSetName = 'Credential')]
        [Parameter(ParameterSetName = 'ApiKey')]
        [string[]] $Scope,

        [ValidateNotNullOrEmpty()]
        [string] $BaseUri,

        [ValidateRange(1, 3600)]
        [int] $TimeoutSec = 100,

        [ValidateRange(0, 10)]
        [int] $MaximumRetryCount = 3,

        [ValidateRange(0, 3600)]
        [int] $MaximumRetryDelaySec = 120,

        [switch] $PassThru
    )

    $authMethod = 'ApiKey'
    $key = $null
    $id = $null
    $secret = $null

    switch ($PSCmdlet.ParameterSetName) {
        'OAuth' {
            $authMethod = 'OAuth'
            $id = $ClientId
            $secret = $ClientSecret
            if ($null -eq $secret -and -not [string]::IsNullOrEmpty($env:EMPOWSEC_CLIENT_SECRET)) {
                $secret = ConvertTo-EmpowSecSecureString -String $env:EMPOWSEC_CLIENT_SECRET
            }
        }
        'Credential' {
            $authMethod = 'OAuth'
            $id = $Credential.UserName
            $secret = $Credential.Password
        }
        default {
            $key = $ApiKey
            if ($null -eq $key -and -not [string]::IsNullOrEmpty($env:EMPOWSEC_API_KEY)) {
                $key = ConvertTo-EmpowSecSecureString -String $env:EMPOWSEC_API_KEY
            }
            if ($null -eq $key -and -not [string]::IsNullOrEmpty($env:EMPOWSEC_CLIENT_ID)) {
                $authMethod = 'OAuth'
                $id = $env:EMPOWSEC_CLIENT_ID
                if (-not [string]::IsNullOrEmpty($env:EMPOWSEC_CLIENT_SECRET)) {
                    $secret = ConvertTo-EmpowSecSecureString -String $env:EMPOWSEC_CLIENT_SECRET
                }
            }
        }
    }

    if ($authMethod -eq 'ApiKey' -and ($null -eq $key -or $key.Length -eq 0)) {
        $exception = New-Object -TypeName System.ArgumentException -ArgumentList 'No credential given. Pass -ApiKey, -ClientId/-ClientSecret or -Credential, or set EMPOWSEC_API_KEY (or EMPOWSEC_CLIENT_ID and EMPOWSEC_CLIENT_SECRET).'
        $PSCmdlet.ThrowTerminatingError((New-Object -TypeName System.Management.Automation.ErrorRecord -ArgumentList $exception, 'MissingCredential', ([System.Management.Automation.ErrorCategory]::InvalidArgument), $null))
    }
    if ($authMethod -eq 'OAuth' -and ($null -eq $secret -or $secret.Length -eq 0)) {
        $exception = New-Object -TypeName System.ArgumentException -ArgumentList 'No OAuth client secret given. Pass -ClientSecret or set EMPOWSEC_CLIENT_SECRET.'
        $PSCmdlet.ThrowTerminatingError((New-Object -TypeName System.Management.Automation.ErrorRecord -ArgumentList $exception, 'MissingCredential', ([System.Management.Automation.ErrorCategory]::InvalidArgument), $null))
    }
    if ($authMethod -eq 'ApiKey' -and $PSBoundParameters.ContainsKey('Scope')) {
        Write-Warning 'An API key carries the scopes chosen when it was created; -Scope applies to OAuth clients only and is ignored.'
    }

    # Which API: parameter, then the key prefix, then EMPOWSEC_API.
    $resolvedApi = $Api
    if ($authMethod -eq 'ApiKey') {
        $plain = ConvertFrom-EmpowSecSecureString -SecureString $key
        $prefixApi = $null
        if ($plain.StartsWith('rsk_')) { $prefixApi = 'Partner' }
        elseif ($plain.StartsWith('csk_')) { $prefixApi = 'Company' }
        $plain = $null
        if ([string]::IsNullOrEmpty($resolvedApi)) { $resolvedApi = $prefixApi }
        elseif ($null -ne $prefixApi -and $prefixApi -ne $resolvedApi) {
            $exception = New-Object -TypeName System.ArgumentException -ArgumentList ("The API key is a {0} API key, but -Api {1} was given." -f $prefixApi, $resolvedApi)
            $PSCmdlet.ThrowTerminatingError((New-Object -TypeName System.Management.Automation.ErrorRecord -ArgumentList $exception, 'ApiMismatch', ([System.Management.Automation.ErrorCategory]::InvalidArgument), $resolvedApi))
        }
    }
    if ([string]::IsNullOrEmpty($resolvedApi) -and -not [string]::IsNullOrEmpty($env:EMPOWSEC_API)) {
        if (@('Partner', 'Company') -contains $env:EMPOWSEC_API) { $resolvedApi = (Get-Culture).TextInfo.ToTitleCase($env:EMPOWSEC_API.ToLowerInvariant()) }
    }
    if ([string]::IsNullOrEmpty($resolvedApi)) {
        $exception = New-Object -TypeName System.ArgumentException -ArgumentList 'Cannot tell which API to use. Pass -Api Partner or -Api Company (or set EMPOWSEC_API).'
        $PSCmdlet.ThrowTerminatingError((New-Object -TypeName System.Management.Automation.ErrorRecord -ArgumentList $exception, 'MissingApi', ([System.Management.Automation.ErrorCategory]::InvalidArgument), $null))
    }

    # Base URL: HTTPS, or plain HTTP to the local machine for tests.
    $resolvedBaseUri = $BaseUri
    if ([string]::IsNullOrEmpty($resolvedBaseUri)) { $resolvedBaseUri = $env:EMPOWSEC_BASE_URL }
    if ([string]::IsNullOrEmpty($resolvedBaseUri)) { $resolvedBaseUri = $script:EmpowSecDefaultBaseUri }
    $parsedUri = $null
    if (-not [System.Uri]::TryCreate($resolvedBaseUri, [System.UriKind]::Absolute, [ref] $parsedUri)) {
        $exception = New-Object -TypeName System.ArgumentException -ArgumentList "The base URL '$resolvedBaseUri' is not an absolute URL."
        $PSCmdlet.ThrowTerminatingError((New-Object -TypeName System.Management.Automation.ErrorRecord -ArgumentList $exception, 'InvalidBaseUri', ([System.Management.Automation.ErrorCategory]::InvalidArgument), $resolvedBaseUri))
    }
    $isLocal = $parsedUri.IsLoopback
    if ($parsedUri.Scheme -ne 'https' -and -not ($parsedUri.Scheme -eq 'http' -and $isLocal)) {
        $exception = New-Object -TypeName System.ArgumentException -ArgumentList "The base URL must use HTTPS (plain HTTP is allowed only for localhost): $resolvedBaseUri"
        $PSCmdlet.ThrowTerminatingError((New-Object -TypeName System.Management.Automation.ErrorRecord -ArgumentList $exception, 'InsecureBaseUri', ([System.Management.Automation.ErrorCategory]::SecurityError), $resolvedBaseUri))
    }

    $connection = [pscustomobject]@{
        Api                  = $resolvedApi
        BaseUri              = $resolvedBaseUri.TrimEnd('/')
        AuthMethod           = $authMethod
        ApiKey               = $key
        ClientId             = $id
        ClientSecret         = $secret
        Scope                = @($Scope | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        AccessToken          = $null
        TokenExpiresAt       = $null
        GrantedScope         = @()
        TimeoutSec           = $TimeoutSec
        MaximumRetryCount    = $MaximumRetryCount
        MaximumRetryDelaySec = $MaximumRetryDelaySec
        RateLimitLimit       = $null
        RateLimitRemaining   = $null
        ConnectedAt          = [DateTime]::UtcNow
    }
    if ($authMethod -eq 'ApiKey') { $connection.Scope = @() }

    if ($authMethod -eq 'OAuth') {
        # Get the first token now, so a wrong client ID or secret stops here.
        $null = Request-EmpowSecAccessToken -Cmdlet $PSCmdlet -Connection $connection -Terminating
    }

    if ($null -ne $script:EmpowSecConnection) {
        Write-Verbose ('Replacing the connection to the {0} API.' -f $script:EmpowSecConnection.Api)
    }
    $script:EmpowSecConnection = $connection
    Write-Verbose ('Connected to the empowsec {0} API at {1} ({2}).' -f $connection.Api, $connection.BaseUri, $connection.AuthMethod)

    if ($PassThru) { Get-EmpowSecConnection }
}

function Disconnect-EmpowSec {
    <#
    .SYNOPSIS
        Removes the empowsec connection of this session.

    .DESCRIPTION
        Forgets the API key, the OAuth client secret and the access token of the current connection. The
        credentials themselves stay valid; revoke them in the empowsec app if needed.

    .EXAMPLE
        Disconnect-EmpowSec

        Removes the connection.

    .LINK
        Connect-EmpowSec
    #>
    [CmdletBinding()]
    [OutputType([void])]
    param()

    if ($null -eq $script:EmpowSecConnection) {
        Write-Verbose 'Not connected.'
        return
    }
    $connection = $script:EmpowSecConnection
    foreach ($name in 'ApiKey', 'ClientSecret', 'AccessToken') {
        if ($connection.$name -is [System.Security.SecureString]) { $connection.$name.Dispose() }
        $connection.$name = $null
    }
    $script:EmpowSecConnection = $null
    if ($null -ne $script:EmpowSecHttpClient) {
        $script:EmpowSecHttpClient.Dispose()
        $script:EmpowSecHttpClient = $null
    }
    Write-Verbose 'Disconnected from the empowsec API.'
}

function Get-EmpowSecConnection {
    <#
    .SYNOPSIS
        Shows the current empowsec connection (without secrets).

    .DESCRIPTION
        Returns the API, base URL, authentication method, OAuth client ID, granted scopes, token expiry and
        the rate limit figures of the last response. Returns nothing when not connected.

    .EXAMPLE
        Get-EmpowSecConnection

        Shows the connection.

    .EXAMPLE
        (Get-EmpowSecConnection).RateLimitRemaining

        Shows how many requests are left in the current minute.

    .OUTPUTS
        EmpowSec.Connection
    #>
    [CmdletBinding()]
    [OutputType('EmpowSec.Connection')]
    param()

    $connection = $script:EmpowSecConnection
    if ($null -eq $connection) { return }

    $view = [pscustomobject]@{
        Api                  = $connection.Api
        BaseUri              = $connection.BaseUri
        AuthMethod           = $connection.AuthMethod
        ClientId             = $connection.ClientId
        Scope                = @($connection.GrantedScope)
        TokenExpiresAt       = $connection.TokenExpiresAt
        TimeoutSec           = $connection.TimeoutSec
        MaximumRetryCount    = $connection.MaximumRetryCount
        MaximumRetryDelaySec = $connection.MaximumRetryDelaySec
        RateLimitLimit       = $connection.RateLimitLimit
        RateLimitRemaining   = $connection.RateLimitRemaining
        ConnectedAt          = $connection.ConnectedAt
    }
    $view.PSObject.TypeNames.Insert(0, 'EmpowSec.Connection')
    $view
}
