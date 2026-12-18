# HTTP transport. One shared HttpClient per session: the same behaviour on Windows PowerShell 5.1 and
# PowerShell 7 (UTF-8 bodies, status codes and headers of error responses, no exceptions for 4xx/5xx).
# TLS certificate validation is never changed.

$script:EmpowSecHttpClient = $null

function Get-EmpowSecHttpClient {
    [CmdletBinding()]
    [OutputType('System.Net.Http.HttpClient')]
    param()

    if ($null -eq $script:EmpowSecHttpClient) {
        $handler = New-Object -TypeName System.Net.Http.HttpClientHandler
        $handler.AutomaticDecompression = [System.Net.DecompressionMethods]::GZip -bor [System.Net.DecompressionMethods]::Deflate
        $handler.UseCookies = $false
        $client = New-Object -TypeName System.Net.Http.HttpClient -ArgumentList $handler
        # Each request carries its own timeout (see Send-EmpowSecHttpRequest).
        $client.Timeout = [System.Threading.Timeout]::InfiniteTimeSpan
        $script:EmpowSecHttpClient = $client
    }

    $script:EmpowSecHttpClient
}

function Send-EmpowSecHttpRequest {
    <#
    .SYNOPSIS
        Sends one HTTP request and returns the status code, headers and body text.
    .DESCRIPTION
        With -AsBytes the body is also returned unchanged as ContentBytes (a byte array), for file downloads;
        Content then holds the same bytes decoded as UTF-8, for error messages.

        Does not throw: HTTP error statuses are returned like any other, and a network error or timeout is
        returned as StatusCode 0 with the exception in TransportError. (Exceptions caught inside a function
        still show up in -ErrorVariable on Windows PowerShell 5.1, so the normal paths avoid them.)
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseLiteralInitializerForHashtable', '',
        Justification = 'Response headers use an ordinal case-insensitive comparer; @{} compares with the current culture (Turkish I).')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [string] $Method,

        [Parameter(Mandatory = $true)]
        [string] $Uri,

        [hashtable] $Headers = @{},

        [AllowNull()]
        [string] $Body,

        [string] $ContentType = 'application/json',

        [ValidateRange(1, 3600)]
        [int] $TimeoutSec = 100,

        [switch] $AsBytes
    )

    $client = Get-EmpowSecHttpClient
    $httpMethod = New-Object -TypeName System.Net.Http.HttpMethod -ArgumentList $Method.ToUpperInvariant()
    $request = New-Object -TypeName System.Net.Http.HttpRequestMessage -ArgumentList $httpMethod, $Uri
    $cancellation = New-Object -TypeName System.Threading.CancellationTokenSource -ArgumentList ([TimeSpan]::FromSeconds($TimeoutSec))
    $response = $null
    $contentBytes = $null

    try {
        foreach ($name in $Headers.Keys) {
            $null = $request.Headers.TryAddWithoutValidation([string] $name, [string] $Headers[$name])
        }

        if (-not [string]::IsNullOrEmpty($Body)) {
            $request.Content = New-Object -TypeName System.Net.Http.StringContent -ArgumentList $Body, ([System.Text.Encoding]::UTF8), $ContentType
        }

        # WaitAny does not throw for a faulted or cancelled task; the outcome is read from the task.
        $sendTask = $client.SendAsync($request, $cancellation.Token)
        $null = [System.Threading.Tasks.Task]::WaitAny([System.Threading.Tasks.Task[]] @($sendTask))
        if ($sendTask.IsCanceled) {
            $timeout = New-Object -TypeName System.TimeoutException -ArgumentList "The request timed out after $TimeoutSec seconds."
            return [pscustomobject]@{ StatusCode = 0; Headers = @{}; Content = ''; TransportError = $timeout }
        }
        if ($sendTask.IsFaulted) {
            $message = 'Network error: ' + $sendTask.Exception.GetBaseException().Message
            $networkError = New-Object -TypeName System.Net.Http.HttpRequestException -ArgumentList $message, $sendTask.Exception
            return [pscustomobject]@{ StatusCode = 0; Headers = @{}; Content = ''; TransportError = $networkError }
        }
        $response = $sendTask.Result

        $responseHeaders = New-Object -TypeName System.Collections.Hashtable -ArgumentList ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($header in $response.Headers) {
            $responseHeaders[$header.Key] = ($header.Value -join ', ')
        }
        $content = ''
        if ($null -ne $response.Content) {
            foreach ($header in $response.Content.Headers) {
                $responseHeaders[$header.Key] = ($header.Value -join ', ')
            }
            if ($AsBytes) { $readTask = $response.Content.ReadAsByteArrayAsync() }
            else { $readTask = $response.Content.ReadAsStringAsync() }
            $null = [System.Threading.Tasks.Task]::WaitAny([System.Threading.Tasks.Task[]] @($readTask))
            if ($readTask.IsFaulted -or $readTask.IsCanceled) {
                $readError = New-Object -TypeName System.Net.Http.HttpRequestException -ArgumentList 'Network error: the response body could not be read.'
                return [pscustomobject]@{ StatusCode = 0; Headers = $responseHeaders; Content = ''; TransportError = $readError }
            }
            if ($AsBytes) {
                $contentBytes = [byte[]] $readTask.Result
                $content = [System.Text.Encoding]::UTF8.GetString($contentBytes)
            }
            else {
                $content = $readTask.Result
            }
        }

        $result = [pscustomobject]@{
            StatusCode     = [int] $response.StatusCode
            Headers        = $responseHeaders
            Content        = $content
            TransportError = $null
        }
        if ($AsBytes) {
            if ($null -eq $contentBytes) { $contentBytes = New-Object -TypeName byte[] -ArgumentList 0 }
            $result | Add-Member -MemberType NoteProperty -Name ContentBytes -Value $contentBytes
        }
        $result
    }
    finally {
        if ($null -ne $response) { $response.Dispose() }
        $request.Dispose()
        $cancellation.Dispose()
    }
}

function Wait-EmpowSecRetryDelay {
    <#
    .SYNOPSIS
        Waits before a retry. Separate function so tests can replace the wait.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [double] $Seconds
    )

    if ($Seconds -gt 0) {
        Start-Sleep -Milliseconds ([int] [Math]::Ceiling($Seconds * 1000))
    }
}

function Get-EmpowSecRetryDelay {
    <#
    .SYNOPSIS
        Seconds to wait before retry number $Attempt: Retry-After when the server sent it (seconds or an
        HTTP date), otherwise exponential backoff (2, 4, 8, ... up to 30 seconds) with jitter.
    #>
    [CmdletBinding()]
    [OutputType([double])]
    param(
        [AllowNull()]
        [AllowEmptyString()]
        [string] $RetryAfter,

        [Parameter(Mandatory = $true)]
        [int] $Attempt
    )

    if (-not [string]::IsNullOrWhiteSpace($RetryAfter)) {
        $seconds = 0
        if ([int]::TryParse($RetryAfter.Trim(), [ref] $seconds)) {
            return [double] [Math]::Max(0, $seconds)
        }
        $date = [DateTimeOffset]::MinValue
        $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal
        if ([DateTimeOffset]::TryParse($RetryAfter.Trim(), [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref] $date)) {
            return [double] [Math]::Max(0, ($date - [DateTimeOffset]::UtcNow).TotalSeconds)
        }
    }

    $base = [Math]::Min(30, [Math]::Pow(2, $Attempt))
    $base + (Get-Random -Minimum 0.0 -Maximum 1.0)
}
