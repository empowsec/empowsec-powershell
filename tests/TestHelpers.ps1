# Shared test helpers. Dot-source in a BeforeAll block.
#
# The tests run on Pester 5 (CI) and on Pester 3.4 (shipped with Windows PowerShell 5.1), so they use plain
# assertion functions instead of Should, and an offline mock of the HTTP transport whose answers come from
# the examples in spec/empowsec-api.json. Nothing here talks to a real empowsec server.

$global:EmpowSecTestRoot = Split-Path -Parent $PSScriptRoot

function global:Import-EmpowSecTestModule {
    Get-Module -Name EmpowSec | Remove-Module -Force
    Import-Module (Join-Path $global:EmpowSecTestRoot 'EmpowSec/EmpowSec.psd1') -Force -ErrorAction Stop
}

# ---------------------------------------------------------------------------------------------------------
# Assertions
# ---------------------------------------------------------------------------------------------------------

function global:Format-EmpowSecTestValue {
    param($Value)
    if ($null -eq $Value) { return '$null' }
    if ($Value -is [string]) { return "'$Value'" }
    if ($Value -is [System.Collections.IEnumerable]) { return '@(' + ((@($Value) | ForEach-Object { Format-EmpowSecTestValue $_ }) -join ', ') + ')' }
    [string] $Value
}

function global:Assert-Equal {
    param($Expected, $Actual, [string] $Because = '')
    $expectedList = @($Expected)
    $actualList = @($Actual)
    $equal = $expectedList.Count -eq $actualList.Count
    if ($equal) {
        for ($i = 0; $i -lt $expectedList.Count; $i++) {
            if (-not [object]::Equals($expectedList[$i], $actualList[$i]) -and -not ($expectedList[$i] -eq $actualList[$i])) { $equal = $false; break }
        }
    }
    if (-not $equal) {
        throw ('Expected {0} but got {1}. {2}' -f (Format-EmpowSecTestValue $Expected), (Format-EmpowSecTestValue $Actual), $Because)
    }
}

function global:Assert-True {
    param($Condition, [string] $Because = '')
    if (-not $Condition) { throw "Expected true. $Because" }
}

function global:Assert-False {
    param($Condition, [string] $Because = '')
    if ($Condition) { throw "Expected false. $Because" }
}

function global:Assert-Null {
    param($Value, [string] $Because = '')
    if ($null -ne $Value) { throw ('Expected $null but got {0}. {1}' -f (Format-EmpowSecTestValue $Value), $Because) }
}

function global:Assert-NotNull {
    param($Value, [string] $Because = '')
    if ($null -eq $Value) { throw "Expected a value but got `$null. $Because" }
}

function global:Assert-Match {
    param([string] $Pattern, $Actual, [string] $Because = '')
    if ([string] $Actual -notmatch $Pattern) { throw ("Expected '{0}' to match '{1}'. {2}" -f $Actual, $Pattern, $Because) }
}

function global:Assert-NotMatch {
    param([string] $Pattern, $Actual, [string] $Because = '')
    if ([string] $Actual -match $Pattern) { throw ("Expected '{0}' not to match '{1}'. {2}" -f $Actual, $Pattern, $Because) }
}

function global:Assert-Throws {
    <# Runs the script block and returns the ErrorRecord it threw; fails when it did not throw. #>
    param([scriptblock] $ScriptBlock, [string] $ErrorId)
    try {
        & $ScriptBlock
    }
    catch {
        if ($ErrorId -and $_.FullyQualifiedErrorId -notlike "$ErrorId*") {
            throw ("Expected error id '{0}' but got '{1}': {2}" -f $ErrorId, $_.FullyQualifiedErrorId, $_.Exception.Message)
        }
        return $_
    }
    throw 'Expected the script block to throw.'
}

# ---------------------------------------------------------------------------------------------------------
# Spec readers
# ---------------------------------------------------------------------------------------------------------

function global:Get-EmpowSecSpecOperationFromYaml {
    <#
    Reads method, path, operationId and scopes of every operation from spec/empowsec-api.yaml with a simple
    line reader (the spec is written in a fixed layout: paths at two spaces, methods at four).
    #>
    param([string] $Path = (Join-Path $global:EmpowSecTestRoot 'spec/empowsec-api.yaml'))

    $operations = New-Object System.Collections.Generic.List[object]
    $currentPath = $null
    $current = $null
    $inPaths = $false
    $inSecurity = $false
    foreach ($line in [System.IO.File]::ReadAllLines($Path)) {
        if ($line -match '^paths:\s*$') { $inPaths = $true; continue }
        if ($inPaths -and $line -match '^\S') { break }
        if (-not $inPaths) { continue }

        if ($line -match '^  (/\S+):\s*$') { $currentPath = $Matches[1]; $current = $null; $inSecurity = $false; continue }
        if ($line -match '^    (get|post|put|patch|delete):\s*$') {
            $current = [pscustomobject]@{ Method = $Matches[1].ToUpperInvariant(); Path = $currentPath; OperationId = $null; Scopes = New-Object System.Collections.Generic.List[string] }
            $operations.Add($current)
            $inSecurity = $false
            continue
        }
        if ($null -eq $current) { continue }
        if ($line -match '^      operationId:\s*(\S+)\s*$') { $current.OperationId = $Matches[1]; continue }
        if ($line -match '^      security:\s*\[\]\s*$') { $inSecurity = $false; continue }
        if ($line -match '^      security:\s*$') { $inSecurity = $true; continue }
        if ($inSecurity) {
            if ($line -match "^        - \w+:\s*\[(.*)\]\s*$") {
                foreach ($scope in ($Matches[1] -split ',')) {
                    $clean = $scope.Trim().Trim("'").Trim('"')
                    if ($clean -and -not $current.Scopes.Contains($clean)) { $current.Scopes.Add($clean) }
                }
                continue
            }
            $inSecurity = $false
        }
    }
    $operations
}

function global:Get-EmpowSecSpecJson {
    if ($null -eq $global:EmpowSecSpecJsonCache) {
        $path = Join-Path $global:EmpowSecTestRoot 'spec/empowsec-api.json'
        $global:EmpowSecSpecJsonCache = [System.IO.File]::ReadAllText($path, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
    }
    $global:EmpowSecSpecJsonCache
}

function global:Resolve-EmpowSecSpecResponse {
    param($Spec, $Response)
    $refProperty = $Response.PSObject.Properties['$ref']
    if ($null -ne $refProperty) {
        $name = ($refProperty.Value -split '/')[-1]
        return $Spec.components.responses.$name
    }
    $Response
}

function global:Get-EmpowSecSpecExample {
    <# The first example of a response (status as string) of an operation, or $null. #>
    param($Spec, $Operation, [string] $Status)
    $responseProperty = $Operation.responses.PSObject.Properties[$Status]
    if ($null -eq $responseProperty) { return $null }
    $response = Resolve-EmpowSecSpecResponse -Spec $Spec -Response $responseProperty.Value
    if ($null -eq $response.PSObject.Properties['content']) { return $null }
    $media = $response.content.'application/json'
    if ($null -ne $media.PSObject.Properties['examples']) {
        foreach ($example in $media.examples.PSObject.Properties) { return $example.Value.value }
    }
    if ($null -ne $media.PSObject.Properties['example']) { return $media.example }
    $null
}

# ---------------------------------------------------------------------------------------------------------
# Offline mock of the HTTP transport (Send-EmpowSecHttpRequest)
# ---------------------------------------------------------------------------------------------------------

function global:Initialize-EmpowSecMockServer {
    $spec = Get-EmpowSecSpecJson
    $routes = New-Object System.Collections.Generic.List[object]
    foreach ($pathProperty in $spec.paths.PSObject.Properties) {
        $template = $pathProperty.Name
        $parameterCount = ([regex]::Matches($template, '\{[^}]+\}')).Count
        $pattern = '^' + ([regex]::Escape($template) -replace '\\\{[^}]+}', '[^/]+') + '$'
        foreach ($methodProperty in $pathProperty.Value.PSObject.Properties) {
            if (@('get', 'post', 'put', 'patch', 'delete') -notcontains $methodProperty.Name) { continue }
            $operation = $methodProperty.Value
            $status = $null
            foreach ($candidate in '200', '201', '202', '204') {
                if ($null -ne $operation.responses.PSObject.Properties[$candidate]) { $status = $candidate; break }
            }
            $routes.Add([pscustomobject]@{
                    Method         = $methodProperty.Name.ToUpperInvariant()
                    Template       = $template
                    Pattern        = $pattern
                    ParameterCount = $parameterCount
                    OperationId    = $operation.operationId
                    Status         = [int] $status
                    Example        = (Get-EmpowSecSpecExample -Spec $spec -Operation $operation -Status $status)
                })
        }
    }
    $global:EmpowSecMock = @{
        Routes   = @($routes | Sort-Object -Property ParameterCount)
        Requests = New-Object System.Collections.Generic.List[object]
        Queue    = New-Object System.Collections.Generic.List[object]
        Delays   = New-Object System.Collections.Generic.List[double]
    }
}

function global:Reset-EmpowSecMockServer {
    $global:EmpowSecMock.Requests.Clear()
    $global:EmpowSecMock.Queue.Clear()
    $global:EmpowSecMock.Delays.Clear()
}

function global:Add-EmpowSecMockResponse {
    <#
    Queues the answer to the next request. -Body is converted to JSON; -Content is sent as is; -Bytes is
    sent as is as the raw body (downloads), with Content holding the same bytes as UTF-8 text. -When
    (a script block getting the recorded request) limits the answer to matching requests.
    #>
    param(
        [int] $StatusCode = 200,
        $Body,
        [string] $Content,
        [byte[]] $Bytes,
        [hashtable] $Headers = @{},
        [scriptblock] $When,
        [switch] $Throw,
        [string] $ThrowMessage = 'Network error: connection refused'
    )
    $global:EmpowSecMock.Queue.Add([pscustomobject]@{
            StatusCode   = $StatusCode
            Body         = $Body
            Content      = $Content
            Bytes        = $Bytes
            Headers      = $Headers
            When         = $When
            Throw        = $Throw.IsPresent
            ThrowMessage = $ThrowMessage
        })
}

function global:Get-EmpowSecMockRequest {
    $global:EmpowSecMock.Requests.ToArray()
}

function global:Invoke-EmpowSecMockServer {
    param([string] $Method, [string] $Uri, [hashtable] $Headers, [string] $Body)

    $parsedUri = [System.Uri] $Uri
    $query = @{}
    if ($parsedUri.Query.Length -gt 1) {
        foreach ($pair in $parsedUri.Query.Substring(1).Split('&')) {
            $parts = $pair.Split('=', 2)
            $query[[System.Uri]::UnescapeDataString($parts[0])] = [System.Uri]::UnescapeDataString($parts[1])
        }
    }
    $bodyObject = $null
    if (-not [string]::IsNullOrEmpty($Body)) { $bodyObject = $Body | ConvertFrom-Json }
    $headerCopy = @{}
    foreach ($key in $Headers.Keys) { $headerCopy[$key] = $Headers[$key] }

    $path = $parsedUri.AbsolutePath
    $route = $null
    foreach ($candidate in $global:EmpowSecMock.Routes) {
        if ($candidate.Method -eq $Method.ToUpperInvariant() -and $path -match $candidate.Pattern) { $route = $candidate; break }
    }

    $request = [pscustomobject]@{
        Method      = $Method.ToUpperInvariant()
        Uri         = $Uri
        Path        = $path
        Query       = $query
        Headers     = $headerCopy
        Body        = $Body
        BodyObject  = $bodyObject
        OperationId = $(if ($null -ne $route) { $route.OperationId } else { $null })
    }
    $global:EmpowSecMock.Requests.Add($request)

    $responseHeaders = New-Object System.Collections.Hashtable ([System.StringComparer]::OrdinalIgnoreCase)
    $responseHeaders['Content-Type'] = 'application/json'
    $responseHeaders['X-RateLimit-Limit'] = '60'
    $responseHeaders['X-RateLimit-Remaining'] = '59'

    $scripted = $null
    foreach ($candidate in $global:EmpowSecMock.Queue) {
        if ($null -eq $candidate.When -or (& $candidate.When $request)) { $scripted = $candidate; break }
    }
    if ($null -ne $scripted) {
        $null = $global:EmpowSecMock.Queue.Remove($scripted)
        if ($scripted.Throw) {
            $transportError = New-Object System.Net.Http.HttpRequestException $scripted.ThrowMessage
            return [pscustomobject]@{ StatusCode = 0; Headers = @{}; Content = ''; TransportError = $transportError }
        }
        foreach ($key in $scripted.Headers.Keys) { $responseHeaders[$key] = [string] $scripted.Headers[$key] }
        $content = $scripted.Content
        if ($null -ne $scripted.Body) { $content = ConvertTo-Json -InputObject $scripted.Body -Depth 20 -Compress }
        $answer = [pscustomobject]@{ StatusCode = $scripted.StatusCode; Headers = $responseHeaders; Content = $content; TransportError = $null }
        if ($null -ne $scripted.Bytes) {
            $answer.Content = [System.Text.Encoding]::UTF8.GetString($scripted.Bytes)
            $answer | Add-Member -MemberType NoteProperty -Name ContentBytes -Value $scripted.Bytes
        }
        return $answer
    }

    if ($null -eq $route) {
        $content = '{"message":"Not found.","error":{"code":"NOT_FOUND","message":"Not found."}}'
        return [pscustomobject]@{ StatusCode = 404; Headers = $responseHeaders; Content = $content; TransportError = $null }
    }
    $content = ''
    if ($null -ne $route.Example) { $content = ConvertTo-Json -InputObject $route.Example -Depth 20 -Compress }
    [pscustomobject]@{ StatusCode = $route.Status; Headers = $responseHeaders; Content = $content; TransportError = $null }
}

function global:New-EmpowSecTestSecureString {
    param([string] $Value)
    $secure = New-Object System.Security.SecureString
    foreach ($character in $Value.ToCharArray()) { $secure.AppendChar($character) }
    $secure
}

function global:Connect-EmpowSecTest {
    <# Connects to the mock with an API key of the given API. #>
    param([ValidateSet('Partner', 'Company')] [string] $Api = 'Company')
    $key = 'csk_TESTKEYcompany0000000000000000'
    if ($Api -eq 'Partner') { $key = 'rsk_TESTKEYpartner0000000000000000' }
    Connect-EmpowSec -ApiKey (New-EmpowSecTestSecureString $key) -BaseUri 'https://api.example.test'
}
