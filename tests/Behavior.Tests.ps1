# Behaviour of the cmdlets against the offline mock: authentication, requests, paging, errors, retries,
# ShouldProcess, request bodies, output objects and the bulk import.

Describe 'empowsec module behaviour' {
    BeforeAll {
        . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
        Import-EmpowSecTestModule
        Initialize-EmpowSecMockServer
        Mock -ModuleName EmpowSec Send-EmpowSecHttpRequest { Invoke-EmpowSecMockServer -Method $Method -Uri $Uri -Headers $Headers -Body $Body }
        Mock -ModuleName EmpowSec Wait-EmpowSecRetryDelay { $global:EmpowSecMock.Delays.Add($Seconds) }

        $companyKey = 'csk_TESTKEYcompany0000000000000000'
        $envNames = 'EMPOWSEC_API_KEY', 'EMPOWSEC_CLIENT_ID', 'EMPOWSEC_CLIENT_SECRET', 'EMPOWSEC_API', 'EMPOWSEC_BASE_URL'
        $savedEnv = @{}
        foreach ($name in $envNames) {
            $savedEnv[$name] = [System.Environment]::GetEnvironmentVariable($name)
            [System.Environment]::SetEnvironmentVariable($name, $null)
        }

        function global:Get-EmpowSecTestUserPage {
            param([int] $Page, [int] $LastPage, [int] $PerPage, [int] $Total)
            $users = for ($i = 1; $i -le $PerPage; $i++) {
                $id = (($Page - 1) * $PerPage) + $i
                if ($id -gt $Total) { break }
                @{ id = $id; name = "User $id"; email = "user$id@example.com"; is_active = $true; role = 'End User'; job_title = $null; department = $null; office_location = $null; created_at = '2026-11-29T10:00:00+00:00' }
            }
            @{ data = @($users); meta = @{ current_page = $Page; last_page = $LastPage; per_page = $PerPage; total = $Total } }
        }
    }

    AfterAll {
        foreach ($name in $envNames) { [System.Environment]::SetEnvironmentVariable($name, $savedEnv[$name]) }
        Get-Module -Name EmpowSec | Remove-Module -Force
    }

    BeforeEach {
        Reset-EmpowSecMockServer
        Disconnect-EmpowSec
    }

    Context 'Connect-EmpowSec' {
        It 'takes the API from the API key prefix and sends the key as a bearer token' {
            Connect-EmpowSecTest -Api Company
            $connection = Get-EmpowSecConnection
            Assert-Equal 'Company' $connection.Api
            Assert-Equal 'ApiKey' $connection.AuthMethod
            Assert-Equal 'https://api.example.test' $connection.BaseUri
            Assert-Equal 'EmpowSec.Connection' $connection.PSObject.TypeNames[0]
            Assert-NotMatch 'csk_' ($connection | Out-String) 'The connection view must not show the key.'

            $null = Get-EmpowSecUser
            $request = @(Get-EmpowSecMockRequest)[0]
            Assert-Equal "Bearer $companyKey" $request.Headers['Authorization']
            Assert-Equal 'application/json' $request.Headers['Accept']
            Assert-Match '^EmpowSec-PowerShell/0\.1\.1 PowerShell/' $request.Headers['User-Agent']

            Disconnect-EmpowSec
            Connect-EmpowSecTest -Api Partner
            Assert-Equal 'Partner' (Get-EmpowSecConnection).Api
        }

        It 'refuses an API key of the other API' {
            $null = Assert-Throws { Connect-EmpowSec -Api Partner -ApiKey (New-EmpowSecTestSecureString $companyKey) -BaseUri 'https://api.example.test' } -ErrorId 'ApiMismatch'
            Assert-Null (Get-EmpowSecConnection)
        }

        It 'reads the API key from EMPOWSEC_API_KEY' {
            try {
                $env:EMPOWSEC_API_KEY = $companyKey
                $env:EMPOWSEC_BASE_URL = 'https://env.example.test'
                Connect-EmpowSec
                Assert-Equal 'Company' (Get-EmpowSecConnection).Api
                Assert-Equal 'https://env.example.test' (Get-EmpowSecConnection).BaseUri
            }
            finally {
                $env:EMPOWSEC_API_KEY = $null
                $env:EMPOWSEC_BASE_URL = $null
            }
        }

        It 'fails without any credential' {
            $null = Assert-Throws { Connect-EmpowSec -BaseUri 'https://api.example.test' } -ErrorId 'MissingCredential'
        }

        It 'refuses plain HTTP except for localhost' {
            $null = Assert-Throws { Connect-EmpowSec -ApiKey (New-EmpowSecTestSecureString $companyKey) -BaseUri 'http://api.example.test' } -ErrorId 'InsecureBaseUri'
            Connect-EmpowSec -ApiKey (New-EmpowSecTestSecureString $companyKey) -BaseUri 'http://127.0.0.1:8080'
            Assert-Equal 'http://127.0.0.1:8080' (Get-EmpowSecConnection).BaseUri
        }

        It 'gets an OAuth token with the client credentials from the environment' {
            try {
                $env:EMPOWSEC_CLIENT_ID = 'example-client-id'
                $env:EMPOWSEC_CLIENT_SECRET = 'EXAMPLE-client-secret'
                $env:EMPOWSEC_API = 'company'
                Connect-EmpowSec -BaseUri 'https://api.example.test' -Scope 'users:read', 'training:read'
            }
            finally {
                $env:EMPOWSEC_CLIENT_ID = $null
                $env:EMPOWSEC_CLIENT_SECRET = $null
                $env:EMPOWSEC_API = $null
            }
            $token = @(Get-EmpowSecMockRequest)[0]
            Assert-Equal 'POST' $token.Method
            Assert-Equal '/api/v1/company/oauth/token' $token.Path
            Assert-False $token.Headers.ContainsKey('Authorization') 'The token request is sent without Authorization.'
            Assert-Equal 'client_credentials' $token.BodyObject.grant_type
            Assert-Equal 'example-client-id' $token.BodyObject.client_id
            Assert-Equal 'EXAMPLE-client-secret' $token.BodyObject.client_secret
            Assert-Equal 'users:read training:read' $token.BodyObject.scope

            $connection = Get-EmpowSecConnection
            Assert-Equal 'OAuth' $connection.AuthMethod
            Assert-Equal 'Company' $connection.Api
            Assert-Equal @('users:read', 'training:read', 'phishing:read') $connection.Scope
            Assert-True ($connection.TokenExpiresAt -gt [DateTime]::UtcNow.AddHours(23))

            $null = Get-EmpowSecUser
            $users = @(Get-EmpowSecMockRequest)[1]
            Assert-Match '^Bearer cst_EXAMPLEtoken' $users.Headers['Authorization']
        }

        It 'accepts the OAuth client as a PSCredential' {
            $credential = New-Object System.Management.Automation.PSCredential ('example-client-id', (New-EmpowSecTestSecureString 'EXAMPLE-client-secret'))
            Connect-EmpowSec -Api Partner -Credential $credential -BaseUri 'https://api.example.test'
            $token = @(Get-EmpowSecMockRequest)[0]
            Assert-Equal '/api/v1/reseller/oauth/token' $token.Path
            Assert-Equal 'example-client-id' $token.BodyObject.client_id
            Assert-False ($token.BodyObject.PSObject.Properties.Name -contains 'scope') 'No scope is sent without -Scope.'
        }

        It 'stops with the OAuth error when the client is refused' {
            Add-EmpowSecMockResponse -StatusCode 401 -Body @{ error = 'invalid_client'; error_description = 'Client authentication failed' }
            $record = Assert-Throws { Connect-EmpowSec -Api Company -ClientId 'wrong' -ClientSecret (New-EmpowSecTestSecureString 'wrong') -BaseUri 'https://api.example.test' } -ErrorId 'invalid_client'
            Assert-Equal 401 $record.TargetObject.StatusCode
            Assert-Match 'Client authentication failed' $record.Exception.Message
            Assert-Null (Get-EmpowSecConnection)
        }

        It 'renews the OAuth token shortly before it expires' {
            Connect-EmpowSec -Api Company -ClientId 'example-client-id' -ClientSecret (New-EmpowSecTestSecureString 'secret') -BaseUri 'https://api.example.test'
            & (Get-Module EmpowSec) { $script:EmpowSecConnection.TokenExpiresAt = [DateTime]::UtcNow.AddSeconds(30) }
            $null = Get-EmpowSecUser
            $paths = @(Get-EmpowSecMockRequest | ForEach-Object { $_.Path })
            Assert-Equal @('/api/v1/company/oauth/token', '/api/v1/company/oauth/token', '/api/v1/company/users') $paths
        }

        It 'renews the OAuth token once when the API refuses it with 401' {
            Connect-EmpowSec -Api Company -ClientId 'example-client-id' -ClientSecret (New-EmpowSecTestSecureString 'secret') -BaseUri 'https://api.example.test'
            Add-EmpowSecMockResponse -StatusCode 401 -Body @{ error = @{ code = 'UNAUTHORIZED'; message = 'Invalid or expired credentials' } } -When { param($request) $request.Path -eq '/api/v1/company/users' }
            $users = @(Get-EmpowSecUser)
            Assert-Equal 1 $users.Count
            $paths = @(Get-EmpowSecMockRequest | ForEach-Object { $_.Path })
            Assert-Equal @('/api/v1/company/oauth/token', '/api/v1/company/users', '/api/v1/company/oauth/token', '/api/v1/company/users') $paths
        }

        It 'does not renew an API key on 401' {
            Connect-EmpowSecTest
            Add-EmpowSecMockResponse -StatusCode 401 -Body @{ error = @{ code = 'UNAUTHORIZED'; message = 'Invalid or expired credentials' } }
            $errors = $null
            $null = Get-EmpowSecUser -ErrorVariable errors -ErrorAction SilentlyContinue
            Assert-Equal 1 @(Get-EmpowSecMockRequest).Count
            Assert-Equal 'UNAUTHORIZED,Get-EmpowSecUser' $errors[0].FullyQualifiedErrorId
            Assert-Equal 'AuthenticationError' ([string] $errors[0].CategoryInfo.Category)
        }

        It 'forgets the credential on Disconnect-EmpowSec' {
            Connect-EmpowSecTest
            Disconnect-EmpowSec
            Assert-Null (Get-EmpowSecConnection)
            $null = Assert-Throws { Get-EmpowSecUser } -ErrorId 'NotConnected'
        }

        It 'stops a cmdlet of the other API with WrongApi' {
            Connect-EmpowSecTest -Api Company
            $record = Assert-Throws { Get-EmpowSecCompany } -ErrorId 'WrongApi'
            Assert-Match 'Partner API' $record.Exception.Message
            Assert-Equal 0 @(Get-EmpowSecMockRequest).Count
        }
    }

    Context 'Requests and logging' {
        It 'writes the method and URL to the verbose stream, never the key' {
            Connect-EmpowSecTest
            $verbose = Get-EmpowSecUser -Search 'jane doe' -Verbose 4>&1 | Where-Object { $_ -is [System.Management.Automation.VerboseRecord] }
            $text = ($verbose | ForEach-Object { $_.Message }) -join "`n"
            Assert-Match 'GET https://api\.example\.test/api/v1/company/users\?search=jane%20doe&page=1' $text
            Assert-NotMatch 'csk_' $text
        }

        It 'redacts the Authorization header in the debug stream' {
            Connect-EmpowSecTest
            $previous = $global:DebugPreference
            try {
                $global:DebugPreference = 'Continue'
                $debugRecords = Get-EmpowSecUser 5>&1 | Where-Object { $_ -is [System.Management.Automation.DebugRecord] }
            }
            finally {
                $global:DebugPreference = $previous
            }
            $text = ($debugRecords | ForEach-Object { $_.Message }) -join "`n"
            Assert-Match 'Authorization: \[redacted\]' $text
            Assert-NotMatch 'csk_' $text
        }

        It 'sends filters as query values with booleans as true/false' {
            Connect-EmpowSecTest
            $null = Get-EmpowSecUser -Role 'End User' -Department 'Finance' -Active $false -PerPage 50 -Page 2
            $request = @(Get-EmpowSecMockRequest)[0]
            Assert-Equal 'End User' $request.Query['role']
            Assert-Equal 'Finance' $request.Query['department']
            Assert-Equal 'false' $request.Query['active']
            Assert-Equal '2' $request.Query['page']
            Assert-Equal '50' $request.Query['per_page']
        }

        It 'records the rate limit headers on the connection' {
            Connect-EmpowSecTest
            Add-EmpowSecMockResponse -Body (Get-EmpowSecTestUserPage -Page 1 -LastPage 1 -PerPage 20 -Total 1) -Headers @{ 'X-RateLimit-Limit' = '60'; 'X-RateLimit-Remaining' = '17' }
            $null = Get-EmpowSecUser
            Assert-Equal 17 (Get-EmpowSecConnection).RateLimitRemaining
        }

        It 'sends date ranges as YYYY-MM-DD' {
            Connect-EmpowSecTest -Api Partner
            $null = Get-EmpowSecTrainingReport -StartDate '2026-09-01' -EndDate '2026-11-30'
            $request = @(Get-EmpowSecMockRequest)[0]
            Assert-Equal '/api/v1/reseller/reports/training' $request.Path
            Assert-Equal '2026-09-01' $request.Query['start_date']
            Assert-Equal '2026-11-30' $request.Query['end_date']
        }

        It 'sends governance evidence filters, a timestamp for -To with a time and the hash of -ActorEmail' {
            Connect-EmpowSecTest
            $null = Get-EmpowSecGovernanceEvidence -From '2026-11-01' -To '2026-12-01' -EventType 'mail.quarantine.released' -Limit 250
            $request = @(Get-EmpowSecMockRequest)[0]
            Assert-Equal '2026-11-01' $request.Query['from']
            Assert-Equal '2026-12-01' $request.Query['to']
            Assert-Equal 'mail.quarantine.released' $request.Query['event_type']
            Assert-Equal '250' $request.Query['limit']

            Reset-EmpowSecMockServer
            $withTime = New-Object DateTime (2026, 12, 1, 15, 30, 0, [DateTimeKind]::Utc)
            $null = Get-EmpowSecGovernanceEvidence -To $withTime -ActorEmail ' Jane@Example.com '
            $request = @(Get-EmpowSecMockRequest)[0]
            Assert-Equal '2026-12-01T15:30:00Z' $request.Query['to']
            # SHA-256 of "jane@example.com"
            $sha = [System.Security.Cryptography.SHA256]::Create()
            $expected = -join ($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes('jane@example.com')) | ForEach-Object { $_.ToString('x2') })
            Assert-Equal $expected $request.Query['actor_email_hash']
        }
    }

    Context 'Paging' {
        It 'returns one page by default' {
            Connect-EmpowSecTest
            Add-EmpowSecMockResponse -Body (Get-EmpowSecTestUserPage -Page 1 -LastPage 3 -PerPage 20 -Total 50)
            $users = @(Get-EmpowSecUser)
            Assert-Equal 20 $users.Count
            $requests = @(Get-EmpowSecMockRequest)
            Assert-Equal 1 $requests.Count
            Assert-Equal '1' $requests[0].Query['page']
            Assert-False $requests[0].Query.ContainsKey('per_page')
        }

        It 'reads every page with -All' {
            Connect-EmpowSecTest
            Add-EmpowSecMockResponse -Body (Get-EmpowSecTestUserPage -Page 1 -LastPage 3 -PerPage 100 -Total 250)
            Add-EmpowSecMockResponse -Body (Get-EmpowSecTestUserPage -Page 2 -LastPage 3 -PerPage 100 -Total 250)
            Add-EmpowSecMockResponse -Body (Get-EmpowSecTestUserPage -Page 3 -LastPage 3 -PerPage 100 -Total 250)
            $users = @(Get-EmpowSecUser -All)
            Assert-Equal 250 $users.Count
            Assert-Equal 250 $users[-1].id
            $requests = @(Get-EmpowSecMockRequest)
            Assert-Equal @('1', '2', '3') @($requests | ForEach-Object { $_.Query['page'] })
            Assert-Equal @('100', '100', '100') @($requests | ForEach-Object { $_.Query['per_page'] })
        }

        It 'stops reading pages once -First items are written' {
            Connect-EmpowSecTest
            Add-EmpowSecMockResponse -Body (Get-EmpowSecTestUserPage -Page 1 -LastPage 5 -PerPage 2 -Total 10)
            Add-EmpowSecMockResponse -Body (Get-EmpowSecTestUserPage -Page 2 -LastPage 5 -PerPage 2 -Total 10)
            $users = @(Get-EmpowSecUser -First 3 -PerPage 2)
            Assert-Equal @(1, 2, 3) @($users | ForEach-Object { $_.id })
            Assert-Equal 2 @(Get-EmpowSecMockRequest).Count
        }

        It 'starts at the right page with -Skip' {
            Connect-EmpowSecTest
            Add-EmpowSecMockResponse -Body (Get-EmpowSecTestUserPage -Page 2 -LastPage 5 -PerPage 2 -Total 10)
            Add-EmpowSecMockResponse -Body (Get-EmpowSecTestUserPage -Page 3 -LastPage 5 -PerPage 2 -Total 10)
            $users = @(Get-EmpowSecUser -Skip 3 -First 2 -PerPage 2)
            Assert-Equal @(4, 5) @($users | ForEach-Object { $_.id })
            Assert-Equal @('2', '3') @(Get-EmpowSecMockRequest | ForEach-Object { $_.Query['page'] })
        }

        It 'writes the total with -IncludeTotalCount' {
            Connect-EmpowSecTest
            Add-EmpowSecMockResponse -Body (Get-EmpowSecTestUserPage -Page 1 -LastPage 5 -PerPage 2 -Total 10)
            $output = @(Get-EmpowSecUser -First 1 -PerPage 2 -IncludeTotalCount)
            Assert-Equal 2 $output.Count
            Assert-Match 'Total count: 10' ($output[0] | Out-String)
        }
    }

    Context 'Errors' {
        It 'writes a non-terminating error carrying the API error code' {
            Connect-EmpowSecTest
            Add-EmpowSecMockResponse -StatusCode 403 -Body @{ error = @{ code = 'FORBIDDEN'; message = 'Missing required scope: users:read' } }
            $errors = $null
            $users = Get-EmpowSecUser -ErrorVariable errors -ErrorAction SilentlyContinue
            Assert-Null $users
            Assert-Equal 1 $errors.Count
            $record = $errors[0]
            Assert-Equal 'FORBIDDEN,Get-EmpowSecUser' $record.FullyQualifiedErrorId
            Assert-Equal 'PermissionDenied' ([string] $record.CategoryInfo.Category)
            Assert-Equal 'EmpowSec.ApiError' $record.TargetObject.PSObject.TypeNames[0]
            Assert-Equal 403 $record.TargetObject.StatusCode
            Assert-Equal 'FORBIDDEN' $record.TargetObject.Code
            Assert-Equal 'GET' $record.TargetObject.Method
            Assert-Equal 'FORBIDDEN' $record.Exception.Data['EmpowSec.ErrorCode']
            Assert-Match "scope 'users:read'" $record.ErrorDetails.RecommendedAction
            Assert-Match 'empowsec API error FORBIDDEN \(HTTP 403\): Missing required scope: users:read' $record.ToString()
        }

        It 'throws with -ErrorAction Stop' {
            Connect-EmpowSecTest
            Add-EmpowSecMockResponse -StatusCode 404 -Body @{ message = 'User not found in this company.'; error = @{ code = 'NOT_FOUND'; message = 'User not found in this company.' } }
            $record = Assert-Throws { Get-EmpowSecUser -Id 999 -ErrorAction Stop } -ErrorId 'NOT_FOUND'
            Assert-Equal 'ObjectNotFound' ([string] $record.CategoryInfo.Category)
        }

        It 'lists the fields of a Company API validation error' {
            Connect-EmpowSecTest
            Add-EmpowSecMockResponse -StatusCode 422 -Body @{
                message = 'The email field must be a valid email address.'
                errors  = @{ email = @('The email field must be a valid email address.') }
                error   = @{ code = 'VALIDATION_ERROR'; message = 'The email field must be a valid email address.' }
            }
            $errors = $null
            $null = New-EmpowSecUser -Name 'Jane Example' -Email 'not-an-address' -ErrorVariable errors -ErrorAction SilentlyContinue
            $record = $errors[0]
            Assert-Equal 'VALIDATION_ERROR,New-EmpowSecUser' $record.FullyQualifiedErrorId
            Assert-Equal 'InvalidData' ([string] $record.CategoryInfo.Category)
            Assert-Match 'email: The email field must be a valid email address\.' $record.Exception.Message
            Assert-NotNull $record.TargetObject.Errors.email
        }

        It 'lists the fields of a Partner API validation error and keeps error.details' {
            Connect-EmpowSecTest -Api Partner
            Add-EmpowSecMockResponse -StatusCode 422 -Body @{
                message = 'Insufficient seats available in your pool.'
                error   = @{ code = 'INSUFFICIENT_SEATS'; message = 'Insufficient seats available in your pool.'; details = @{ available = 10; requested_increase = 20 } }
            }
            $errors = $null
            Set-EmpowSecCompany -Id 101 -SeatLimit 500 -ErrorVariable errors -ErrorAction SilentlyContinue
            $record = $errors[0]
            Assert-Equal 'INSUFFICIENT_SEATS,Set-EmpowSecCompany' $record.FullyQualifiedErrorId
            Assert-Equal 10 $record.TargetObject.Details.available
            Assert-Equal 20 $record.TargetObject.Details.requested_increase

            Reset-EmpowSecMockServer
            Add-EmpowSecMockResponse -StatusCode 422 -Body @{
                message = 'The seat limit type field is required.'
                error   = @{ code = 'VALIDATION_ERROR'; message = 'The given data was invalid.'; details = @{ seat_limit_type = @('The seat limit type field is required.') } }
            }
            $errors = $null
            $null = New-EmpowSecCompany -Name 'Example' -ContactEmail 'it@example.com' -SeatLimitType hard -ErrorVariable errors -ErrorAction SilentlyContinue
            Assert-Match 'seat_limit_type: The seat limit type field is required\.' $errors[0].Exception.Message
        }

        It 'uses HTTP_<status> when the body has no error code' {
            Connect-EmpowSecTest
            Add-EmpowSecMockResponse -StatusCode 422 -Body @{ message = 'The email has already been taken.'; errors = @{ email = @('The email has already been taken.') } }
            $errors = $null
            $null = New-EmpowSecUser -Name 'Jane Example' -Email 'jane@example.com' -ErrorVariable errors -ErrorAction SilentlyContinue
            Assert-Equal 'HTTP_422,New-EmpowSecUser' $errors[0].FullyQualifiedErrorId
            Assert-Match 'The email has already been taken' $errors[0].Exception.Message
        }

        It 'continues with the next pipeline item after an error' {
            Connect-EmpowSecTest
            Add-EmpowSecMockResponse -StatusCode 404 -Body @{ error = @{ code = 'NOT_FOUND'; message = 'User not found in this company.' } } -When { param($request) $request.Path -eq '/api/v1/company/users/1' }
            $errors = $null
            $users = @(1, 42 | ForEach-Object { [pscustomobject]@{ id = $_ } } | Get-EmpowSecUser -ErrorVariable errors -ErrorAction SilentlyContinue)
            Assert-Equal 1 $users.Count
            Assert-Equal 42 $users[0].id
            Assert-Equal 1 $errors.Count
        }
    }

    Context 'Retries' {
        It 'waits for Retry-After on 429 and retries' {
            Connect-EmpowSecTest
            Add-EmpowSecMockResponse -StatusCode 429 -Headers @{ 'Retry-After' = '7' } -Body @{ message = 'Too many requests. Please try again later.'; error = @{ code = 'TOO_MANY_REQUESTS'; message = 'Too many requests. Please try again later.' } }
            $users = @(Get-EmpowSecUser)
            Assert-Equal 1 $users.Count
            Assert-Equal 2 @(Get-EmpowSecMockRequest).Count
            Assert-Equal @(7) $global:EmpowSecMock.Delays.ToArray()
        }

        It 'gives up after MaximumRetryCount and reports TOO_MANY_REQUESTS with Retry-After' {
            Connect-EmpowSecTest
            for ($i = 0; $i -lt 4; $i++) {
                Add-EmpowSecMockResponse -StatusCode 429 -Headers @{ 'Retry-After' = '1' } -Body @{ error = @{ code = 'TOO_MANY_REQUESTS'; message = 'Too many requests. Please try again later.' } }
            }
            $errors = $null
            $null = Get-EmpowSecUser -ErrorVariable errors -ErrorAction SilentlyContinue
            Assert-Equal 4 @(Get-EmpowSecMockRequest).Count
            Assert-Equal 'TOO_MANY_REQUESTS,Get-EmpowSecUser' $errors[0].FullyQualifiedErrorId
            Assert-Equal 'LimitsExceeded' ([string] $errors[0].CategoryInfo.Category)
            Assert-Equal '1' $errors[0].TargetObject.RetryAfter
        }

        It 'does not wait longer than MaximumRetryDelaySec' {
            Connect-EmpowSec -ApiKey (New-EmpowSecTestSecureString $companyKey) -BaseUri 'https://api.example.test' -MaximumRetryDelaySec 30
            Add-EmpowSecMockResponse -StatusCode 429 -Headers @{ 'Retry-After' = '3600' } -Body @{ error = @{ code = 'TOO_MANY_REQUESTS'; message = 'Too many requests.' } }
            $errors = $null
            $null = Get-EmpowSecUser -ErrorVariable errors -ErrorAction SilentlyContinue
            Assert-Equal 1 @(Get-EmpowSecMockRequest).Count
            Assert-Equal 0 $global:EmpowSecMock.Delays.Count
            Assert-Equal 'TOO_MANY_REQUESTS,Get-EmpowSecUser' $errors[0].FullyQualifiedErrorId
        }

        It 'retries a GET after 500 with backoff' {
            Connect-EmpowSecTest
            Add-EmpowSecMockResponse -StatusCode 500 -Content 'Server Error'
            Add-EmpowSecMockResponse -StatusCode 502 -Content 'Bad Gateway'
            $users = @(Get-EmpowSecUser)
            Assert-Equal 1 $users.Count
            Assert-Equal 3 @(Get-EmpowSecMockRequest).Count
            $delays = $global:EmpowSecMock.Delays.ToArray()
            Assert-True ($delays[0] -ge 2 -and $delays[0] -lt 3) "First backoff was $($delays[0])."
            Assert-True ($delays[1] -ge 4 -and $delays[1] -lt 5) "Second backoff was $($delays[1])."
        }

        It 'never retries a POST after 500' {
            Connect-EmpowSecTest
            Add-EmpowSecMockResponse -StatusCode 500 -Content 'Server Error'
            $errors = $null
            $null = New-EmpowSecUser -Name 'Jane Example' -Email 'jane@example.com' -ErrorVariable errors -ErrorAction SilentlyContinue
            Assert-Equal 1 @(Get-EmpowSecMockRequest).Count
            Assert-Equal 1 $errors.Count
            Assert-Equal 'HTTP_500,New-EmpowSecUser' $errors[0].FullyQualifiedErrorId
            Assert-Equal 'ResourceUnavailable' ([string] $errors[0].CategoryInfo.Category)
        }

        It 'retries a POST after 503 and 429' {
            Connect-EmpowSecTest
            Add-EmpowSecMockResponse -StatusCode 503 -Content ''
            Add-EmpowSecMockResponse -StatusCode 429 -Headers @{ 'Retry-After' = '2' } -Content ''
            $user = New-EmpowSecUser -Name 'Jane Example' -Email 'jane@example.com'
            Assert-Equal 42 $user.id
            Assert-Equal 3 @(Get-EmpowSecMockRequest).Count
        }

        It 'retries a GET after a network error but not a POST' {
            Connect-EmpowSecTest
            Add-EmpowSecMockResponse -Throw
            $users = @(Get-EmpowSecUser)
            Assert-Equal 1 $users.Count
            Assert-Equal 2 @(Get-EmpowSecMockRequest).Count

            Reset-EmpowSecMockServer
            Add-EmpowSecMockResponse -Throw
            $errors = $null
            $null = New-EmpowSecUser -Name 'Jane Example' -Email 'jane@example.com' -ErrorVariable errors -ErrorAction SilentlyContinue
            Assert-Equal 1 @(Get-EmpowSecMockRequest).Count
            Assert-Equal 1 $errors.Count
            Assert-Equal 'TransportError,New-EmpowSecUser' $errors[0].FullyQualifiedErrorId
            Assert-Equal 'ConnectionError' ([string] $errors[0].CategoryInfo.Category)
        }

        It 'does not retry with -MaximumRetryCount 0' {
            Connect-EmpowSec -ApiKey (New-EmpowSecTestSecureString $companyKey) -BaseUri 'https://api.example.test' -MaximumRetryCount 0
            Add-EmpowSecMockResponse -StatusCode 429 -Headers @{ 'Retry-After' = '1' } -Body @{ error = @{ code = 'TOO_MANY_REQUESTS'; message = 'Too many requests.' } }
            $null = Get-EmpowSecUser -ErrorAction SilentlyContinue
            Assert-Equal 1 @(Get-EmpowSecMockRequest).Count
        }
    }

    Context 'ShouldProcess' {
        It 'sends nothing with -WhatIf' {
            Connect-EmpowSecTest
            Remove-EmpowSecUser -Id 42 -WhatIf
            $null = New-EmpowSecUser -Name 'Jane Example' -Email 'jane@example.com' -WhatIf
            Set-EmpowSecUser -Id 42 -Department 'Finance' -WhatIf
            $null = Import-EmpowSecUser -InputObject @(@{ name = 'Jane Example'; email = 'jane@example.com' }) -WhatIf
            $null = New-EmpowSecEvidenceExport -WhatIf
            $null = New-EmpowSecSiemConnector -Name 'Example' -Type webhook -EndpointUrl 'https://soc.example.com/hooks/abc' -WhatIf
            Set-EmpowSecSiemConnector -Id 7 -EndpointUrl 'https://soc.example.com/hooks/new' -WhatIf
            Remove-EmpowSecSiemConnector -Id 7 -WhatIf
            Suspend-EmpowSecSiemConnector -Id 7 -WhatIf
            Resume-EmpowSecSiemConnector -Id 7 -WhatIf
            $null = Test-EmpowSecSiemConnector -Id 7 -WhatIf
            $null = Restart-EmpowSecSiemDelivery -ConnectorId 7 -WhatIf
            $null = Save-EmpowSecEvidenceExport -Id 16 -Path (Join-Path $TestDrive 'whatif.json') -WhatIf
            Assert-False (Test-Path (Join-Path $TestDrive 'whatif.json'))
            Disconnect-EmpowSec
            Connect-EmpowSecTest -Api Partner
            Remove-EmpowSecCompany -Id 101 -WhatIf
            Suspend-EmpowSecCompany -Id 101 -Reason 'Example' -WhatIf
            Remove-EmpowSecDeadAccount -Id 42 -WhatIf
            Assert-Equal 0 @(Get-EmpowSecMockRequest).Count
        }

        It 'deletes with -Confirm:$false' {
            Connect-EmpowSecTest
            Remove-EmpowSecUser -Id 42 -Confirm:$false
            $request = @(Get-EmpowSecMockRequest)[0]
            Assert-Equal 'DELETE' $request.Method
            Assert-Equal '/api/v1/company/users/42' $request.Path
        }

        It 'refuses an update without fields' {
            Connect-EmpowSecTest
            $errors = $null
            Set-EmpowSecUser -Id 42 -ErrorVariable errors -ErrorAction SilentlyContinue
            Assert-Equal 'NothingToChange,Set-EmpowSecUser' $errors[0].FullyQualifiedErrorId
            Assert-Equal 0 @(Get-EmpowSecMockRequest).Count
        }
    }

    Context 'Request bodies' {
        It 'sends only the given fields, null for cleared ones and booleans as JSON booleans' {
            Connect-EmpowSecTest
            Set-EmpowSecUser -Id 42 -JobTitle '' -Department 'Finance' -Active $false
            $request = @(Get-EmpowSecMockRequest)[0]
            Assert-Equal 'PUT' $request.Method
            Assert-Equal '{"job_title":null,"department":"Finance","is_active":false}' $request.Body
        }

        It 'creates a company user with the password, the default role and active state' {
            Connect-EmpowSecTest -Api Partner
            $user = New-EmpowSecCompanyUser -CompanyId 101 -Name 'Jane Example' -Email 'jane@example.com' -Password (New-EmpowSecTestSecureString 'Example-Passw0rd') -Department 'Finance'
            $request = @(Get-EmpowSecMockRequest)[0]
            Assert-Equal '/api/v1/reseller/companies/101/users' $request.Path
            Assert-Equal 'Example-Passw0rd' $request.BodyObject.password
            Assert-Equal 'End User' $request.BodyObject.role
            Assert-Equal $true $request.BodyObject.is_active
            Assert-Equal 'Finance' $request.BodyObject.department
            Assert-Equal 101 $user.CompanyId
        }

        It 'creates a company user with send_invite and without a password unless given' {
            Connect-EmpowSecTest
            $null = New-EmpowSecUser -Name 'Jane Example' -Email 'jane@example.com' -OfficeLocation 'Berlin' -SendInvite
            $body = @(Get-EmpowSecMockRequest)[0].BodyObject
            Assert-Equal $true $body.send_invite
            Assert-Equal 'End User' $body.role
            Assert-Equal 'Berlin' $body.office_location
            Assert-False ($body.PSObject.Properties.Name -contains 'password')
            Assert-False ($body.PSObject.Properties.Name -contains 'is_active')
        }

        It 'creates a company and sends the evidence export filters' {
            Connect-EmpowSecTest -Api Partner
            $company = New-EmpowSecCompany -Name 'Example Corp' -ContactEmail 'it-admin@example.com' -SeatLimitType unlimited
            Assert-Equal '{"name":"Example Corp","contact_email":"it-admin@example.com","seat_limit_type":"unlimited"}' @(Get-EmpowSecMockRequest)[0].Body
            Assert-Equal 'EmpowSec.Company' $company.PSObject.TypeNames[0]

            Disconnect-EmpowSec
            Reset-EmpowSecMockServer
            Connect-EmpowSecTest
            $export = New-EmpowSecEvidenceExport -From '2026-11-01' -To '2026-12-01' -PackId 3
            Assert-Equal '{"from":"2026-11-01","to":"2026-12-01","pack_id":3}' @(Get-EmpowSecMockRequest)[0].Body
            Assert-Equal 'ready' $export.status

            Reset-EmpowSecMockServer
            $null = New-EmpowSecEvidenceExport -From ([datetime]::new(2026, 12, 1, 10, 0, 0, [DateTimeKind]::Utc)) -To '2026-12-01'
            Assert-Equal '{"from":"2026-12-01T10:00:00Z","to":"2026-12-01"}' @(Get-EmpowSecMockRequest)[0].Body
            Assert-Equal 'ready' $export.status
        }

        It 'sends the suspension reason and seat changes' {
            Connect-EmpowSecTest -Api Partner
            Suspend-EmpowSecCompany -Id 101 -Reason 'Contract on hold.' -Force
            Set-EmpowSecCompanySeat -CompanyId 101 -SeatLimitType soft -SeatLimit 75
            $requests = @(Get-EmpowSecMockRequest)
            Assert-Equal '{"reason":"Contract on hold."}' $requests[0].Body
            Assert-Equal '{"seat_limit":75,"seat_limit_type":"soft"}' $requests[1].Body
        }
    }

    Context 'Output objects and the pipeline' {
        It 'types the objects and turns top-level timestamps into UTC DateTime values' {
            Connect-EmpowSecTest
            $user = @(Get-EmpowSecUser)[0]
            Assert-Equal 'EmpowSec.User' $user.PSObject.TypeNames[0]
            Assert-True ($user.created_at -is [datetime]) 'created_at is a DateTime.'
            Assert-Equal ([DateTimeKind]::Utc) $user.created_at.Kind
            Assert-Equal (New-Object DateTime (2026, 11, 29, 10, 0, 0, [DateTimeKind]::Utc)) $user.created_at

            $detail = Get-EmpowSecUser -Id 42
            Assert-Equal 'EmpowSec.UserDetail' $detail.PSObject.TypeNames[0]
            Assert-Equal 34 $detail.risk_score
            Assert-Equal 75.0 $detail.training_summary.completion_rate
        }

        It 'sends include_summary=false with -ExcludeSummary' {
            Connect-EmpowSecTest
            $null = Get-EmpowSecUser -Id 42 -ExcludeSummary
            Assert-Equal 'false' @(Get-EmpowSecMockRequest)[0].Query['include_summary']
        }

        It 'pipes companies into company users and users into changes' {
            Connect-EmpowSecTest -Api Partner
            $users = @(Get-EmpowSecCompany | Get-EmpowSecCompanyUser)
            Assert-Equal 1 $users.Count
            Assert-Equal 101 $users[0].CompanyId
            Assert-Equal 'EmpowSec.CompanyUser' $users[0].PSObject.TypeNames[0]

            Reset-EmpowSecMockServer
            $users | Set-EmpowSecCompanyUser -Department 'Sales'
            $request = @(Get-EmpowSecMockRequest)[0]
            Assert-Equal 'PATCH' $request.Method
            Assert-Equal '/api/v1/reseller/companies/101/users/5501' $request.Path

            Reset-EmpowSecMockServer
            $seats = Get-EmpowSecCompany -Id 101 | Get-EmpowSecCompanySeat
            Assert-Equal '/api/v1/reseller/companies/101/seats' @(Get-EmpowSecMockRequest)[1].Path
            Assert-Equal 55 $seats.available
            $usage = $seats | Sync-EmpowSecCompanySeat
            Assert-Equal 45 $usage.seats_used
        }

        It 'pipes users into their training and phishing results' {
            Connect-EmpowSecTest
            $training = Get-EmpowSecUser | Get-EmpowSecUserTraining
            $phishing = Get-EmpowSecUser | Get-EmpowSecUserPhishingResult
            $paths = @(Get-EmpowSecMockRequest | ForEach-Object { $_.Path })
            Assert-True ($paths -contains '/api/v1/company/users/42/training')
            Assert-True ($paths -contains '/api/v1/company/users/42/phishing')
            Assert-Equal 'EmpowSec.UserTraining' $training.PSObject.TypeNames[0]
            Assert-Equal 20.0 $phishing.summary.click_rate
        }

        It 'adds the company of dead accounts and pipes them into actions' {
            Connect-EmpowSecTest -Api Partner
            $finding = @(Get-EmpowSecDeadAccount)[0]
            Assert-Equal 101 $finding.CompanyId
            Assert-Equal 'Acme Corp' $finding.CompanyName
            $result = $finding | Deny-EmpowSecDeadAccount -PassThru
            Assert-Equal 'active' $result.status
            Assert-Equal '/api/v1/reseller/dead-accounts/42/dismiss' @(Get-EmpowSecMockRequest)[1].Path
        }

        It 'reports SIEM connector test results and pipes connectors' {
            Connect-EmpowSecTest
            $result = Get-EmpowSecSiemConnector | Test-EmpowSecSiemConnector
            Assert-Equal '/api/v1/company/governance/siem-connectors/7/test' @(Get-EmpowSecMockRequest)[1].Path
            Assert-Equal 'EmpowSec.SiemConnectorTestResult' $result.PSObject.TypeNames[0]
            Assert-Equal 7 $result.ConnectorId
            Assert-Equal $true $result.Passed
            Assert-Equal 200 $result.status
            Assert-Null $result.error_code
        }

        It 'pipes compliance controls into their evidence' {
            Connect-EmpowSecTest
            $evidence = Get-EmpowSecCompliancePack | ForEach-Object { $_.controls } | Get-EmpowSecComplianceControlEvidence
            Assert-Equal '/api/v1/company/governance/compliance-controls/31/evidence' @(Get-EmpowSecMockRequest)[1].Path
            Assert-Equal 'A.8.20' $evidence.control.control_key
        }

        It 'returns the report objects of both APIs' {
            Connect-EmpowSecTest
            Assert-Equal 'EmpowSec.SmsPhishingReport' (Get-EmpowSecPhishingReport -Channel Sms).PSObject.TypeNames[0]
            Assert-Equal 47 (Get-EmpowSecRiskScore).summary.total_users
            Assert-Equal 88 (Get-EmpowSecGovernanceReport -Mode all).summary.governance_score
            Disconnect-EmpowSec
            Connect-EmpowSecTest -Api Partner
            Assert-Equal 'EmpowSec.VoicePhishingReport' (Get-EmpowSecPhishingReport -Channel Voice).PSObject.TypeNames[0]
            Assert-Equal 500 (Get-EmpowSecUsageReport).summary.total_pool
            Assert-Equal 200 (Get-EmpowSecSeatSummary).available_to_allocate
        }
    }

    Context 'SIEM connectors' {
        It 'lists and gets connectors with their masked address and last test' {
            Connect-EmpowSecTest
            $connector = @(Get-EmpowSecSiemConnector)[0]
            Assert-Equal 'EmpowSec.SiemConnector' $connector.PSObject.TypeNames[0]
            Assert-Equal 'splunk.example.com:8088' $connector.endpoint_host
            Assert-Equal $true $connector.endpoint_url_masked
            Assert-Equal 'passed' $connector.LastTestStatus
            Assert-True ($connector.last_test.at -is [datetime]) 'last_test.at is a DateTime.'

            $one = $connector | Get-EmpowSecSiemConnector
            Assert-Equal '/api/v1/company/governance/siem-connectors/7' @(Get-EmpowSecMockRequest)[1].Path
            Assert-Equal 'failing' $one.status
            Assert-Equal 41 $one.backlog_count

            $health = @(Get-EmpowSecSiemConnectorHealth)[0]
            Assert-Equal 'EmpowSec.SiemConnectorHealth' $health.PSObject.TypeNames[0]
        }

        It 'creates a connector with secrets from SecureString values and the filters' {
            Connect-EmpowSecTest
            $connector = New-EmpowSecSiemConnector -Name 'Splunk production' -Type splunk_hec -EndpointUrl 'https://splunk.example.com:8088/services/collector/event' `
                -Token (New-EmpowSecTestSecureString 'EXAMPLE-hec-token') -SigningSecret (New-EmpowSecTestSecureString 'EXAMPLE-signing-secret-0001') -Severity warning, critical -Verbose 4>&1 |
                Where-Object { $_ -isnot [System.Management.Automation.VerboseRecord] -or $_.Message -cmatch 'EXAMPLE-' }
            $request = @(Get-EmpowSecMockRequest)[0]
            Assert-Equal 'POST' $request.Method
            Assert-Equal '/api/v1/company/governance/siem-connectors' $request.Path
            Assert-Equal '{"name":"Splunk production","type":"splunk_hec","endpoint_url":"https://splunk.example.com:8088/services/collector/event","token":"EXAMPLE-hec-token","signing_secret":"EXAMPLE-signing-secret-0001","filters":{"severities":["warning","critical"]}}' $request.Body
            Assert-Equal 1 @($connector).Count 'No verbose message carries a secret.'
            Assert-Equal 'EmpowSec.SiemConnector' @($connector)[0].PSObject.TypeNames[0]
        }

        It 'reports the connector limit with its code' {
            Connect-EmpowSecTest
            Add-EmpowSecMockResponse -StatusCode 422 -Body @{ message = 'Your organization already has 10 SIEM connectors.'; error = @{ code = 'SIEM_CONNECTOR_LIMIT_REACHED'; message = 'Your organization already has 10 SIEM connectors.' } }
            $errors = $null
            $null = New-EmpowSecSiemConnector -Name 'Eleventh' -Type webhook -EndpointUrl 'https://soc.example.com/hooks/x' -ErrorVariable errors -ErrorAction SilentlyContinue
            Assert-Equal 'SIEM_CONNECTOR_LIMIT_REACHED,New-EmpowSecSiemConnector' $errors[0].FullyQualifiedErrorId
            Assert-Match 'Remove-EmpowSecSiemConnector' $errors[0].ErrorDetails.RecommendedAction
        }

        It 'refuses an address that is not HTTPS before sending' {
            Connect-EmpowSecTest
            $null = Assert-Throws { New-EmpowSecSiemConnector -Name 'Plain' -Type webhook -EndpointUrl 'http://soc.example.com/hooks/x' }
            Assert-Equal 0 @(Get-EmpowSecMockRequest).Count
        }

        It 'changes only the given fields, removes secrets and clears a filter with an empty list' {
            Connect-EmpowSecTest
            $connector = Set-EmpowSecSiemConnector -Id 7 -Name 'Splunk EU' -RemoveSigningSecret -Capability @() -PassThru
            $request = @(Get-EmpowSecMockRequest)[0]
            Assert-Equal 'PATCH' $request.Method
            Assert-Equal '/api/v1/company/governance/siem-connectors/7' $request.Path
            Assert-Equal '{"name":"Splunk EU","remove_signing_secret":true,"filters":{"capabilities":[]}}' $request.Body
            Assert-Equal 'EmpowSec.SiemConnector' $connector.PSObject.TypeNames[0]
        }

        It 'refuses a new address without the saved credential' {
            Connect-EmpowSecTest
            $errors = $null
            Set-EmpowSecSiemConnector -Id 7 -EndpointUrl 'https://splunk-eu.example.com:8088/services/collector/event' -ErrorVariable errors -ErrorAction SilentlyContinue
            Assert-Equal 'CredentialRequired,Set-EmpowSecSiemConnector' $errors[0].FullyQualifiedErrorId
            Assert-Match '-Token' $errors[0].Exception.Message
            $requests = @(Get-EmpowSecMockRequest)
            Assert-Equal 1 $requests.Count
            Assert-Equal 'GET' $requests[0].Method
        }

        It 'sends a new address with the credential' {
            Connect-EmpowSecTest
            Set-EmpowSecSiemConnector -Id 7 -EndpointUrl 'https://splunk-eu.example.com:8088/services/collector/event' -Token (New-EmpowSecTestSecureString 'EXAMPLE-new-token')
            $requests = @(Get-EmpowSecMockRequest)
            Assert-Equal 1 $requests.Count
            Assert-Equal '{"endpoint_url":"https://splunk-eu.example.com:8088/services/collector/event","token":"EXAMPLE-new-token"}' $requests[0].Body
        }

        It 'sends a new address of a connector without a credential' {
            Connect-EmpowSecTest
            Add-EmpowSecMockResponse -Body @{ data = @{ id = 8; type = 'webhook'; credentials = @{ authorization_set = $false; signing_secret_set = $true } } } -When { param($r) $r.Method -eq 'GET' }
            Set-EmpowSecSiemConnector -Id 8 -EndpointUrl 'https://soc.example.com/hooks/new'
            $requests = @(Get-EmpowSecMockRequest)
            Assert-Equal 2 $requests.Count
            Assert-Equal 'PATCH' $requests[1].Method
        }

        It 'refuses an update without fields' {
            Connect-EmpowSecTest
            $errors = $null
            Set-EmpowSecSiemConnector -Id 7 -ErrorVariable errors -ErrorAction SilentlyContinue
            Assert-Equal 'NothingToChange,Set-EmpowSecSiemConnector' $errors[0].FullyQualifiedErrorId
            Assert-Equal 0 @(Get-EmpowSecMockRequest).Count
        }

        It 'deletes, pauses and resumes connectors' {
            Connect-EmpowSecTest
            $removed = Remove-EmpowSecSiemConnector -Id 7 -Confirm:$false
            Assert-Null $removed
            $paused = Suspend-EmpowSecSiemConnector -Id 7 -Force -PassThru
            Resume-EmpowSecSiemConnector -Id 7
            $requests = @(Get-EmpowSecMockRequest)
            Assert-Equal 'DELETE' $requests[0].Method
            Assert-Equal '/api/v1/company/governance/siem-connectors/7' $requests[0].Path
            Assert-Equal '/api/v1/company/governance/siem-connectors/7/pause' $requests[1].Path
            Assert-Equal '/api/v1/company/governance/siem-connectors/7/resume' $requests[2].Path
            Assert-Equal 'EmpowSec.SiemConnector' $paused.PSObject.TypeNames[0]
        }

        It 'returns a failed test with its error code' {
            Connect-EmpowSecTest
            Add-EmpowSecMockResponse -Body @{ data = @{ ok = $false; status = $null; body = 'Could not connect to the endpoint (error 7)'; error = 'Could not connect to the endpoint (error 7)'; error_code = 'NO_RESPONSE'; event_id = '01JEXAMPLEULID0000000000000'; event_type = 'governance.siem_test'; tested_at = '2026-12-18T10:00:00.000000Z' } }
            $result = Test-EmpowSecSiemConnector -Id 7
            Assert-Equal $false $result.Passed
            Assert-Equal 'NO_RESPONSE' $result.error_code
            Assert-Null $result.status
            Assert-True ($result.tested_at -is [datetime]) 'tested_at is a DateTime.'
        }

        It 'lists deliveries with filters and retries them one by one or all at once' {
            Connect-EmpowSecTest
            $deliveries = @(Get-EmpowSecSiemDelivery -ConnectorId 7 -Status dead_letter -Limit 20)
            $request = @(Get-EmpowSecMockRequest)[0]
            Assert-Equal '/api/v1/company/governance/siem-connectors/7/deliveries' $request.Path
            Assert-Equal 'dead_letter' $request.Query['status']
            Assert-Equal '20' $request.Query['limit']
            Assert-Equal 'EmpowSec.SiemDelivery' $deliveries[0].PSObject.TypeNames[0]

            Reset-EmpowSecMockServer
            $one = $deliveries | Restart-EmpowSecSiemDelivery
            Assert-Equal '/api/v1/company/governance/siem-connectors/7/deliveries/9001/retry' @(Get-EmpowSecMockRequest)[0].Path
            Assert-Equal 'EmpowSec.SiemRetryResult' $one.PSObject.TypeNames[0]
            Assert-Equal 9001 $one.DeliveryId
            Assert-Equal 3 $one.Retried

            Reset-EmpowSecMockServer
            $all = Get-EmpowSecSiemConnector | ForEach-Object { Restart-EmpowSecSiemDelivery -ConnectorId $_.id }
            Assert-Equal '/api/v1/company/governance/siem-connectors/7/deliveries/retry' @(Get-EmpowSecMockRequest)[1].Path
            Assert-Null $all.DeliveryId
        }
    }

    Context 'Save-EmpowSecEvidenceExport' {
        BeforeEach {
            # Bytes that a JSON round trip would change: CRLF, a BOM-free UTF-8 umlaut, key order and spacing.
            $global:EmpowSecTestBundle = [byte[]] (@(0x7B, 0x0D, 0x0A, 0x20, 0x20, 0x22, 0x7A, 0x22, 0x3A, 0x20, 0x22, 0xC3, 0xA4, 0x22, 0x2C, 0x22, 0x61, 0x22, 0x3A, 0x31, 0x2E, 0x30, 0x0D, 0x0A, 0x7D, 0x0A))
            $sha = [System.Security.Cryptography.SHA256]::Create()
            $global:EmpowSecTestBundleHash = -join ($sha.ComputeHash($global:EmpowSecTestBundle) | ForEach-Object { $_.ToString('x2') })
            $sha.Dispose()
            $global:EmpowSecTestExportFolder = Join-Path $TestDrive ('exports-' + [guid]::NewGuid().ToString('n'))
            $null = New-Item -ItemType Directory -Path $global:EmpowSecTestExportFolder
        }

        It 'writes the exact bytes and checks the checksum' {
            Connect-EmpowSecTest
            Add-EmpowSecMockResponse -Bytes $global:EmpowSecTestBundle -Headers @{ 'X-EmpowSec-Checksum-SHA256' = $global:EmpowSecTestBundleHash.ToUpperInvariant(); 'Content-Disposition' = 'attachment; filename=empowsec-evidence-export-16-2026-11-30.json' }
            $target = Join-Path $global:EmpowSecTestExportFolder 'bundle.json'
            $result = Save-EmpowSecEvidenceExport -Id 16 -Path $target
            $request = @(Get-EmpowSecMockRequest)[0]
            Assert-Equal 'GET' $request.Method
            Assert-Equal '/api/v1/company/governance/evidence-exports/16/download' $request.Path
            $written = [System.IO.File]::ReadAllBytes($target)
            Assert-Equal $global:EmpowSecTestBundle.Length $written.Length
            Assert-True ([System.Linq.Enumerable]::SequenceEqual([byte[]] $global:EmpowSecTestBundle, [byte[]] $written)) 'The file has the downloaded bytes.'
            Assert-Equal 'EmpowSec.EvidenceExportFile' $result.PSObject.TypeNames[0]
            Assert-Equal $true $result.Verified
            Assert-Equal $global:EmpowSecTestBundleHash $result.Sha256
            Assert-Equal $target $result.Path
        }

        It 'names the file after the API when the path is a folder' {
            Connect-EmpowSecTest
            Add-EmpowSecMockResponse -Bytes $global:EmpowSecTestBundle -Headers @{ 'X-EmpowSec-Checksum-SHA256' = $global:EmpowSecTestBundleHash; 'Content-Disposition' = 'attachment; filename="empowsec-evidence-export-16-2026-11-30.json"' }
            $result = [pscustomobject]@{ id = 16; status = 'ready' } | Save-EmpowSecEvidenceExport -Path $global:EmpowSecTestExportFolder
            Assert-Equal (Join-Path $global:EmpowSecTestExportFolder 'empowsec-evidence-export-16-2026-11-30.json') $result.Path
            Assert-True (Test-Path -LiteralPath $result.Path)
        }

        It 'writes nothing when the checksum does not match' {
            Connect-EmpowSecTest
            Add-EmpowSecMockResponse -Bytes $global:EmpowSecTestBundle -Headers @{ 'X-EmpowSec-Checksum-SHA256' = ('0' * 64) }
            $target = Join-Path $global:EmpowSecTestExportFolder 'bad.json'
            $errors = $null
            $result = Save-EmpowSecEvidenceExport -Id 16 -Path $target -ErrorVariable errors -ErrorAction SilentlyContinue
            Assert-Null $result
            Assert-Equal 'ChecksumMismatch,Save-EmpowSecEvidenceExport' $errors[0].FullyQualifiedErrorId
            Assert-False (Test-Path -LiteralPath $target) 'No file is written.'
        }

        It 'writes nothing when the checksum header is missing' {
            Connect-EmpowSecTest
            Add-EmpowSecMockResponse -Bytes $global:EmpowSecTestBundle
            $target = Join-Path $global:EmpowSecTestExportFolder 'unchecked.json'
            $errors = $null
            $null = Save-EmpowSecEvidenceExport -Id 16 -Path $target -ErrorVariable errors -ErrorAction SilentlyContinue
            Assert-Equal 'ChecksumMissing,Save-EmpowSecEvidenceExport' $errors[0].FullyQualifiedErrorId
            Assert-False (Test-Path -LiteralPath $target)
        }

        It 'keeps an existing file unless -Force is given' {
            Connect-EmpowSecTest
            $target = Join-Path $global:EmpowSecTestExportFolder 'existing.json'
            [System.IO.File]::WriteAllText($target, 'old')
            $errors = $null
            $null = Save-EmpowSecEvidenceExport -Id 16 -Path $target -ErrorVariable errors -ErrorAction SilentlyContinue
            Assert-Equal 'FileExists,Save-EmpowSecEvidenceExport' $errors[0].FullyQualifiedErrorId
            Assert-Equal 0 @(Get-EmpowSecMockRequest).Count 'Nothing is downloaded.'
            Assert-Equal 'old' ([System.IO.File]::ReadAllText($target))

            Add-EmpowSecMockResponse -Bytes $global:EmpowSecTestBundle -Headers @{ 'X-EmpowSec-Checksum-SHA256' = $global:EmpowSecTestBundleHash }
            $result = Save-EmpowSecEvidenceExport -Id 16 -Path $target -Force
            Assert-Equal $true $result.Verified
            Assert-Equal $global:EmpowSecTestBundle.Length ([System.IO.File]::ReadAllBytes($target)).Length
        }

        It 'reports an export that is not ready or has expired' {
            Connect-EmpowSecTest
            Add-EmpowSecMockResponse -StatusCode 409 -Body @{ message = 'This evidence export is not ready for download.'; error = @{ code = 'EXPORT_NOT_READY'; message = 'This evidence export is not ready for download.' } }
            Add-EmpowSecMockResponse -StatusCode 410 -Body @{ message = 'This evidence export has expired. Create a new export.'; error = @{ code = 'EXPORT_EXPIRED'; message = 'This evidence export has expired. Create a new export.' } }
            Add-EmpowSecMockResponse -StatusCode 410 -Body @{ message = 'The file of this evidence export is no longer available. Create a new export.'; error = @{ code = 'EXPORT_FILE_UNAVAILABLE'; message = 'The file of this evidence export is no longer available. Create a new export.' } }
            $target = Join-Path $global:EmpowSecTestExportFolder 'missing.json'
            $errors = $null
            foreach ($i in 1..3) { $null = Save-EmpowSecEvidenceExport -Id 16 -Path $target -ErrorVariable +errors -ErrorAction SilentlyContinue }
            Assert-Equal @('EXPORT_NOT_READY,Save-EmpowSecEvidenceExport', 'EXPORT_EXPIRED,Save-EmpowSecEvidenceExport', 'EXPORT_FILE_UNAVAILABLE,Save-EmpowSecEvidenceExport') @($errors | ForEach-Object { $_.FullyQualifiedErrorId })
            Assert-Equal 'ResourceUnavailable' ([string] $errors[1].CategoryInfo.Category)
            Assert-Match 'New-EmpowSecEvidenceExport' $errors[2].ErrorDetails.RecommendedAction
            Assert-Equal 3 @(Get-EmpowSecMockRequest).Count 'A 409 or 410 is not retried.'
            Assert-False (Test-Path -LiteralPath $target)
        }

        It 'throws with -ErrorAction Stop' {
            Connect-EmpowSecTest
            Add-EmpowSecMockResponse -StatusCode 404 -Body @{ message = 'Evidence export not found.'; error = @{ code = 'NOT_FOUND'; message = 'Evidence export not found.' } }
            $null = Assert-Throws { Save-EmpowSecEvidenceExport -Id 999 -Path (Join-Path $global:EmpowSecTestExportFolder 'x.json') -ErrorAction Stop } -ErrorId 'NOT_FOUND'
        }
    }

    Context 'Import-EmpowSecUser' {
        It 'sends 100 users per request and writes one result per row' {
            Connect-EmpowSecTest
            $rows = for ($i = 1; $i -le 250; $i++) { [pscustomobject]@{ Name = "User $i"; Email = "user$i@example.com"; Department = 'Sales' } }
            $results = @($rows | Import-EmpowSecUser)
            $requests = @(Get-EmpowSecMockRequest)
            Assert-Equal 3 $requests.Count
            Assert-Equal @(100, 100, 50) @($requests | ForEach-Object { @($_.BodyObject.users).Count })
            Assert-Equal 'user101@example.com' @($requests[1].BodyObject.users)[0].email
            Assert-Equal 'Sales' @($requests[2].BodyObject.users)[0].department
            # The mock answers every batch with the two rows of the spec example.
            Assert-Equal 6 $results.Count
            Assert-Equal @(1, 1, 2, 2, 3, 3) @($results | ForEach-Object { $_.Batch })
            Assert-Equal 'EmpowSec.BulkUserResult' $results[0].PSObject.TypeNames[0]
            Assert-Equal 'created' $results[0].status
            Assert-Equal 42 $results[0].id
            Assert-Equal 'invitation_sent' $results[1].status
        }

        It 'reads a CSV file with different column spellings and reports rows without an address' {
            Connect-EmpowSecTest
            $csv = Join-Path $TestDrive 'users.csv'
            $lines = @(
                'Name,EmailAddress,JobTitle,Department,OfficeLocation,Role'
                'Jane Example,jane@example.com,Analyst,Finance,Berlin,End User'
                'No Address,,,,,'
                'John Example,john@example.com,,Sales,,'
            )
            [System.IO.File]::WriteAllLines($csv, $lines)
            $errors = $null
            $null = Import-EmpowSecUser -Path $csv -SendInvite -ErrorVariable errors -ErrorAction SilentlyContinue
            $request = @(Get-EmpowSecMockRequest)[0]
            Assert-Equal '{"users":[{"name":"Jane Example","email":"jane@example.com","role":"End User","job_title":"Analyst","department":"Finance","office_location":"Berlin"},{"name":"John Example","email":"john@example.com","department":"Sales"}],"send_invite":true}' $request.Body
            Assert-Equal 1 $errors.Count
            Assert-Equal 'MissingRequiredField,Import-EmpowSecUser' $errors[0].FullyQualifiedErrorId
        }

        It 'writes an error for a refused batch and sends the next one' {
            Connect-EmpowSecTest
            Add-EmpowSecMockResponse -StatusCode 422 -Body @{
                message = 'Some email domains are already in use by other organizations.'
                error   = @{ code = 'SSO_DOMAIN_CLAIMED'; message = 'Some email domains are already in use by other organizations.'; details = @{ blocked_emails = @(@{ email = 'a@other.example.com'; domain = 'other.example.com' }) } }
            }
            $rows = for ($i = 1; $i -le 3; $i++) { @{ name = "User $i"; email = "user$i@example.com" } }
            $errors = $null
            $results = @(Import-EmpowSecUser -InputObject $rows -BatchSize 2 -ErrorVariable errors -ErrorAction SilentlyContinue)
            Assert-Equal 2 @(Get-EmpowSecMockRequest).Count
            Assert-Equal 1 $errors.Count
            Assert-Equal 'SSO_DOMAIN_CLAIMED,Import-EmpowSecUser' $errors[0].FullyQualifiedErrorId
            Assert-Equal 'other.example.com' @($errors[0].TargetObject.Details.blocked_emails)[0].domain
            Assert-Equal @(2, 2) @($results | ForEach-Object { $_.Batch })
        }

        It 'writes the rows of a 422 answer that created nobody without an error' {
            Connect-EmpowSecTest
            Add-EmpowSecMockResponse -StatusCode 422 -Body @{ data = @{ created = 0; invited = 0; failed = 1; users = @(@{ email = 'jane@example.com'; status = 'failed'; code = 'ADMIN_PROTECTED'; reason = 'An API key cannot grant the Company Admin role.' }) } }
            $errors = $null
            $results = @(Import-EmpowSecUser -InputObject @(@{ name = 'Jane Example'; email = 'jane@example.com'; role = 'Company Admin' }) -ErrorVariable errors -ErrorAction SilentlyContinue -WarningAction SilentlyContinue)
            Assert-Equal 0 $errors.Count
            Assert-Equal 1 $results.Count
            Assert-Equal 'failed' $results[0].status
            Assert-Equal 'ADMIN_PROTECTED' $results[0].code
        }
    }
}
