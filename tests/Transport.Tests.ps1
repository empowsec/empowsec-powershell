# The real HTTP transport (HttpClient) against a small HTTP server on 127.0.0.1 run by the test itself:
# headers, UTF-8 bodies, error statuses, retries, network errors and timeouts. Nothing leaves the machine.

Describe 'HTTP transport' {
    BeforeAll {
        . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
        Import-EmpowSecTestModule

        $listener = New-Object System.Net.Sockets.TcpListener ([System.Net.IPAddress]::Loopback, 0)
        $listener.Start()
        $port = $listener.LocalEndpoint.Port
        $baseUri = "http://127.0.0.1:$port"
        $responses = [System.Collections.ArrayList]::Synchronized((New-Object System.Collections.ArrayList))
        $received = [System.Collections.ArrayList]::Synchronized((New-Object System.Collections.ArrayList))

        $server = {
            param($Listener, $Responses, $Received)
            $utf8 = New-Object System.Text.UTF8Encoding $false
            while ($true) {
                try { $client = $Listener.AcceptTcpClient() } catch { break }
                try {
                    $stream = $client.GetStream()
                    $stream.ReadTimeout = 5000
                    $buffer = New-Object byte[] 65536
                    $data = New-Object System.IO.MemoryStream
                    $headerEnd = -1
                    while ($headerEnd -lt 0) {
                        $read = $stream.Read($buffer, 0, $buffer.Length)
                        if ($read -le 0) { break }
                        $data.Write($buffer, 0, $read)
                        $text = [System.Text.Encoding]::ASCII.GetString($data.ToArray())
                        $headerEnd = $text.IndexOf("`r`n`r`n")
                    }
                    $raw = $data.ToArray()
                    $headerText = [System.Text.Encoding]::ASCII.GetString($raw, 0, $headerEnd)
                    $length = 0
                    if ($headerText -match '(?im)^Content-Length:\s*(\d+)') { $length = [int] $Matches[1] }
                    if ($headerText -match '(?im)^Expect:\s*100-continue') {
                        $continue = [System.Text.Encoding]::ASCII.GetBytes("HTTP/1.1 100 Continue`r`n`r`n")
                        $stream.Write($continue, 0, $continue.Length)
                    }
                    while (($raw.Length - $headerEnd - 4) -lt $length) {
                        $read = $stream.Read($buffer, 0, $buffer.Length)
                        if ($read -le 0) { break }
                        $data.Write($buffer, 0, $read)
                        $raw = $data.ToArray()
                    }
                    $bodyBytes = New-Object byte[] $length
                    [System.Array]::Copy($raw, $headerEnd + 4, $bodyBytes, 0, $length)
                    $null = $Received.Add([pscustomobject]@{ Head = $headerText; Body = $utf8.GetString($bodyBytes) })

                    $answer = $null
                    if ($Responses.Count -gt 0) { $answer = $Responses[0]; $Responses.RemoveAt(0) }
                    if ($null -eq $answer) { $answer = @{ Status = 500; Reason = 'No Answer Queued'; Body = '{}'; Headers = @{}; DelaySec = 0 } }
                    if ($answer.DelaySec -gt 0) { Start-Sleep -Seconds $answer.DelaySec }
                    $payload = $utf8.GetBytes([string] $answer.Body)
                    $head = "HTTP/1.1 $($answer.Status) $($answer.Reason)`r`nContent-Type: application/json`r`nContent-Length: $($payload.Length)`r`nConnection: close`r`n"
                    foreach ($key in $answer.Headers.Keys) { $head += "${key}: $($answer.Headers[$key])`r`n" }
                    $head += "`r`n"
                    $headBytes = [System.Text.Encoding]::ASCII.GetBytes($head)
                    $stream.Write($headBytes, 0, $headBytes.Length)
                    $stream.Write($payload, 0, $payload.Length)
                    $stream.Flush()
                }
                catch {
                    $null = $Received.Add([pscustomobject]@{ Head = 'SERVER ERROR'; Body = $_.Exception.Message })
                }
                finally {
                    $client.Close()
                }
            }
        }

        $runspace = [System.Management.Automation.PowerShell]::Create()
        $null = $runspace.AddScript($server).AddArgument($listener).AddArgument($responses).AddArgument($received)
        $handle = $runspace.BeginInvoke()

        $global:EmpowSecTransportResponses = $responses
        function global:Add-EmpowSecTransportResponse {
            param([int] $Status = 200, [string] $Reason = 'OK', [string] $Body = '{}', [hashtable] $Headers = @{}, [int] $DelaySec = 0)
            $null = $global:EmpowSecTransportResponses.Add(@{ Status = $Status; Reason = $Reason; Body = $Body; Headers = $Headers; DelaySec = $DelaySec })
        }

        $key = 'csk_TESTKEYcompany0000000000000000'
        $umlautName = 'J' + [char] 0x00FC + 'rgen Example'
    }

    AfterAll {
        $listener.Stop()
        $null = $handle.AsyncWaitHandle.WaitOne(5000)
        $runspace.Dispose()
        Get-Module -Name EmpowSec | Remove-Module -Force
    }

    BeforeEach {
        $responses.Clear()
        $received.Clear()
        Disconnect-EmpowSec
        Connect-EmpowSec -ApiKey (New-EmpowSecTestSecureString $key) -BaseUri $baseUri -TimeoutSec 10
    }

    It 'sends the request headers and decodes a UTF-8 response' {
        $body = '{"data":[{"id":42,"name":"' + $umlautName + '","email":"jurgen@example.com","is_active":true,"role":"End User","job_title":null,"department":null,"office_location":null,"created_at":"2026-11-29T10:00:00+00:00"}],"meta":{"current_page":1,"last_page":1,"per_page":20,"total":1}}'
        Add-EmpowSecTransportResponse -Body $body -Headers @{ 'X-RateLimit-Limit' = '60'; 'X-RateLimit-Remaining' = '42' }
        $users = @(Get-EmpowSecUser -Search 'jurgen')
        Assert-Equal 1 $users.Count
        Assert-Equal $umlautName $users[0].name
        Assert-Equal 42 (Get-EmpowSecConnection).RateLimitRemaining

        $head = $received[0].Head
        Assert-Match '^GET /api/v1/company/users\?search=jurgen&page=1 HTTP/1\.1' $head
        Assert-Match "(?m)^Authorization: Bearer $key" $head
        Assert-Match '(?m)^Accept: application/json' $head
        Assert-Match '(?m)^User-Agent: EmpowSec-PowerShell/0\.1\.0' $head
    }

    It 'sends a UTF-8 JSON body' {
        Add-EmpowSecTransportResponse -Status 201 -Reason 'Created' -Body '{"data":{"id":43,"name":"x","email":"jurgen@example.com","is_active":true,"role":"End User","job_title":null,"department":null,"office_location":null,"created_at":"2026-11-29T10:00:00+00:00"},"message":"User created successfully."}'
        $null = New-EmpowSecUser -Name $umlautName -Email 'jurgen@example.com'
        Assert-Match '^POST /api/v1/company/users HTTP/1\.1' $received[0].Head
        Assert-Match '(?mi)^Content-Type: application/json; charset=utf-8' $received[0].Head
        Assert-Equal $umlautName ($received[0].Body | ConvertFrom-Json).name
    }

    It 'downloads an evidence export byte for byte and checks its checksum' {
        $bundle = '{' + "`r`n" + '  "company": {"name": "' + $umlautName + '"},' + "`r`n" + '  "events": [ ]' + "`r`n" + '}' + "`n"
        $bytes = (New-Object System.Text.UTF8Encoding $false).GetBytes($bundle)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $hash = -join ($sha.ComputeHash($bytes) | ForEach-Object { $_.ToString('x2') })
        $sha.Dispose()
        Add-EmpowSecTransportResponse -Body $bundle -Headers @{ 'X-EmpowSec-Checksum-SHA256' = $hash; 'Content-Disposition' = 'attachment; filename=empowsec-evidence-export-16-2026-11-30.json'; 'Cache-Control' = 'no-store, private' }
        $folder = Join-Path $TestDrive 'transport-download'
        $null = New-Item -ItemType Directory -Path $folder -Force
        $result = Save-EmpowSecEvidenceExport -Id 16 -Path $folder -Force
        Assert-Match '^GET /api/v1/company/governance/evidence-exports/16/download HTTP/1\.1' $received[0].Head
        Assert-Equal (Join-Path $folder 'empowsec-evidence-export-16-2026-11-30.json') $result.Path
        $written = [System.IO.File]::ReadAllBytes($result.Path)
        Assert-True ([System.Linq.Enumerable]::SequenceEqual([byte[]] $bytes, [byte[]] $written)) 'The file has the bytes the server sent.'
        Assert-Equal $hash $result.Sha256
    }

    It 'returns the body of an error status as an API error' {
        Add-EmpowSecTransportResponse -Status 403 -Reason 'Forbidden' -Body '{"error":{"code":"FORBIDDEN","message":"Missing required scope: users:read"}}'
        $errors = $null
        $null = Get-EmpowSecUser -ErrorVariable errors -ErrorAction SilentlyContinue
        Assert-Equal 1 $errors.Count
        Assert-Equal 'FORBIDDEN,Get-EmpowSecUser' $errors[0].FullyQualifiedErrorId
        Assert-Match 'Missing required scope: users:read' $errors[0].Exception.Message
    }

    It 'honours Retry-After from the server' {
        Add-EmpowSecTransportResponse -Status 429 -Reason 'Too Many Requests' -Body '{"error":{"code":"TOO_MANY_REQUESTS","message":"Too many requests."}}' -Headers @{ 'Retry-After' = '1' }
        Add-EmpowSecTransportResponse -Body '{"data":[],"meta":{"current_page":1,"last_page":1,"per_page":20,"total":0}}'
        $watch = [System.Diagnostics.Stopwatch]::StartNew()
        $users = @(Get-EmpowSecUser)
        $watch.Stop()
        Assert-Equal 0 $users.Count
        Assert-Equal 2 $received.Count
        Assert-True ($watch.Elapsed.TotalSeconds -ge 0.9) "Waited $($watch.Elapsed.TotalSeconds) seconds."
    }

    It 'reports a refused connection as TransportError' {
        $closed = New-Object System.Net.Sockets.TcpListener ([System.Net.IPAddress]::Loopback, 0)
        $closed.Start()
        $closedPort = $closed.LocalEndpoint.Port
        $closed.Stop()
        Disconnect-EmpowSec
        Connect-EmpowSec -ApiKey (New-EmpowSecTestSecureString $key) -BaseUri "http://127.0.0.1:$closedPort" -MaximumRetryCount 0
        $errors = $null
        $null = Get-EmpowSecUser -ErrorVariable errors -ErrorAction SilentlyContinue
        Assert-Equal 1 $errors.Count
        Assert-Equal 'TransportError,Get-EmpowSecUser' $errors[0].FullyQualifiedErrorId
        Assert-Match '^Network error' $errors[0].Exception.Message
    }

    It 'reports a timeout' {
        Disconnect-EmpowSec
        Connect-EmpowSec -ApiKey (New-EmpowSecTestSecureString $key) -BaseUri $baseUri -TimeoutSec 1 -MaximumRetryCount 0
        Add-EmpowSecTransportResponse -Body '{}' -DelaySec 3
        $errors = $null
        $null = Get-EmpowSecUser -ErrorVariable errors -ErrorAction SilentlyContinue
        Assert-Equal 1 $errors.Count
        Assert-Equal 'Timeout,Get-EmpowSecUser' $errors[0].FullyQualifiedErrorId
        Assert-Equal 'OperationTimeout' ([string] $errors[0].CategoryInfo.Category)
        Start-Sleep -Seconds 3
    }
}
