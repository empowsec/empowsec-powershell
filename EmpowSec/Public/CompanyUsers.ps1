# Company API: users (/api/v1/company/users).

function Get-EmpowSecUser {
    <#
    .SYNOPSIS
        Gets the users of your company (Company API).

    .DESCRIPTION
        Without -Id, lists the members of your company (GET /api/v1/company/users), one page at a time unless
        -All or -First is used. With -Id, gets one user with risk score, training and phishing summaries and
        the e-mail verification fields (GET /api/v1/company/users/{user}). Needs the scope users:read.

    .PARAMETER Id
        The user ID. Accepts pipeline input by property name.

    .PARAMETER ExcludeSummary
        With -Id: leaves out training_summary and phishing_summary (include_summary=false).

    .PARAMETER Search
        Partial match on name or e-mail address.

    .PARAMETER Role
        Filter by role label, for example 'End User', 'Company Admin' or a custom role name.

    .PARAMETER Department
        Filter by department name (exact match).

    .PARAMETER Active
        $true for active users only, $false for inactive users only.

    .PARAMETER All
        Read every page.

    .PARAMETER Page
        The page to read (default 1). Ignored with -All, -First and -Skip.

    .PARAMETER PerPage
        Items per page, 1-100.

    .EXAMPLE
        Get-EmpowSecUser -All | Export-Csv .\empowsec-users.csv -NoTypeInformation

        Exports every member to a CSV file.

    .EXAMPLE
        Get-EmpowSecUser -Department Finance -Active $true -All

        Lists the active members of the Finance department.

    .EXAMPLE
        Get-EmpowSecUser -Search 'jane@example.com' | Get-EmpowSecUser | Select-Object name, risk_score, training_summary

        Finds a user and shows the risk score and training summary.

    .OUTPUTS
        EmpowSec.User, or EmpowSec.UserDetail with -Id.
    #>
    [CmdletBinding(DefaultParameterSetName = 'List', SupportsPaging = $true)]
    [OutputType('EmpowSec.User', 'EmpowSec.UserDetail')]
    param(
        [Parameter(ParameterSetName = 'ById', Mandatory = $true, Position = 0, ValueFromPipelineByPropertyName = $true)]
        [Alias('UserId', 'user_id')]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $Id,

        [Parameter(ParameterSetName = 'ById')]
        [switch] $ExcludeSummary,

        [Parameter(ParameterSetName = 'List')]
        [string] $Search,

        [Parameter(ParameterSetName = 'List')]
        [string] $Role,

        [Parameter(ParameterSetName = 'List')]
        [string] $Department,

        [Parameter(ParameterSetName = 'List')]
        [bool] $Active,

        [Parameter(ParameterSetName = 'List')]
        [switch] $All,

        [Parameter(ParameterSetName = 'List')]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $Page = 1,

        [Parameter(ParameterSetName = 'List')]
        [ValidateRange(1, 100)]
        [int] $PerPage
    )

    process {
        if ($PSCmdlet.ParameterSetName -eq 'ById') {
            $query = @{}
            if ($ExcludeSummary) { $query['include_summary'] = $false }
            $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'companyGetUser' -PathParameter @{ user = $Id } -Query $query
            if ($null -ne $response) { ConvertTo-EmpowSecOutput -InputObject $response.data -TypeName 'EmpowSec.UserDetail' }
            return
        }

        $query = ConvertTo-EmpowSecRequestMap -BoundParameters $PSBoundParameters -FieldMap ([ordered]@{ Search = 'search'; Role = 'role'; Department = 'department'; Active = 'active' })
        Invoke-EmpowSecListOperation -Cmdlet $PSCmdlet -OperationId 'companyListUsers' -Query $query -All:$All -Page $Page -PerPage $PerPage -Decorate {
            param($userItem)
            ConvertTo-EmpowSecOutput -InputObject $userItem -TypeName 'EmpowSec.User'
        }
    }
}

function New-EmpowSecUser {
    <#
    .SYNOPSIS
        Adds a user to your company (Company API).

    .DESCRIPTION
        POST /api/v1/company/users. An address that already has an account gets an invitation instead
        (INVITATION_SENT; the person joins once they accept). An API key cannot grant Company Admin
        (ADMIN_PROTECTED); a custom role with management permissions needs the extra scope
        users:assign_management_roles. Other refusals: ADDRESS_ON_OTHER_ORGANIZATION_DOMAIN,
        PARTNER_TEAM_ACCOUNT, RESERVED_ADDRESS, SSO_DOMAIN_CLAIMED, SEAT_LIMIT_REACHED. Needs the scope users:write.
        For many users use Import-EmpowSecUser, which uses the bulk endpoint.

    .PARAMETER Name
        Full name (max 255).

    .PARAMETER Email
        E-mail address.

    .PARAMETER Role
        'End User' (default), 'Company Admin' or the exact name of a custom role of your company.

    .PARAMETER Password
        Optional initial password as a SecureString (applied only when a new account is created).

    .PARAMETER JobTitle
        Optional job title (max 100).

    .PARAMETER Department
        Optional department (max 100).

    .PARAMETER OfficeLocation
        Optional office location (max 100).

    .PARAMETER Active
        Whether the user is active in your company (API default $true).

    .PARAMETER SendInvite
        E-mails a new account an invitation to set its password.

    .EXAMPLE
        New-EmpowSecUser -Name 'Jane Example' -Email jane@example.com -Department Finance -SendInvite

        Adds Jane Example as an End User and sends her an invitation.

    .EXAMPLE
        Import-Csv .\new-hires.csv | New-EmpowSecUser -SendInvite

        Adds one user per CSV row (columns Name, Email, Department, JobTitle, OfficeLocation).

    .OUTPUTS
        EmpowSec.User
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('EmpowSec.User')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipelineByPropertyName = $true)]
        [ValidateLength(1, 255)]
        [string] $Name,

        [Parameter(Mandatory = $true, Position = 1, ValueFromPipelineByPropertyName = $true)]
        [Alias('EmailAddress', 'Mail')]
        [ValidateLength(3, 255)]
        [string] $Email,

        [Parameter(ValueFromPipelineByPropertyName = $true)]
        [ValidateNotNullOrEmpty()]
        [string] $Role = 'End User',

        [System.Security.SecureString] $Password,

        [Parameter(ValueFromPipelineByPropertyName = $true)]
        [Alias('job_title', 'Title')]
        [ValidateLength(0, 100)]
        [string] $JobTitle,

        [Parameter(ValueFromPipelineByPropertyName = $true)]
        [ValidateLength(0, 100)]
        [string] $Department,

        [Parameter(ValueFromPipelineByPropertyName = $true)]
        [Alias('office_location', 'Office')]
        [ValidateLength(0, 100)]
        [string] $OfficeLocation,

        [bool] $Active,

        [switch] $SendInvite
    )

    process {
        $values = @{}
        foreach ($key in $PSBoundParameters.Keys) { $values[$key] = $PSBoundParameters[$key] }
        $values['Role'] = $Role
        $body = ConvertTo-EmpowSecRequestMap -BoundParameters $values -NullableField 'job_title', 'department', 'office_location' -FieldMap ([ordered]@{
                Name = 'name'; Email = 'email'; Password = 'password'; Role = 'role'; JobTitle = 'job_title'; Department = 'department'
                OfficeLocation = 'office_location'; Active = 'is_active'; SendInvite = 'send_invite'
            })
        if (-not $PSCmdlet.ShouldProcess($Email, 'Create empowsec user')) { return }

        $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'companyCreateUser' -Body $body
        $body = $null
        if ($null -ne $response) {
            Write-Verbose $response.message
            ConvertTo-EmpowSecOutput -InputObject $response.data -TypeName 'EmpowSec.User'
        }
    }
}

function Import-EmpowSecUser {
    <#
    .SYNOPSIS
        Adds many users to your company from a CSV file or the pipeline (Company API, bulk endpoint).

    .DESCRIPTION
        Sends the users to POST /api/v1/company/users/bulk in batches of up to 100 and writes one result per
        user: status created, attached (an existing account on a domain your company verified, added
        directly), invitation_sent, skipped (already a member) or failed (with code and reason).

        CSV columns (header names are not case-sensitive): name and email (required), role, job_title or
        JobTitle, department, office_location or OfficeLocation. Rows without name or email are reported as
        errors and not sent.

        A batch that does not fit your seats, or that contains an address on a domain another organization
        claimed for single sign-on, is refused as a whole (SEAT_LIMIT_REACHED, SSO_DOMAIN_CLAIMED); the error
        is written and the next batch is sent. Needs the scope users:write (plus users:assign_management_roles
        for rows with a management role).

    .PARAMETER Path
        Path of the CSV file.

    .PARAMETER Delimiter
        CSV delimiter (default comma).

    .PARAMETER InputObject
        Objects or hashtables with the same properties as the CSV columns, from the pipeline.

    .PARAMETER SendInvite
        E-mails every account the request creates an invitation to set its password.

    .PARAMETER BatchSize
        Users per request, 1-100 (default 100).

    .EXAMPLE
        Import-EmpowSecUser -Path .\users.csv -SendInvite

        Adds the users of users.csv and sends invitations.

    .EXAMPLE
        Import-EmpowSecUser -Path .\users.csv | Where-Object status -eq 'failed' | Format-Table email, code, reason

        Adds the users and shows the rows that failed.

    .EXAMPLE
        Get-ADUser -Filter 'Enabled -eq $true' -SearchBase 'OU=Staff,DC=example,DC=com' -Properties mail, title, department |
            ForEach-Object { @{ name = $_.Name; email = $_.mail; job_title = $_.title; department = $_.department } } |
            Import-EmpowSecUser -WhatIf

        Shows the batches that would be sent for the enabled accounts of an Active Directory OU.

    .OUTPUTS
        EmpowSec.BulkUserResult
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', 'SendInvite',
        Justification = 'Used by the nested Send-PendingBatch function, which the rule does not follow.')]
    [CmdletBinding(DefaultParameterSetName = 'Path', SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('EmpowSec.BulkUserResult')]
    param(
        [Parameter(ParameterSetName = 'Path', Mandatory = $true, Position = 0)]
        [ValidateNotNullOrEmpty()]
        [string] $Path,

        [Parameter(ParameterSetName = 'Path')]
        [char] $Delimiter = ',',

        [Parameter(ParameterSetName = 'InputObject', Mandatory = $true, ValueFromPipeline = $true)]
        [object[]] $InputObject,

        [switch] $SendInvite,

        [ValidateRange(1, 100)]
        [int] $BatchSize = 100
    )

    begin {
        $pending = New-Object -TypeName System.Collections.Generic.List[object]
        $counter = @{ Batch = 0; Row = 0 }

        function Send-PendingBatch {
            if ($pending.Count -eq 0) { return }
            $batch = $pending.ToArray()
            $pending.Clear()
            $counter.Batch++
            $currentBatch = $counter.Batch

            $emails = @($batch | ForEach-Object { $_['email'] })
            $preview = ($emails | Select-Object -First 3) -join ', '
            if ($emails.Count -gt 3) { $preview = $preview + ', ...' }
            if (-not $PSCmdlet.ShouldProcess("batch $currentBatch ($($emails.Count) users: $preview)", 'Create empowsec users in bulk')) { return }

            $body = [ordered]@{ users = $batch }
            if ($SendInvite) { $body['send_invite'] = $true }

            $result = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'companyBulkCreateUsers' -Body $body -AllowStatus 422 -IncludeResponse
            if ($null -eq $result) { return }

            $data = $null
            if ($null -ne $result.Body -and $null -ne $result.Body.PSObject.Properties['data']) { $data = $result.Body.data }
            if ($null -eq $data -or $null -eq $data.PSObject.Properties['users']) {
                # The whole batch was refused (SEAT_LIMIT_REACHED, SSO_DOMAIN_CLAIMED, VALIDATION_ERROR, ...).
                $connection = Get-EmpowSecActiveConnection -Cmdlet $PSCmdlet
                $uri = Join-EmpowSecUri -BaseUri $connection.BaseUri -Path '/api/v1/company/users/bulk'
                $record = ConvertTo-EmpowSecErrorRecord -StatusCode $result.StatusCode -Body $result.Body -Method 'POST' -Uri $uri -OperationId 'companyBulkCreateUsers'
                $PSCmdlet.WriteError($record)
                return
            }

            Write-Verbose ('Batch {0}: {1} created or attached, {2} invited, {3} failed.' -f $currentBatch, $data.created, $data.invited, $data.failed)
            if ([int] $data.failed -gt 0) {
                Write-Warning ('Batch {0}: {1} user(s) failed. See the results with status failed.' -f $currentBatch, $data.failed)
            }
            foreach ($row in @($data.users)) {
                $output = [pscustomobject][ordered]@{
                    Batch  = $currentBatch
                    email  = $row.email
                    status = $row.status
                    id     = $null
                    code   = $null
                    reason = $null
                }
                foreach ($name in 'id', 'code', 'reason') {
                    if ($null -ne $row.PSObject.Properties[$name]) { $output.$name = $row.$name }
                }
                $output.PSObject.TypeNames.Insert(0, 'EmpowSec.BulkUserResult')
                $output
            }
        }

        function Add-PendingRow {
            param([object] $Row)

            $counter.Row++
            $name = Get-EmpowSecPropertyValue -InputObject $Row -Name 'name', 'Name', 'DisplayName', 'FullName'
            $email = Get-EmpowSecPropertyValue -InputObject $Row -Name 'email', 'EmailAddress', 'mail', 'UserPrincipalName'
            if ($null -eq $name -or $null -eq $email) {
                $exception = New-Object -TypeName System.ArgumentException -ArgumentList ("Row {0} has no name or no e-mail address and was not sent." -f $counter.Row)
                $PSCmdlet.WriteError((New-Object -TypeName System.Management.Automation.ErrorRecord -ArgumentList $exception, 'MissingRequiredField', ([System.Management.Automation.ErrorCategory]::InvalidData), $Row))
                return
            }

            $user = [ordered]@{ name = [string] $name; email = [string] $email }
            $optional = [ordered]@{
                role            = @('role', 'Role')
                job_title       = @('job_title', 'JobTitle', 'Title')
                department      = @('department', 'Department')
                office_location = @('office_location', 'OfficeLocation', 'Office')
            }
            foreach ($field in $optional.Keys) {
                $value = Get-EmpowSecPropertyValue -InputObject $Row -Name $optional[$field]
                if ($null -ne $value) { $user[$field] = [string] $value }
            }
            $pending.Add($user)
        }
    }

    process {
        if ($PSCmdlet.ParameterSetName -eq 'Path') {
            $resolved = $PSCmdlet.GetUnresolvedProviderPathFromPSPath($Path)
            if (-not (Test-Path -LiteralPath $resolved -PathType Leaf)) {
                $exception = New-Object -TypeName System.IO.FileNotFoundException -ArgumentList "CSV file not found: $resolved"
                $PSCmdlet.ThrowTerminatingError((New-Object -TypeName System.Management.Automation.ErrorRecord -ArgumentList $exception, 'FileNotFound', ([System.Management.Automation.ErrorCategory]::ObjectNotFound), $resolved))
            }
            foreach ($csvRow in (Import-Csv -LiteralPath $resolved -Delimiter $Delimiter)) {
                Add-PendingRow -Row $csvRow
                if ($pending.Count -ge $BatchSize) { Send-PendingBatch }
            }
            return
        }

        foreach ($item in $InputObject) {
            Add-PendingRow -Row $item
            if ($pending.Count -ge $BatchSize) { Send-PendingBatch }
        }
    }

    end {
        Send-PendingBatch
    }
}

function Set-EmpowSecUser {
    <#
    .SYNOPSIS
        Changes a user of your company (Company API).

    .DESCRIPTION
        PUT /api/v1/company/users/{user} with only the fields you give. Pass an empty string to -JobTitle,
        -Department or -OfficeLocation to clear it. An API key cannot change a Company Admin (ADMIN_PROTECTED);
        reactivating past your seats fails with SEAT_LIMIT_REACHED; see the API documentation for the other
        refusals. Needs the scope users:write.

    .PARAMETER Id
        The user ID. Accepts pipeline input by property name, so users from Get-EmpowSecUser can be piped in.

    .PARAMETER Name
        New full name.

    .PARAMETER Email
        New e-mail address.

    .PARAMETER Password
        New password as a SecureString (ends the user's web sessions).

    .PARAMETER Role
        'End User', 'Company Admin' or the exact name of a custom role.

    .PARAMETER JobTitle
        New job title ('' clears it).

    .PARAMETER Department
        New department ('' clears it).

    .PARAMETER OfficeLocation
        New office location ('' clears it).

    .PARAMETER Active
        $false deactivates the user in your company, $true reactivates them.

    .PARAMETER PassThru
        Returns the changed user.

    .EXAMPLE
        Set-EmpowSecUser -Id 42 -Department Finance -OfficeLocation Munich -PassThru

        Moves user 42 to Finance in Munich.

    .EXAMPLE
        Get-EmpowSecUser -Search '@old-domain.example.com' -All | Set-EmpowSecUser -Active $false -WhatIf

        Shows which users would be deactivated.

    .OUTPUTS
        EmpowSec.User, with -PassThru.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('EmpowSec.User')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipelineByPropertyName = $true)]
        [Alias('UserId', 'user_id')]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $Id,

        [ValidateLength(1, 255)]
        [string] $Name,

        [ValidateLength(3, 255)]
        [string] $Email,

        [System.Security.SecureString] $Password,

        [ValidateNotNullOrEmpty()]
        [string] $Role,

        [AllowEmptyString()]
        [ValidateLength(0, 100)]
        [string] $JobTitle,

        [AllowEmptyString()]
        [ValidateLength(0, 100)]
        [string] $Department,

        [AllowEmptyString()]
        [ValidateLength(0, 100)]
        [string] $OfficeLocation,

        [bool] $Active,

        [switch] $PassThru
    )

    process {
        $body = ConvertTo-EmpowSecRequestMap -BoundParameters $PSBoundParameters -NullableField 'job_title', 'department', 'office_location' -FieldMap ([ordered]@{
                Name = 'name'; Email = 'email'; Password = 'password'; Role = 'role'; JobTitle = 'job_title'; Department = 'department'
                OfficeLocation = 'office_location'; Active = 'is_active'
            })
        if ($body.Count -eq 0) {
            $exception = New-Object -TypeName System.ArgumentException -ArgumentList 'Nothing to change. Give at least one of -Name, -Email, -Password, -Role, -JobTitle, -Department, -OfficeLocation or -Active.'
            $PSCmdlet.WriteError((New-Object -TypeName System.Management.Automation.ErrorRecord -ArgumentList $exception, 'NothingToChange', ([System.Management.Automation.ErrorCategory]::InvalidArgument), $Id))
            return
        }
        $fields = @($body.Keys) -join ', '
        if (-not $PSCmdlet.ShouldProcess("user $Id", "Change $fields")) { return }

        $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'companyUpdateUser' -PathParameter @{ user = $Id } -Body $body
        $body = $null
        if ($null -ne $response) {
            Write-Verbose $response.message
            if ($PassThru) { ConvertTo-EmpowSecOutput -InputObject $response.data -TypeName 'EmpowSec.User' }
        }
    }
}

function Remove-EmpowSecUser {
    <#
    .SYNOPSIS
        Removes a user from your company (Company API).

    .DESCRIPTION
        DELETE /api/v1/company/users/{user}. The account itself is deleted only when it belongs to nothing
        else. Refused for a Company Admin (ADMIN_PROTECTED) and platform staff (USER_ABOVE_OWN); removing a
        holder of a management role needs users:assign_management_roles. Needs the scope users:delete. Asks
        for confirmation unless -Force or -Confirm:$false.

    .PARAMETER Id
        The user ID. Accepts pipeline input by property name.

    .PARAMETER Force
        Does not ask for confirmation.

    .EXAMPLE
        Remove-EmpowSecUser -Id 42

        Removes user 42 after confirmation.

    .EXAMPLE
        Get-EmpowSecUser -Active $false -All | Remove-EmpowSecUser -WhatIf

        Shows which inactive users would be removed.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    [OutputType([void])]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipelineByPropertyName = $true)]
        [Alias('UserId', 'user_id')]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $Id,

        [switch] $Force
    )

    begin {
        if ($Force -and -not $PSBoundParameters.ContainsKey('Confirm')) { $ConfirmPreference = 'None' }
    }

    process {
        if (-not $PSCmdlet.ShouldProcess("user $Id", 'Remove user from the empowsec company')) { return }
        $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'companyRemoveUser' -PathParameter @{ user = $Id }
        if ($null -ne $response) { Write-Verbose $response.message }
    }
}

function Get-EmpowSecUserTraining {
    <#
    .SYNOPSIS
        Gets the training assignments and progress of a user (Company API).

    .DESCRIPTION
        GET /api/v1/company/users/{user}/training: the summary and the user's assignments of your company
        (newest first) with module progress and quiz attempts. Needs users:read or training:read.

    .PARAMETER UserId
        The user ID. Accepts pipeline input by property name (id), so users from Get-EmpowSecUser can be
        piped in.

    .EXAMPLE
        Get-EmpowSecUserTraining -UserId 42 | Select-Object -ExpandProperty assignments | Format-Table status, due_at, best_score

        Shows the assignments of user 42.

    .EXAMPLE
        Get-EmpowSecUser -Department Sales -All | Get-EmpowSecUserTraining | Where-Object { $_.summary.overdue -gt 0 }

        Lists the training data of Sales users with overdue training.

    .OUTPUTS
        EmpowSec.UserTraining
    #>
    [CmdletBinding()]
    [OutputType('EmpowSec.UserTraining')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipelineByPropertyName = $true)]
        [Alias('Id', 'user_id')]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $UserId
    )

    process {
        $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'companyGetUserTraining' -PathParameter @{ user = $UserId }
        if ($null -ne $response) { ConvertTo-EmpowSecOutput -InputObject $response.data -TypeName 'EmpowSec.UserTraining' }
    }
}

function Get-EmpowSecUserPhishingResult {
    <#
    .SYNOPSIS
        Gets the phishing simulation results of a user (Company API).

    .DESCRIPTION
        GET /api/v1/company/users/{user}/phishing: the summary (simulations sent, opened, clicked, reported,
        replied and the rates) and each attempt, newest first. Needs users:read or phishing:read.

    .PARAMETER UserId
        The user ID. Accepts pipeline input by property name (id).

    .EXAMPLE
        Get-EmpowSecUserPhishingResult -UserId 42 | Select-Object -ExpandProperty attempts

        Lists the simulations user 42 received.

    .EXAMPLE
        Get-EmpowSecUser -All | Get-EmpowSecUserPhishingResult | Where-Object { $_.summary.clicked -gt 0 } | Select-Object user_id, @{ n = 'clicked'; e = { $_.summary.clicked } }

        Lists the users who clicked a simulated phishing link.

    .OUTPUTS
        EmpowSec.UserPhishingResult
    #>
    [CmdletBinding()]
    [OutputType('EmpowSec.UserPhishingResult')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipelineByPropertyName = $true)]
        [Alias('Id', 'user_id')]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $UserId
    )

    process {
        $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'companyGetUserPhishing' -PathParameter @{ user = $UserId }
        if ($null -ne $response) { ConvertTo-EmpowSecOutput -InputObject $response.data -TypeName 'EmpowSec.UserPhishingResult' }
    }
}
