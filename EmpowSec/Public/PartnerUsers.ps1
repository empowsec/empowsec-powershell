# Partner API: users of client companies (/api/v1/reseller/companies/{company}/users).

function ConvertTo-EmpowSecCompanyUser {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object] $InputObject,

        [Parameter(Mandatory = $true)]
        [int] $CompanyId,

        [switch] $Detail
    )

    $typeName = 'EmpowSec.CompanyUser'
    if ($Detail) { $typeName = 'EmpowSec.CompanyUserDetail' }
    # CompanyId lets the user be piped into Set-/Remove-EmpowSecCompanyUser.
    ConvertTo-EmpowSecOutput -InputObject $InputObject -TypeName $typeName -AddProperty @{ CompanyId = $CompanyId }
}

function Get-EmpowSecCompanyUser {
    <#
    .SYNOPSIS
        Gets the users of a client company (Partner API).

    .DESCRIPTION
        Without -Id, lists the users of the company (GET /api/v1/reseller/companies/{company}/users), one page
        at a time unless -All or -First is used. With -Id, gets one user with the e-mail verification fields
        (GET /api/v1/reseller/companies/{company}/users/{user}). Needs the scope users:read.

    .PARAMETER CompanyId
        The company ID. Accepts pipeline input by property name, so companies from Get-EmpowSecCompany can be
        piped in.

    .PARAMETER Id
        The user ID.

    .PARAMETER Search
        Partial match on name or e-mail address.

    .PARAMETER Role
        Filter by role name, for example 'End User' or 'Company Admin'.

    .PARAMETER Active
        $true for active users only, $false for inactive users only.

    .PARAMETER All
        Read every page.

    .PARAMETER Page
        The page to read (default 1). Ignored with -All, -First and -Skip.

    .PARAMETER PerPage
        Items per page, 1-100.

    .EXAMPLE
        Get-EmpowSecCompanyUser -CompanyId 101 -All

        Lists every user of company 101.

    .EXAMPLE
        Get-EmpowSecCompany -All | Get-EmpowSecCompanyUser -Role 'Company Admin' -All | Select-Object CompanyId, name, email

        Lists the Company Admins of all your client companies.

    .EXAMPLE
        Get-EmpowSecCompanyUser -CompanyId 101 -Id 5501 | Format-List

        Shows one user with the e-mail verification fields.

    .OUTPUTS
        EmpowSec.CompanyUser, or EmpowSec.CompanyUserDetail with -Id.
    #>
    [CmdletBinding(DefaultParameterSetName = 'List', SupportsPaging = $true)]
    [OutputType('EmpowSec.CompanyUser', 'EmpowSec.CompanyUserDetail')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipelineByPropertyName = $true)]
        [Alias('company_id')]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $CompanyId,

        [Parameter(ParameterSetName = 'ById', Mandatory = $true, Position = 1)]
        [Alias('UserId')]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $Id,

        [Parameter(ParameterSetName = 'List')]
        [string] $Search,

        [Parameter(ParameterSetName = 'List')]
        [string] $Role,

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
        $listCompanyId = $CompanyId
        if ($PSCmdlet.ParameterSetName -eq 'ById') {
            $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'partnerGetUser' -PathParameter ([ordered]@{ company = $CompanyId; user = $Id })
            if ($null -ne $response) { ConvertTo-EmpowSecCompanyUser -InputObject $response.data -CompanyId $CompanyId -Detail }
            return
        }

        $query = ConvertTo-EmpowSecRequestMap -BoundParameters $PSBoundParameters -FieldMap ([ordered]@{ Search = 'search'; Role = 'role'; Active = 'active' })
        Invoke-EmpowSecListOperation -Cmdlet $PSCmdlet -OperationId 'partnerListUsers' -PathParameter @{ company = $CompanyId } -Query $query -All:$All -Page $Page -PerPage $PerPage -Decorate {
            param($userItem)
            ConvertTo-EmpowSecCompanyUser -InputObject $userItem -CompanyId $listCompanyId
        }
    }
}

function New-EmpowSecCompanyUser {
    <#
    .SYNOPSIS
        Adds a user to a client company (Partner API).

    .DESCRIPTION
        POST /api/v1/reseller/companies/{company}/users. An address that already has an account gets an
        invitation instead (error INVITATION_SENT; the person joins once they accept). Other refusals:
        ADDRESS_ON_OTHER_ORGANIZATION_DOMAIN, PARTNER_TEAM_ACCOUNT, RESERVED_ADDRESS, SSO_DOMAIN_CLAIMED,
        SEAT_LIMIT_REACHED, and FORBIDDEN while the company is suspended. Needs the scope users:write.

    .PARAMETER CompanyId
        The company ID. Accepts pipeline input by property name.

    .PARAMETER Name
        Full name (max 255).

    .PARAMETER Email
        E-mail address.

    .PARAMETER Password
        Initial password as a SecureString: at least 8 characters with upper and lower case and a number.
        Not applied to an existing account.

    .PARAMETER Role
        'End User' (default) or 'Company Admin'.

    .PARAMETER JobTitle
        Optional job title (max 100).

    .PARAMETER Department
        Optional department (max 100).

    .PARAMETER Active
        Whether the user is active in the company (default $true).

    .EXAMPLE
        $password = Read-Host -AsSecureString -Prompt 'Initial password'
        New-EmpowSecCompanyUser -CompanyId 101 -Name 'Jane Example' -Email jane@example.com -Password $password -Department Finance

        Adds Jane Example to company 101 as an End User.

    .OUTPUTS
        EmpowSec.CompanyUser
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('EmpowSec.CompanyUser')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipelineByPropertyName = $true)]
        [Alias('company_id')]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $CompanyId,

        [Parameter(Mandatory = $true, ValueFromPipelineByPropertyName = $true)]
        [ValidateLength(1, 255)]
        [string] $Name,

        [Parameter(Mandatory = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('EmailAddress')]
        [ValidateLength(3, 255)]
        [string] $Email,

        [Parameter(Mandatory = $true)]
        [System.Security.SecureString] $Password,

        [Parameter(ValueFromPipelineByPropertyName = $true)]
        [ValidateSet('End User', 'Company Admin')]
        [string] $Role = 'End User',

        [Parameter(ValueFromPipelineByPropertyName = $true)]
        [Alias('job_title', 'Title')]
        [ValidateLength(0, 100)]
        [string] $JobTitle,

        [Parameter(ValueFromPipelineByPropertyName = $true)]
        [ValidateLength(0, 100)]
        [string] $Department,

        [bool] $Active = $true
    )

    process {
        $values = @{}
        foreach ($key in $PSBoundParameters.Keys) { $values[$key] = $PSBoundParameters[$key] }
        $values['Role'] = $Role
        $values['Active'] = $Active
        $body = ConvertTo-EmpowSecRequestMap -BoundParameters $values -NullableField 'job_title', 'department' -FieldMap ([ordered]@{
                Name = 'name'; Email = 'email'; Password = 'password'; Role = 'role'; JobTitle = 'job_title'; Department = 'department'; Active = 'is_active'
            })
        if (-not $PSCmdlet.ShouldProcess("$Email in company $CompanyId", 'Create empowsec user')) { return }

        $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'partnerCreateUser' -PathParameter @{ company = $CompanyId } -Body $body
        $body = $null
        if ($null -ne $response) {
            Write-Verbose $response.message
            ConvertTo-EmpowSecCompanyUser -InputObject $response.data -CompanyId $CompanyId
        }
    }
}

function Set-EmpowSecCompanyUser {
    <#
    .SYNOPSIS
        Changes a user of a client company (Partner API).

    .DESCRIPTION
        Sends only the fields you give (PATCH /api/v1/reseller/companies/{company}/users/{user}; -Method Put
        sends the same change with PUT). Pass an empty string to -JobTitle or -Department to clear it.
        Refusals include LAST_ADMIN, USER_ABOVE_OWN, GLOBAL_FIELDS_LOCKED, EMAIL_DOMAIN_NOT_OWNED and
        EMPLOYEE_EMAIL_LOCKED (see the API documentation). Needs the scope users:write.

    .PARAMETER CompanyId
        The company ID. Accepts pipeline input by property name.

    .PARAMETER Id
        The user ID. Accepts pipeline input by property name, so users from Get-EmpowSecCompanyUser can be
        piped in.

    .PARAMETER Name
        New full name.

    .PARAMETER Email
        New e-mail address.

    .PARAMETER Password
        New password as a SecureString.

    .PARAMETER Role
        'End User' or 'Company Admin'.

    .PARAMETER JobTitle
        New job title ('' clears it).

    .PARAMETER Department
        New department ('' clears it).

    .PARAMETER Active
        $false deactivates the user in the company, $true reactivates them.

    .PARAMETER Method
        Patch (default) or Put. Both change only the fields sent.

    .PARAMETER PassThru
        Returns the changed user.

    .EXAMPLE
        Set-EmpowSecCompanyUser -CompanyId 101 -Id 5501 -JobTitle 'Senior Analyst' -PassThru

        Changes the job title of user 5501.

    .EXAMPLE
        Get-EmpowSecCompanyUser -CompanyId 101 -Search '@example.com' -All | Set-EmpowSecCompanyUser -Active $false -WhatIf

        Shows which users would be deactivated.

    .OUTPUTS
        EmpowSec.CompanyUser, with -PassThru.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('EmpowSec.CompanyUser')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipelineByPropertyName = $true)]
        [Alias('company_id')]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $CompanyId,

        [Parameter(Mandatory = $true, Position = 1, ValueFromPipelineByPropertyName = $true)]
        [Alias('UserId')]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $Id,

        [ValidateLength(1, 255)]
        [string] $Name,

        [ValidateLength(3, 255)]
        [string] $Email,

        [System.Security.SecureString] $Password,

        [ValidateSet('End User', 'Company Admin')]
        [string] $Role,

        [AllowEmptyString()]
        [ValidateLength(0, 100)]
        [string] $JobTitle,

        [AllowEmptyString()]
        [ValidateLength(0, 100)]
        [string] $Department,

        [bool] $Active,

        [ValidateSet('Patch', 'Put')]
        [string] $Method = 'Patch',

        [switch] $PassThru
    )

    process {
        $body = ConvertTo-EmpowSecRequestMap -BoundParameters $PSBoundParameters -NullableField 'job_title', 'department' -FieldMap ([ordered]@{
                Name = 'name'; Email = 'email'; Password = 'password'; Role = 'role'; JobTitle = 'job_title'; Department = 'department'; Active = 'is_active'
            })
        if ($body.Count -eq 0) {
            $exception = New-Object -TypeName System.ArgumentException -ArgumentList 'Nothing to change. Give at least one of -Name, -Email, -Password, -Role, -JobTitle, -Department or -Active.'
            $PSCmdlet.WriteError((New-Object -TypeName System.Management.Automation.ErrorRecord -ArgumentList $exception, 'NothingToChange', ([System.Management.Automation.ErrorCategory]::InvalidArgument), $Id))
            return
        }
        $fields = @($body.Keys) -join ', '
        if (-not $PSCmdlet.ShouldProcess("user $Id in company $CompanyId", "Change $fields")) { return }

        $operationId = 'partnerPatchUser'
        if ($Method -eq 'Put') { $operationId = 'partnerUpdateUser' }
        $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId $operationId -PathParameter ([ordered]@{ company = $CompanyId; user = $Id }) -Body $body
        $body = $null
        if ($null -ne $response) {
            Write-Verbose $response.message
            if ($PassThru) { ConvertTo-EmpowSecCompanyUser -InputObject $response.data -CompanyId $CompanyId }
        }
    }
}

function Remove-EmpowSecCompanyUser {
    <#
    .SYNOPSIS
        Removes a user from a client company (Partner API).

    .DESCRIPTION
        DELETE /api/v1/reseller/companies/{company}/users/{user}. The account itself is deleted only when it
        belongs to nothing else. Refused for the last Company Admin (LAST_ADMIN), for platform staff
        (USER_ABOVE_OWN) and while the company is suspended. Needs the scope users:delete. Asks for
        confirmation unless -Force or -Confirm:$false.

    .PARAMETER CompanyId
        The company ID. Accepts pipeline input by property name.

    .PARAMETER Id
        The user ID. Accepts pipeline input by property name.

    .PARAMETER Force
        Does not ask for confirmation.

    .EXAMPLE
        Remove-EmpowSecCompanyUser -CompanyId 101 -Id 5501

        Removes user 5501 from company 101 after confirmation.

    .EXAMPLE
        Get-EmpowSecCompanyUser -CompanyId 101 -Active $false -All | Remove-EmpowSecCompanyUser -WhatIf

        Shows which inactive users would be removed.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    [OutputType([void])]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipelineByPropertyName = $true)]
        [Alias('company_id')]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $CompanyId,

        [Parameter(Mandatory = $true, Position = 1, ValueFromPipelineByPropertyName = $true)]
        [Alias('UserId')]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $Id,

        [switch] $Force
    )

    begin {
        if ($Force -and -not $PSBoundParameters.ContainsKey('Confirm')) { $ConfirmPreference = 'None' }
    }

    process {
        if (-not $PSCmdlet.ShouldProcess("user $Id in company $CompanyId", 'Remove user from empowsec company')) { return }
        $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'partnerRemoveUser' -PathParameter ([ordered]@{ company = $CompanyId; user = $Id })
        if ($null -ne $response) { Write-Verbose $response.message }
    }
}
