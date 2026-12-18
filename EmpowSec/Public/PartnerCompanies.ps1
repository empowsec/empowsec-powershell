# Partner API: companies (/api/v1/reseller/companies).

function ConvertTo-EmpowSecCompany {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object] $InputObject,

        [switch] $Detail
    )

    $typeName = 'EmpowSec.Company'
    if ($Detail) { $typeName = 'EmpowSec.CompanyDetail' }
    $company = ConvertTo-EmpowSecOutput -InputObject $InputObject -TypeName $typeName
    # CompanyId lets a company be piped into the cmdlets that take -CompanyId.
    $company | Add-Member -MemberType AliasProperty -Name CompanyId -Value id -Force
    $company
}

function Get-EmpowSecCompany {
    <#
    .SYNOPSIS
        Gets the client companies of your partner account (Partner API).

    .DESCRIPTION
        Without -Id, lists your companies (GET /api/v1/reseller/companies), one page at a time unless -All
        or -First is used. With -Id, gets the details of one company (GET /api/v1/reseller/companies/{company}),
        including its suspension state. Needs the scope companies:read.

    .PARAMETER Id
        The company ID. Accepts pipeline input by property name (id, CompanyId, company_id).

    .PARAMETER Search
        Filter by company name (partial match).

    .PARAMETER Status
        Filter by status, for example active or suspended.

    .PARAMETER All
        Read every page.

    .PARAMETER Page
        The page to read (default 1). Ignored with -All, -First and -Skip.

    .PARAMETER PerPage
        Items per page, 1-100 (API default 20; 100 when reading several pages).

    .EXAMPLE
        Get-EmpowSecCompany -All

        Lists all your client companies.

    .EXAMPLE
        Get-EmpowSecCompany -Status suspended -All | Select-Object id, name, seats_used

        Lists the suspended companies.

    .EXAMPLE
        Get-EmpowSecCompany -Id 101 | Format-List

        Shows the details of company 101.

    .EXAMPLE
        Get-EmpowSecCompany -First 5 -IncludeTotalCount

        Shows the first five companies and the total number of companies.

    .OUTPUTS
        EmpowSec.Company, or EmpowSec.CompanyDetail with -Id.

    .LINK
        https://app.empowsec.com/docs
    #>
    [CmdletBinding(DefaultParameterSetName = 'List', SupportsPaging = $true)]
    [OutputType('EmpowSec.Company', 'EmpowSec.CompanyDetail')]
    param(
        [Parameter(ParameterSetName = 'ById', Mandatory = $true, Position = 0, ValueFromPipelineByPropertyName = $true)]
        [Alias('CompanyId', 'company_id')]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $Id,

        [Parameter(ParameterSetName = 'List')]
        [string] $Search,

        [Parameter(ParameterSetName = 'List')]
        [string] $Status,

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
            $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'partnerGetCompany' -PathParameter @{ company = $Id }
            if ($null -ne $response) { ConvertTo-EmpowSecCompany -InputObject $response.data -Detail }
            return
        }

        $query = ConvertTo-EmpowSecRequestMap -BoundParameters $PSBoundParameters -FieldMap ([ordered]@{ Search = 'search'; Status = 'status' })
        Invoke-EmpowSecListOperation -Cmdlet $PSCmdlet -OperationId 'partnerListCompanies' -Query $query -All:$All -Page $Page -PerPage $PerPage -Decorate {
            param($companyItem)
            ConvertTo-EmpowSecCompany -InputObject $companyItem
        }
    }
}

function New-EmpowSecCompany {
    <#
    .SYNOPSIS
        Creates a client company (Partner API).

    .DESCRIPTION
        POST /api/v1/reseller/companies. The company gets training and phishing, as in the partner portal.
        Needs the scope companies:write. Fails with INSUFFICIENT_SEATS when your seat pool is too small and
        COMPANY_LIMIT_REACHED when your plan allows no more client companies.

    .PARAMETER Name
        Company display name (max 255).

    .PARAMETER ContactEmail
        Primary contact e-mail address.

    .PARAMETER SeatLimitType
        hard (blocks users beyond the limit), soft (allows them as overage) or unlimited.

    .PARAMETER SeatLimit
        Maximum seats of the company (ignored for unlimited).

    .PARAMETER Phone
        Optional phone number.

    .PARAMETER Website
        Optional website URL.

    .PARAMETER Industry
        Optional industry.

    .EXAMPLE
        New-EmpowSecCompany -Name 'Example Manufacturing' -ContactEmail it-admin@example.com -SeatLimitType hard -SeatLimit 50

        Creates a company with a hard limit of 50 seats.

    .EXAMPLE
        Import-Csv .\clients.csv | New-EmpowSecCompany -SeatLimitType soft -WhatIf

        Shows which companies would be created from a CSV with the columns Name, ContactEmail and SeatLimit.

    .OUTPUTS
        EmpowSec.Company
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('EmpowSec.Company')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipelineByPropertyName = $true)]
        [ValidateLength(1, 255)]
        [string] $Name,

        [Parameter(Mandatory = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('contact_email')]
        [ValidateLength(3, 255)]
        [string] $ContactEmail,

        [Parameter(Mandatory = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('seat_limit_type')]
        [ValidateSet('hard', 'soft', 'unlimited')]
        [string] $SeatLimitType,

        [Parameter(ValueFromPipelineByPropertyName = $true)]
        [Alias('seat_limit')]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $SeatLimit,

        [Parameter(ValueFromPipelineByPropertyName = $true)]
        [ValidateLength(0, 50)]
        [string] $Phone,

        [Parameter(ValueFromPipelineByPropertyName = $true)]
        [ValidateLength(0, 255)]
        [string] $Website,

        [Parameter(ValueFromPipelineByPropertyName = $true)]
        [ValidateLength(0, 100)]
        [string] $Industry
    )

    process {
        $body = ConvertTo-EmpowSecRequestMap -BoundParameters $PSBoundParameters -NullableField 'phone', 'website', 'industry' -FieldMap ([ordered]@{
                Name = 'name'; ContactEmail = 'contact_email'; Phone = 'phone'; Website = 'website'; Industry = 'industry'
                SeatLimit = 'seat_limit'; SeatLimitType = 'seat_limit_type'
            })
        if (-not $PSCmdlet.ShouldProcess($Name, 'Create EmpowSec company')) { return }

        $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'partnerCreateCompany' -Body $body
        if ($null -ne $response) {
            Write-Verbose $response.message
            ConvertTo-EmpowSecCompany -InputObject $response.data
        }
    }
}

function Set-EmpowSecCompany {
    <#
    .SYNOPSIS
        Changes a client company (Partner API).

    .DESCRIPTION
        Sends only the fields you give (PATCH /api/v1/reseller/companies/{company}; -Method Put sends the same
        change with PUT). Any seat change is checked against your seat pool (INSUFFICIENT_SEATS). Pass an
        empty string to -Phone, -Website or -Industry to clear it. Needs the scope companies:write.

    .PARAMETER Id
        The company ID. Accepts pipeline input by property name.

    .PARAMETER Name
        New display name.

    .PARAMETER ContactEmail
        New primary contact e-mail address.

    .PARAMETER Phone
        New phone number ('' clears it).

    .PARAMETER Website
        New website URL ('' clears it).

    .PARAMETER Industry
        New industry ('' clears it).

    .PARAMETER SeatLimit
        New seat limit.

    .PARAMETER SeatLimitType
        hard, soft or unlimited.

    .PARAMETER Method
        Patch (default) or Put. Both change only the fields sent.

    .PARAMETER PassThru
        Returns the changed company.

    .EXAMPLE
        Set-EmpowSecCompany -Id 101 -SeatLimit 120 -PassThru

        Raises the seat limit of company 101 to 120 and shows the company.

    .EXAMPLE
        Get-EmpowSecCompany -Search 'Example' -All | Set-EmpowSecCompany -Industry 'Manufacturing' -WhatIf

        Shows which companies would get the industry Manufacturing.

    .OUTPUTS
        EmpowSec.Company, with -PassThru.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('EmpowSec.Company')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipelineByPropertyName = $true)]
        [Alias('CompanyId', 'company_id')]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $Id,

        [ValidateLength(1, 255)]
        [string] $Name,

        [ValidateLength(3, 255)]
        [string] $ContactEmail,

        [AllowEmptyString()]
        [ValidateLength(0, 50)]
        [string] $Phone,

        [AllowEmptyString()]
        [ValidateLength(0, 255)]
        [string] $Website,

        [AllowEmptyString()]
        [ValidateLength(0, 100)]
        [string] $Industry,

        [ValidateRange(1, [int]::MaxValue)]
        [int] $SeatLimit,

        [ValidateSet('hard', 'soft', 'unlimited')]
        [string] $SeatLimitType,

        [ValidateSet('Patch', 'Put')]
        [string] $Method = 'Patch',

        [switch] $PassThru
    )

    process {
        $body = ConvertTo-EmpowSecRequestMap -BoundParameters $PSBoundParameters -NullableField 'phone', 'website', 'industry' -FieldMap ([ordered]@{
                Name = 'name'; ContactEmail = 'contact_email'; Phone = 'phone'; Website = 'website'; Industry = 'industry'
                SeatLimit = 'seat_limit'; SeatLimitType = 'seat_limit_type'
            })
        if ($body.Count -eq 0) {
            $exception = New-Object -TypeName System.ArgumentException -ArgumentList 'Nothing to change. Give at least one of -Name, -ContactEmail, -Phone, -Website, -Industry, -SeatLimit or -SeatLimitType.'
            $PSCmdlet.WriteError((New-Object -TypeName System.Management.Automation.ErrorRecord -ArgumentList $exception, 'NothingToChange', ([System.Management.Automation.ErrorCategory]::InvalidArgument), $Id))
            return
        }
        $fields = @($body.Keys) -join ', '
        if (-not $PSCmdlet.ShouldProcess("company $Id", "Change $fields")) { return }

        $operationId = 'partnerPatchCompany'
        if ($Method -eq 'Put') { $operationId = 'partnerUpdateCompany' }
        $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId $operationId -PathParameter @{ company = $Id } -Body $body
        if ($null -ne $response) {
            Write-Verbose $response.message
            if ($PassThru) { ConvertTo-EmpowSecCompany -InputObject $response.data }
        }
    }
}

function Remove-EmpowSecCompany {
    <#
    .SYNOPSIS
        Deletes a client company (Partner API).

    .DESCRIPTION
        DELETE /api/v1/reseller/companies/{company}. Works only when no active users remain (otherwise
        HAS_ACTIVE_USERS). Remaining members leave the company and its mail domains are taken off the
        gateway. Needs the scope companies:delete. Asks for confirmation unless -Force or -Confirm:$false.

    .PARAMETER Id
        The company ID. Accepts pipeline input by property name.

    .PARAMETER Force
        Does not ask for confirmation.

    .EXAMPLE
        Remove-EmpowSecCompany -Id 101

        Deletes company 101 after confirmation.

    .EXAMPLE
        Remove-EmpowSecCompany -Id 101 -WhatIf

        Shows what would be deleted.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    [OutputType([void])]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipelineByPropertyName = $true)]
        [Alias('CompanyId', 'company_id')]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $Id,

        [switch] $Force
    )

    begin {
        if ($Force -and -not $PSBoundParameters.ContainsKey('Confirm')) { $ConfirmPreference = 'None' }
    }

    process {
        if (-not $PSCmdlet.ShouldProcess("company $Id", 'Delete EmpowSec company')) { return }
        $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'partnerDeleteCompany' -PathParameter @{ company = $Id }
        if ($null -ne $response) { Write-Verbose $response.message }
    }
}

function Suspend-EmpowSecCompany {
    <#
    .SYNOPSIS
        Suspends a client company (Partner API).

    .DESCRIPTION
        POST /api/v1/reseller/companies/{company}/suspend. While a company is suspended its users and seats
        cannot be changed. A suspension the platform set cannot be replaced (SUSPENSION_NOT_RESELLER).
        Needs the scope companies:write. Asks for confirmation unless -Force or -Confirm:$false.

    .PARAMETER Id
        The company ID. Accepts pipeline input by property name.

    .PARAMETER Reason
        Why the company is suspended (max 500 characters).

    .PARAMETER Force
        Does not ask for confirmation.

    .PARAMETER PassThru
        Returns the suspended company.

    .EXAMPLE
        Suspend-EmpowSecCompany -Id 101 -Reason 'Contract on hold until the renewal is signed.'

        Suspends company 101.

    .OUTPUTS
        EmpowSec.Company, with -PassThru.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    [OutputType('EmpowSec.Company')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipelineByPropertyName = $true)]
        [Alias('CompanyId', 'company_id')]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $Id,

        [Parameter(Mandatory = $true)]
        [ValidateLength(1, 500)]
        [string] $Reason,

        [switch] $Force,

        [switch] $PassThru
    )

    begin {
        if ($Force -and -not $PSBoundParameters.ContainsKey('Confirm')) { $ConfirmPreference = 'None' }
    }

    process {
        if (-not $PSCmdlet.ShouldProcess("company $Id", 'Suspend EmpowSec company')) { return }
        $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'partnerSuspendCompany' -PathParameter @{ company = $Id } -Body ([ordered]@{ reason = $Reason })
        if ($null -ne $response) {
            Write-Verbose $response.message
            if ($PassThru) { ConvertTo-EmpowSecCompany -InputObject $response.data }
        }
    }
}

function Resume-EmpowSecCompany {
    <#
    .SYNOPSIS
        Lifts the suspension of a client company (Partner API).

    .DESCRIPTION
        POST /api/v1/reseller/companies/{company}/unsuspend. Lifts a suspension your partner account set
        (SUSPENSION_NOT_RESELLER for one the platform set). A company that is not suspended is returned
        unchanged. Needs the scope companies:write.

    .PARAMETER Id
        The company ID. Accepts pipeline input by property name.

    .PARAMETER PassThru
        Returns the company.

    .EXAMPLE
        Resume-EmpowSecCompany -Id 101 -PassThru

        Lifts the suspension of company 101 and shows the company.

    .EXAMPLE
        Get-EmpowSecCompany -Status suspended -All | Resume-EmpowSecCompany -WhatIf

        Shows which suspended companies would be resumed.

    .OUTPUTS
        EmpowSec.Company, with -PassThru.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('EmpowSec.Company')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipelineByPropertyName = $true)]
        [Alias('CompanyId', 'company_id')]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $Id,

        [switch] $PassThru
    )

    process {
        if (-not $PSCmdlet.ShouldProcess("company $Id", 'Lift the suspension of EmpowSec company')) { return }
        $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'partnerUnsuspendCompany' -PathParameter @{ company = $Id }
        if ($null -ne $response) {
            Write-Verbose $response.message
            if ($PassThru) { ConvertTo-EmpowSecCompany -InputObject $response.data }
        }
    }
}
