# Partner API: seats.

function Get-EmpowSecSeatSummary {
    <#
    .SYNOPSIS
        Gets the seat pool of your partner account (Partner API).

    .DESCRIPTION
        GET /api/v1/reseller/seats/summary: your seat pool (total_pool), the seats allocated to your companies
        (total_allocated), the seats in use (total_used), the seats you can still allocate
        (available_to_allocate), the utilization in percent and the true-up state (overage, needs_true_up).
        Needs the scope seats:read.

    .EXAMPLE
        Get-EmpowSecSeatSummary

        Shows the seat pool.

    .OUTPUTS
        EmpowSec.SeatSummary
    #>
    [CmdletBinding()]
    [OutputType('EmpowSec.SeatSummary')]
    param()

    $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'partnerGetSeatSummary'
    if ($null -ne $response) { ConvertTo-EmpowSecOutput -InputObject $response.data -TypeName 'EmpowSec.SeatSummary' }
}

function Get-EmpowSecCompanySeat {
    <#
    .SYNOPSIS
        Gets the seat allocation and use of a client company (Partner API).

    .DESCRIPTION
        GET /api/v1/reseller/companies/{company}/seats: limit, limit type, seats used, seats available, whether
        the company is over its limit and the utilization in percent. Needs the scope seats:read.

    .PARAMETER CompanyId
        The company ID. Accepts pipeline input by property name (CompanyId, company_id), so companies from
        Get-EmpowSecCompany can be piped in.

    .EXAMPLE
        Get-EmpowSecCompanySeat -CompanyId 101

        Shows the seats of company 101.

    .EXAMPLE
        Get-EmpowSecCompany -All | Get-EmpowSecCompanySeat | Where-Object is_over_limit

        Lists the companies that use more seats than their limit.

    .OUTPUTS
        EmpowSec.CompanySeat
    #>
    [CmdletBinding()]
    [OutputType('EmpowSec.CompanySeat')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipelineByPropertyName = $true)]
        [Alias('company_id')]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $CompanyId
    )

    process {
        $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'partnerGetCompanySeats' -PathParameter @{ company = $CompanyId }
        if ($null -ne $response) {
            $seat = ConvertTo-EmpowSecOutput -InputObject $response.data -TypeName 'EmpowSec.CompanySeat'
            $seat | Add-Member -MemberType AliasProperty -Name CompanyId -Value company_id -Force
            $seat
        }
    }
}

function Set-EmpowSecCompanySeat {
    <#
    .SYNOPSIS
        Changes the seat allocation of a client company (Partner API).

    .DESCRIPTION
        PATCH /api/v1/reseller/companies/{company}/seats. Allocations cannot exceed your seat pool
        (INSUFFICIENT_SEATS). A limit below the seats in use is accepted as a target: a company with a hard
        limit then cannot add users until it is back under the limit. Refused while the company is suspended.
        Needs the scope seats:write.

    .PARAMETER CompanyId
        The company ID. Accepts pipeline input by property name.

    .PARAMETER SeatLimitType
        hard, soft or unlimited (required by the API).

    .PARAMETER SeatLimit
        The new seat limit (ignored for unlimited; leaving it out sets 0).

    .PARAMETER PassThru
        Returns the new allocation.

    .EXAMPLE
        Set-EmpowSecCompanySeat -CompanyId 101 -SeatLimit 150 -SeatLimitType hard -PassThru

        Sets a hard limit of 150 seats for company 101.

    .EXAMPLE
        Get-EmpowSecCompanySeat -CompanyId 101 | Set-EmpowSecCompanySeat -SeatLimit 160

        Raises the limit and keeps the limit type the company has.

    .OUTPUTS
        EmpowSec.SeatAllocation, with -PassThru.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('EmpowSec.SeatAllocation')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipelineByPropertyName = $true)]
        [Alias('company_id')]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $CompanyId,

        [Parameter(Mandatory = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('seat_limit_type')]
        [ValidateSet('hard', 'soft', 'unlimited')]
        [string] $SeatLimitType,

        [ValidateRange(0, [int]::MaxValue)]
        [int] $SeatLimit,

        [switch] $PassThru
    )

    process {
        $body = ConvertTo-EmpowSecRequestMap -BoundParameters $PSBoundParameters -FieldMap ([ordered]@{ SeatLimit = 'seat_limit'; SeatLimitType = 'seat_limit_type' })
        $limitText = 'no limit'
        if ($body.Contains('seat_limit')) { $limitText = "$($body['seat_limit']) seats" }
        if (-not $PSCmdlet.ShouldProcess("company $CompanyId", "Set seat allocation to $limitText ($SeatLimitType)")) { return }

        $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'partnerUpdateCompanySeats' -PathParameter @{ company = $CompanyId } -Body $body
        if ($null -ne $response) {
            Write-Verbose $response.message
            if ($PassThru) {
                $allocation = ConvertTo-EmpowSecOutput -InputObject $response.data -TypeName 'EmpowSec.SeatAllocation'
                $allocation | Add-Member -MemberType AliasProperty -Name CompanyId -Value company_id -Force
                $allocation
            }
        }
    }
}

function Sync-EmpowSecCompanySeat {
    <#
    .SYNOPSIS
        Recounts the seats a client company uses (Partner API).

    .DESCRIPTION
        POST /api/v1/reseller/companies/{company}/seats/sync and returns the recounted seats_used. Refused while
        the company is suspended. Needs the scope seats:write.

    .PARAMETER CompanyId
        The company ID. Accepts pipeline input by property name.

    .EXAMPLE
        Sync-EmpowSecCompanySeat -CompanyId 101

        Recounts the seats of company 101.

    .EXAMPLE
        Get-EmpowSecCompany -All | Sync-EmpowSecCompanySeat

        Recounts the seats of every company (one request per company; mind the rate limit of 60 a minute).

    .OUTPUTS
        EmpowSec.SeatUsage
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Low')]
    [OutputType('EmpowSec.SeatUsage')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipelineByPropertyName = $true)]
        [Alias('company_id')]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $CompanyId
    )

    process {
        if (-not $PSCmdlet.ShouldProcess("company $CompanyId", 'Recount used seats')) { return }
        $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'partnerSyncCompanySeats' -PathParameter @{ company = $CompanyId }
        if ($null -ne $response) {
            Write-Verbose $response.message
            $usage = ConvertTo-EmpowSecOutput -InputObject $response.data -TypeName 'EmpowSec.SeatUsage'
            $usage | Add-Member -MemberType AliasProperty -Name CompanyId -Value company_id -Force
            $usage
        }
    }
}
