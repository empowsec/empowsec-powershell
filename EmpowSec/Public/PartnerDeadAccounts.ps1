# Partner API: dead-account lifecycles (/api/v1/reseller/dead-accounts).

function ConvertTo-EmpowSecDeadAccount {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object] $InputObject
    )

    $companyId = $null
    $companyName = $null
    if ($null -ne $InputObject.company) {
        $companyId = $InputObject.company.id
        $companyName = $InputObject.company.name
    }
    ConvertTo-EmpowSecOutput -InputObject $InputObject -TypeName 'EmpowSec.DeadAccount' -AddProperty ([ordered]@{
            CompanyId   = $companyId
            CompanyName = $companyName
        })
}

function Get-EmpowSecDeadAccount {
    <#
    .SYNOPSIS
        Gets dead-account findings of your client companies (Partner API).

    .DESCRIPTION
        Without -Id, lists dead-account lifecycles (GET /api/v1/reseller/dead-accounts): by default the inactive
        and removal-blocked ones, most recent evidence first. With -Id, gets one lifecycle with up to 10 recent
        evidence items and the available actions (GET /api/v1/reseller/dead-accounts/{lifecycle}).
        Needs the scope reports:read.

    .PARAMETER Id
        The lifecycle ID.

    .PARAMETER CompanyId
        Only lifecycles of this company. Accepts pipeline input by property name, so companies from
        Get-EmpowSecCompany can be piped in.

    .PARAMETER Status
        active, suspected, inactive, removal_blocked or removed. Default: inactive and removal_blocked.

    .PARAMETER Email
        Partial e-mail search.

    .PARAMETER All
        Read every page.

    .PARAMETER Page
        The page to read (default 1). Ignored with -All, -First and -Skip.

    .PARAMETER PerPage
        Items per page, 1-100.

    .EXAMPLE
        Get-EmpowSecDeadAccount -All

        Lists every inactive or removal-blocked account across your companies.

    .EXAMPLE
        Get-EmpowSecCompany -Id 101 | Get-EmpowSecDeadAccount -Status suspected -All

        Lists the suspected dead accounts of company 101.

    .OUTPUTS
        EmpowSec.DeadAccount
    #>
    [CmdletBinding(DefaultParameterSetName = 'List', SupportsPaging = $true)]
    [OutputType('EmpowSec.DeadAccount')]
    param(
        [Parameter(ParameterSetName = 'ById', Mandatory = $true, Position = 0)]
        [Alias('LifecycleId')]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $Id,

        [Parameter(ParameterSetName = 'List', ValueFromPipelineByPropertyName = $true)]
        [Alias('company_id')]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $CompanyId,

        [Parameter(ParameterSetName = 'List')]
        [ValidateSet('active', 'suspected', 'inactive', 'removal_blocked', 'removed')]
        [string] $Status,

        [Parameter(ParameterSetName = 'List')]
        [ValidateLength(1, 255)]
        [string] $Email,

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
            $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'partnerGetDeadAccount' -PathParameter @{ lifecycle = $Id }
            if ($null -ne $response) { ConvertTo-EmpowSecDeadAccount -InputObject $response.data }
            return
        }

        $query = ConvertTo-EmpowSecRequestMap -BoundParameters $PSBoundParameters -FieldMap ([ordered]@{ CompanyId = 'company_id'; Status = 'status'; Email = 'email' })
        Invoke-EmpowSecListOperation -Cmdlet $PSCmdlet -OperationId 'partnerListDeadAccounts' -Query $query -All:$All -Page $Page -PerPage $PerPage -Decorate {
            param($lifecycleItem)
            ConvertTo-EmpowSecDeadAccount -InputObject $lifecycleItem
        }
    }
}

function Invoke-EmpowSecDeadAccountAction {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [System.Management.Automation.PSCmdlet] $Cmdlet,

        [Parameter(Mandatory = $true)]
        [string] $OperationId,

        [Parameter(Mandatory = $true)]
        [int] $Id,

        [switch] $PassThru
    )

    $response = Invoke-EmpowSecOperation -Cmdlet $Cmdlet -OperationId $OperationId -PathParameter @{ lifecycle = $Id }
    if ($null -ne $response) {
        Write-Verbose $response.message
        if ($PassThru) { ConvertTo-EmpowSecDeadAccount -InputObject $response.data }
    }
}

function Deny-EmpowSecDeadAccount {
    <#
    .SYNOPSIS
        Dismisses a dead-account finding as a false positive (Partner API).

    .DESCRIPTION
        POST /api/v1/reseller/dead-accounts/{lifecycle}/dismiss: the account is not dead; the lifecycle goes
        back to active. Works for inactive or removal-blocked lifecycles with an actionable company user
        (otherwise DEAD_ACCOUNT_ACTION_UNAVAILABLE). Needs the scope users:write.

    .PARAMETER Id
        The lifecycle ID. Accepts pipeline input by property name.

    .PARAMETER PassThru
        Returns the lifecycle.

    .EXAMPLE
        Deny-EmpowSecDeadAccount -Id 42

        Dismisses lifecycle 42 as a false positive.

    .EXAMPLE
        Get-EmpowSecDeadAccount -Email 'shared-mailbox@example.com' | Deny-EmpowSecDeadAccount -WhatIf

        Shows which findings would be dismissed.

    .OUTPUTS
        EmpowSec.DeadAccount, with -PassThru.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('EmpowSec.DeadAccount')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipelineByPropertyName = $true)]
        [Alias('LifecycleId')]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $Id,

        [switch] $PassThru
    )

    process {
        if (-not $PSCmdlet.ShouldProcess("dead-account lifecycle $Id", 'Dismiss as a false positive')) { return }
        Invoke-EmpowSecDeadAccountAction -Cmdlet $PSCmdlet -OperationId 'partnerDismissDeadAccount' -Id $Id -PassThru:$PassThru
    }
}

function Restore-EmpowSecDeadAccount {
    <#
    .SYNOPSIS
        Reactivates the user of a dead-account finding (Partner API).

    .DESCRIPTION
        POST /api/v1/reseller/dead-accounts/{lifecycle}/reactivate: resets the lifecycle to active and
        reactivates the company user. Works for inactive or removal-blocked lifecycles with an actionable
        company user (otherwise DEAD_ACCOUNT_ACTION_UNAVAILABLE). Needs the scope users:write.

    .PARAMETER Id
        The lifecycle ID. Accepts pipeline input by property name.

    .PARAMETER PassThru
        Returns the lifecycle.

    .EXAMPLE
        Restore-EmpowSecDeadAccount -Id 42 -PassThru

        Reactivates the user of lifecycle 42.

    .OUTPUTS
        EmpowSec.DeadAccount, with -PassThru.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('EmpowSec.DeadAccount')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipelineByPropertyName = $true)]
        [Alias('LifecycleId')]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $Id,

        [switch] $PassThru
    )

    process {
        if (-not $PSCmdlet.ShouldProcess("dead-account lifecycle $Id", 'Reactivate the user')) { return }
        Invoke-EmpowSecDeadAccountAction -Cmdlet $PSCmdlet -OperationId 'partnerReactivateDeadAccount' -Id $Id -PassThru:$PassThru
    }
}

function Remove-EmpowSecDeadAccount {
    <#
    .SYNOPSIS
        Removes the user of a dead-account finding from the company now (Partner API).

    .DESCRIPTION
        DELETE /api/v1/reseller/dead-accounts/{lifecycle}/remove-now: removes the inactive user from the company
        immediately when the policy allows it. DEAD_ACCOUNT_REMOVAL_BLOCKED when the user cannot be removed
        automatically (for example the last Company Admin). Needs the scope users:delete. Asks for confirmation
        unless -Force or -Confirm:$false.

    .PARAMETER Id
        The lifecycle ID. Accepts pipeline input by property name.

    .PARAMETER Force
        Does not ask for confirmation.

    .PARAMETER PassThru
        Returns the lifecycle.

    .EXAMPLE
        Remove-EmpowSecDeadAccount -Id 42

        Removes the user of lifecycle 42 after confirmation.

    .EXAMPLE
        Get-EmpowSecDeadAccount -Status inactive -All | Where-Object { $_.available_actions.remove_now } | Remove-EmpowSecDeadAccount -WhatIf

        Shows which inactive users could be removed now.

    .OUTPUTS
        EmpowSec.DeadAccount, with -PassThru.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    [OutputType('EmpowSec.DeadAccount')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipelineByPropertyName = $true)]
        [Alias('LifecycleId')]
        [ValidateRange(1, [int]::MaxValue)]
        [int] $Id,

        [switch] $Force,

        [switch] $PassThru
    )

    begin {
        if ($Force -and -not $PSBoundParameters.ContainsKey('Confirm')) { $ConfirmPreference = 'None' }
    }

    process {
        if (-not $PSCmdlet.ShouldProcess("dead-account lifecycle $Id", 'Remove the user from the company now')) { return }
        Invoke-EmpowSecDeadAccountAction -Cmdlet $PSCmdlet -OperationId 'partnerRemoveDeadAccountNow' -Id $Id -PassThru:$PassThru
    }
}
