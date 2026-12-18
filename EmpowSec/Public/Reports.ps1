# Reports. Training and phishing reports exist in both APIs; the cmdlets use the API of the connection.

function Get-EmpowSecDateRangeQuery {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary] $BoundParameters
    )

    ConvertTo-EmpowSecRequestMap -BoundParameters $BoundParameters -FieldMap ([ordered]@{ StartDate = 'start_date'; EndDate = 'end_date' })
}

function Get-EmpowSecUsageReport {
    <#
    .SYNOPSIS
        Gets the seat usage report of your partner account (Partner API).

    .DESCRIPTION
        GET /api/v1/reseller/reports/usage: the seat pool summary, the true-up state and every company with its
        seats (data.companies). Useful for monthly PSA billing exports. Needs the scope reports:read.

    .EXAMPLE
        (Get-EmpowSecUsageReport).companies | ForEach-Object { [pscustomobject]@{ Company = $_.name; Seats = $_.seats.used } } | Export-Csv .\usage.csv -NoTypeInformation

        Exports the seats used per company to a CSV file.

    .OUTPUTS
        EmpowSec.UsageReport
    #>
    [CmdletBinding()]
    [OutputType('EmpowSec.UsageReport')]
    param()

    $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'partnerUsageReport'
    if ($null -ne $response) { ConvertTo-EmpowSecOutput -InputObject $response.data -TypeName 'EmpowSec.UsageReport' }
}

function Get-EmpowSecTrainingReport {
    <#
    .SYNOPSIS
        Gets the training report (Partner API or Company API).

    .DESCRIPTION
        Training assignments created in the date range (default: the last three months), how many are
        completed, in progress and overdue now, and the completion rate.

        - Partner API (GET /api/v1/reseller/reports/training): totals across your companies and by_company.
          Needs the scope reports:read.
        - Company API (GET /api/v1/company/reports/training): totals, by_trigger_type, by_department and
          monthly_trend. Needs reports:read or training:read.

    .PARAMETER StartDate
        First day of the range (sent as YYYY-MM-DD).

    .PARAMETER EndDate
        Last day of the range, inclusive (sent as YYYY-MM-DD).

    .EXAMPLE
        Get-EmpowSecTrainingReport -StartDate 2026-10-01 -EndDate 2026-12-31

        Gets the training report of the fourth quarter.

    .EXAMPLE
        (Get-EmpowSecTrainingReport).by_department | Sort-Object completion_rate | Format-Table

        Company API: shows the completion rate per department, lowest first.

    .OUTPUTS
        EmpowSec.TrainingReport
    #>
    [CmdletBinding()]
    [OutputType('EmpowSec.TrainingReport')]
    param(
        [datetime] $StartDate,

        [datetime] $EndDate
    )

    $connection = Get-EmpowSecActiveConnection -Cmdlet $PSCmdlet
    $operationId = 'companyTrainingReport'
    if ($connection.Api -eq 'Partner') { $operationId = 'partnerTrainingReport' }

    $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId $operationId -Query (Get-EmpowSecDateRangeQuery -BoundParameters $PSBoundParameters)
    if ($null -ne $response) { ConvertTo-EmpowSecOutput -InputObject $response.data -TypeName 'EmpowSec.TrainingReport' }
}

function Get-EmpowSecPhishingReport {
    <#
    .SYNOPSIS
        Gets the phishing simulation report for e-mail, SMS or voice (Partner API or Company API).

    .DESCRIPTION
        Simulations of campaigns created in the date range (default: the last three months). Only messages
        actually sent (calls actually placed) count, and every rate is calculated over them.

        | Channel | Partner API                              | Company API                            |
        | Email   | GET /api/v1/reseller/reports/phishing        | GET /api/v1/company/reports/phishing       |
        | Sms     | GET /api/v1/reseller/reports/phishing-sms    | GET /api/v1/company/reports/phishing-sms   |
        | Voice   | GET /api/v1/reseller/reports/phishing-voice  | GET /api/v1/company/reports/phishing-voice |

        Partner API: scope reports:read; the report has by_company. Company API: reports:read or
        phishing:read; the report has by_campaign, by_department and monthly_trend.

    .PARAMETER Channel
        Email (default), Sms or Voice.

    .PARAMETER StartDate
        First day of the range (sent as YYYY-MM-DD).

    .PARAMETER EndDate
        Last day of the range, inclusive (sent as YYYY-MM-DD).

    .EXAMPLE
        Get-EmpowSecPhishingReport

        Gets the e-mail phishing report of the last three months.

    .EXAMPLE
        (Get-EmpowSecPhishingReport -StartDate 2026-01-01).by_campaign | Sort-Object click_rate -Descending | Select-Object -First 5

        Company API: the five campaigns with the highest click rate this year.

    .EXAMPLE
        Get-EmpowSecPhishingReport -Channel Sms | Select-Object -ExpandProperty summary

        Shows the summary of the SMS simulations.

    .OUTPUTS
        EmpowSec.PhishingReport, EmpowSec.SmsPhishingReport or EmpowSec.VoicePhishingReport.
    #>
    [CmdletBinding()]
    [OutputType('EmpowSec.PhishingReport', 'EmpowSec.SmsPhishingReport', 'EmpowSec.VoicePhishingReport')]
    param(
        [ValidateSet('Email', 'Sms', 'Voice')]
        [string] $Channel = 'Email',

        [datetime] $StartDate,

        [datetime] $EndDate
    )

    $connection = Get-EmpowSecActiveConnection -Cmdlet $PSCmdlet
    $prefix = 'company'
    if ($connection.Api -eq 'Partner') { $prefix = 'partner' }

    switch ($Channel) {
        'Sms' { $operationId = $prefix + 'SmsReport'; $typeName = 'EmpowSec.SmsPhishingReport' }
        'Voice' { $operationId = $prefix + 'VoiceReport'; $typeName = 'EmpowSec.VoicePhishingReport' }
        default { $operationId = $prefix + 'PhishingReport'; $typeName = 'EmpowSec.PhishingReport' }
    }

    $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId $operationId -Query (Get-EmpowSecDateRangeQuery -BoundParameters $PSBoundParameters)
    if ($null -ne $response) { ConvertTo-EmpowSecOutput -InputObject $response.data -TypeName $typeName }
}

function Get-EmpowSecRiskScore {
    <#
    .SYNOPSIS
        Gets the risk score distribution of your company (Company API).

    .DESCRIPTION
        GET /api/v1/company/reports/risk-scores: the same per-company risk score the app shows (base 30, older
        events count less). The summary has the average and the distribution (low 0-25, medium 26-50, high
        51-75, critical 76-100); top_risk_users lists the 10 members with the highest scores; by_department
        the average per department. Needs reports:read or phishing:read.

    .EXAMPLE
        Get-EmpowSecRiskScore | Select-Object -ExpandProperty summary

        Shows the average risk score and the distribution.

    .EXAMPLE
        (Get-EmpowSecRiskScore).top_risk_users | Format-Table name, department, risk_score

        Lists the members with the highest risk scores.

    .OUTPUTS
        EmpowSec.RiskScoreReport
    #>
    [CmdletBinding()]
    [OutputType('EmpowSec.RiskScoreReport')]
    param()

    $response = Invoke-EmpowSecOperation -Cmdlet $PSCmdlet -OperationId 'companyRiskScores'
    if ($null -ne $response) { ConvertTo-EmpowSecOutput -InputObject $response.data -TypeName 'EmpowSec.RiskScoreReport' }
}
