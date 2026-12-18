# Small helpers shared by the cmdlets.

function ConvertFrom-EmpowSecSecureString {
    <#
    .SYNOPSIS
        Returns the plain text of a SecureString, for the moment it is put into a request.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [System.Security.SecureString] $SecureString
    )

    (New-Object -TypeName System.Net.NetworkCredential -ArgumentList '', $SecureString).Password
}

function ConvertTo-EmpowSecSecureString {
    <#
    .SYNOPSIS
        Wraps a plain string (for example a value read from an environment variable) in a read-only SecureString.
    #>
    [CmdletBinding()]
    [OutputType([System.Security.SecureString])]
    param(
        [Parameter(Mandatory = $true)]
        [string] $String
    )

    $secure = New-Object -TypeName System.Security.SecureString
    foreach ($character in $String.ToCharArray()) {
        $secure.AppendChar($character)
    }
    $secure.MakeReadOnly()
    $secure
}

function ConvertTo-EmpowSecUtcDateTime {
    <#
    .SYNOPSIS
        Converts an API timestamp (ISO 8601 string, or a DateTime that PowerShell 7 already parsed) to a UTC DateTime.
        Returns the value unchanged when it is not a timestamp.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()]
        [object] $Value
    )

    if ($Value -is [datetime]) {
        if ($Value.Kind -eq [System.DateTimeKind]::Local) { return $Value.ToUniversalTime() }
        return $Value
    }
    if ($Value -is [string] -and $Value -match '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}') {
        $parsed = [DateTimeOffset]::MinValue
        $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal
        if ([DateTimeOffset]::TryParse($Value, [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref] $parsed)) {
            return $parsed.UtcDateTime
        }
    }
    $Value
}

function ConvertTo-EmpowSecOutput {
    <#
    .SYNOPSIS
        Gives an API object its EmpowSec type name (for formatting and filtering), turns its top-level
        timestamps (properties ending in _at) into UTC DateTime values and adds extra properties.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowNull()]
        [object] $InputObject,

        [Parameter(Mandatory = $true)]
        [string] $TypeName,

        [System.Collections.IDictionary] $AddProperty
    )

    if ($null -eq $InputObject) { return }

    $object = $InputObject
    if ($object -isnot [psobject] -or $object -is [System.Collections.IDictionary]) {
        $object = [pscustomobject] $object
    }

    foreach ($property in @($object.PSObject.Properties)) {
        if ($property.MemberType -eq 'NoteProperty' -and $property.Name -like '*_at') {
            $property.Value = ConvertTo-EmpowSecUtcDateTime -Value $property.Value
        }
    }

    if ($null -ne $AddProperty) {
        foreach ($name in $AddProperty.Keys) {
            $object | Add-Member -MemberType NoteProperty -Name $name -Value $AddProperty[$name] -Force
        }
    }

    $object.PSObject.TypeNames.Insert(0, $TypeName)
    $object
}

function ConvertTo-EmpowSecRequestMap {
    <#
    .SYNOPSIS
        Builds a request body or query from the bound parameters of a cmdlet.
    .DESCRIPTION
        $FieldMap maps parameter names to API field names. Only bound parameters are sent. SecureString
        values are sent as plain text, switches and booleans as true/false, DateTime values as YYYY-MM-DD.
        An empty string sends null for the fields in $NullableField (the API clears them).
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary] $BoundParameters,

        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary] $FieldMap,

        [string[]] $NullableField = @()
    )

    $map = [ordered]@{}
    foreach ($parameterName in $FieldMap.Keys) {
        if (@($BoundParameters.Keys) -notcontains $parameterName) { continue }

        $field = $FieldMap[$parameterName]
        $value = $BoundParameters[$parameterName]

        if ($value -is [System.Security.SecureString]) {
            $value = ConvertFrom-EmpowSecSecureString -SecureString $value
        }
        elseif ($value -is [System.Management.Automation.SwitchParameter]) {
            $value = $value.IsPresent
        }
        elseif ($value -is [datetime]) {
            $value = $value.ToString('yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture)
        }
        elseif ($value -is [string] -and $value.Length -eq 0 -and $NullableField -contains $field) {
            $value = $null
        }

        $map[$field] = $value
    }
    $map
}

function Format-EmpowSecDateTimeParameter {
    <#
    .SYNOPSIS
        Formats a DateTime for a query or body field that takes a date or a date and time: a value without
        a time of day is sent as YYYY-MM-DD, any other value as an ISO 8601 UTC timestamp.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [datetime] $Value
    )

    $invariant = [System.Globalization.CultureInfo]::InvariantCulture
    if ($Value.TimeOfDay -eq [TimeSpan]::Zero) {
        return $Value.ToString('yyyy-MM-dd', $invariant)
    }
    $Value.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", $invariant)
}

function Get-EmpowSecPropertyValue {
    <#
    .SYNOPSIS
        Reads the first present, non-empty value of the given property (or key) names from an object or
        dictionary, case-insensitively. Used to read CSV rows with different column spellings.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowNull()]
        [object] $InputObject,

        [Parameter(Mandatory = $true)]
        [string[]] $Name
    )

    if ($null -eq $InputObject) { return $null }

    foreach ($candidate in $Name) {
        $value = $null
        if ($InputObject -is [System.Collections.IDictionary]) {
            foreach ($key in $InputObject.Keys) {
                if ([string]::Equals([string] $key, $candidate, [System.StringComparison]::OrdinalIgnoreCase)) {
                    $value = $InputObject[$key]
                    break
                }
            }
        }
        else {
            $property = $InputObject.PSObject.Properties[$candidate]
            if ($null -ne $property) { $value = $property.Value }
        }

        if ($null -ne $value -and -not ($value -is [string] -and [string]::IsNullOrWhiteSpace($value))) {
            if ($value -is [string]) { return $value.Trim() }
            return $value
        }
    }
    $null
}
