# Module conventions: manifest, exports, verbs and nouns, ShouldProcess, help, files.

Describe 'Module conventions' {
    BeforeAll {
        . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
        Import-EmpowSecTestModule
        $manifestPath = Join-Path $global:EmpowSecTestRoot 'EmpowSec/EmpowSec.psd1'
        $manifest = Test-ModuleManifest -Path $manifestPath -ErrorAction Stop
        $module = Get-Module -Name EmpowSec
        $functions = @($module.ExportedFunctions.Values)
        $commonParameters = @([System.Management.Automation.PSCmdlet]::CommonParameters) + @([System.Management.Automation.PSCmdlet]::OptionalCommonParameters) + @('First', 'Skip', 'IncludeTotalCount')
        $changeVerbs = @('New', 'Set', 'Remove', 'Suspend', 'Resume', 'Sync', 'Import', 'Deny', 'Restore', 'Restart', 'Save')
    }

    AfterAll {
        Get-Module -Name EmpowSec | Remove-Module -Force
    }

    It 'has the manifest data of EmpowSec Corporation' {
        Assert-Equal 'EmpowSec' $manifest.Name
        Assert-Equal '0.1.0' ([string] $manifest.Version)
        Assert-Equal 'EmpowSec Corporation' $manifest.Author
        Assert-Equal 'EmpowSec Corporation' $manifest.CompanyName
        Assert-Equal '(c) 2026 EmpowSec Corporation. MIT License.' $manifest.Copyright
        Assert-Equal '5.1' ([string] $manifest.PowerShellVersion)
        Assert-Equal @('Desktop', 'Core') @($manifest.CompatiblePSEditions)
        Assert-Equal 'https://github.com/empowsec/empowsec-powershell' ([string] $manifest.ProjectUri)
        Assert-Equal 'https://github.com/empowsec/empowsec-powershell/blob/main/LICENSE' ([string] $manifest.LicenseUri)
        Assert-True (@($manifest.Tags).Count -gt 5) 'The manifest has tags.'
    }

    It 'exports exactly the functions listed in the manifest' {
        $listed = (Import-PowerShellDataFile -Path $manifestPath).FunctionsToExport
        Assert-Equal (@($listed) | Sort-Object) (@($module.ExportedFunctions.Keys) | Sort-Object)
        Assert-Equal 49 $functions.Count
        Assert-Equal (@('Get-EmpowSecCompanySeats', 'Set-EmpowSecCompanySeats', 'Sync-EmpowSecCompanySeats') | Sort-Object) (@($module.ExportedAliases.Keys) | Sort-Object)
    }

    It 'uses approved verbs and singular nouns with the EmpowSec prefix' {
        $approved = @(Get-Verb | ForEach-Object { $_.Verb })
        foreach ($function in $functions) {
            Assert-True ($approved -contains $function.Verb) "$($function.Name) uses an unapproved verb."
            Assert-Match '^EmpowSec([A-Z]|$)' $function.Noun "$($function.Name) has no EmpowSec prefix."
            Assert-NotMatch 's$' $function.Noun "$($function.Name) has a plural noun."
        }
    }

    It 'supports -WhatIf and -Confirm on every cmdlet that changes data' {
        foreach ($function in $functions | Where-Object { $changeVerbs -contains $_.Verb }) {
            $binding = $function.ScriptBlock.Attributes | Where-Object { $_ -is [System.Management.Automation.CmdletBindingAttribute] }
            Assert-True $binding.SupportsShouldProcess "$($function.Name) does not support ShouldProcess."
            Assert-True $function.Parameters.ContainsKey('WhatIf') "$($function.Name) has no -WhatIf."
        }
    }

    It 'asks for confirmation before deletes and suspensions' {
        foreach ($function in $functions | Where-Object { $_.Verb -eq 'Remove' -or $_.Verb -eq 'Suspend' }) {
            $binding = $function.ScriptBlock.Attributes | Where-Object { $_ -is [System.Management.Automation.CmdletBindingAttribute] }
            Assert-Equal 'High' ([string] $binding.ConfirmImpact) "$($function.Name) must have ConfirmImpact High."
            Assert-True $function.Parameters.ContainsKey('Force') "$($function.Name) has no -Force."
        }
    }

    It 'binds IDs from the pipeline by property name' {
        foreach ($name in 'Set-EmpowSecCompany', 'Remove-EmpowSecCompany', 'Get-EmpowSecCompanySeat', 'Set-EmpowSecCompanyUser', 'Remove-EmpowSecCompanyUser', 'Deny-EmpowSecDeadAccount', 'Set-EmpowSecUser', 'Remove-EmpowSecUser', 'Get-EmpowSecUserTraining', 'Test-EmpowSecSiemConnector', 'Set-EmpowSecSiemConnector', 'Remove-EmpowSecSiemConnector', 'Suspend-EmpowSecSiemConnector', 'Resume-EmpowSecSiemConnector', 'Get-EmpowSecSiemDelivery', 'Restart-EmpowSecSiemDelivery', 'Save-EmpowSecEvidenceExport') {
            $command = Get-Command -Name $name
            $byName = @($command.Parameters.Values | Where-Object { $_.Attributes | Where-Object { $_ -is [System.Management.Automation.ParameterAttribute] -and $_.ValueFromPipelineByPropertyName } })
            Assert-True ($byName.Count -gt 0) "$name binds nothing from the pipeline."
        }
    }

    It 'has comment-based help with a synopsis, a description, examples and every parameter' {
        foreach ($function in $functions) {
            $help = Get-Help -Name $function.Name -Full
            Assert-True ($help.Synopsis -and $help.Synopsis -notmatch "^\s*$($function.Name)") "$($function.Name) has no synopsis."
            Assert-True (@($help.description).Count -gt 0 -and ($help.description | Out-String).Trim().Length -gt 20) "$($function.Name) has no description."
            Assert-True (@($help.examples.example).Count -ge 1) "$($function.Name) has no example."
            foreach ($parameter in $function.Parameters.Keys) {
                if ($commonParameters -contains $parameter) { continue }
                $documented = @($help.parameters.parameter | Where-Object { $_.name -eq $parameter -and ($_.description | Out-String).Trim().Length -gt 0 })
                Assert-True ($documented.Count -eq 1) "$($function.Name) does not document -$parameter."
            }
        }
    }

    It 'loads the format file with views for the main types' {
        foreach ($typeName in 'EmpowSec.Company', 'EmpowSec.User', 'EmpowSec.CompanyUser', 'EmpowSec.DeadAccount', 'EmpowSec.BulkUserResult', 'EmpowSec.SiemConnector', 'EmpowSec.SiemConnectorHealth', 'EmpowSec.SiemConnectorTestResult', 'EmpowSec.SiemDelivery', 'EmpowSec.SiemRetryResult', 'EmpowSec.EvidenceExportFile') {
            Assert-NotNull (Get-FormatData -TypeName $typeName) "No view for $typeName."
        }
    }

    It 'keeps the module sources ASCII-only with LF line endings' {
        $files = Get-ChildItem -Path (Join-Path $global:EmpowSecTestRoot 'EmpowSec'), (Join-Path $global:EmpowSecTestRoot 'tests'), (Join-Path $global:EmpowSecTestRoot 'tools') -Recurse -File
        foreach ($file in $files) {
            $bytes = [System.IO.File]::ReadAllBytes($file.FullName)
            $nonAscii = @($bytes | Where-Object { $_ -gt 127 }).Count
            Assert-Equal 0 $nonAscii "$($file.Name) has non-ASCII bytes."
            Assert-False ([System.Text.Encoding]::ASCII.GetString($bytes).Contains("`r`n")) "$($file.Name) has CRLF line endings."
        }
    }
}
