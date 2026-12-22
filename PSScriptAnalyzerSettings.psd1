# PSScriptAnalyzer settings for the empowsec module (run by tools/Invoke-Tests.ps1 and CI).
@{
    Severity     = @('Error', 'Warning')
    ExcludeRules = @()
    Rules        = @{
        PSUseCompatibleSyntax = @{
            Enable         = $true
            TargetVersions = @('5.1', '7.0')
        }
    }
}
