# Registry of the EmpowSec API operations this module calls.
#
# One entry per operation of the OpenAPI description (spec/empowsec-api.yaml). Every cmdlet calls the API
# through Invoke-EmpowSecOperation with an OperationId from this table, so adding an operation means adding
# one line here and a cmdlet that uses it. tests/Parity.Tests.ps1 checks this table against the spec
# (operationId, method, path and scopes) and checks that every cmdlet named here sends that request.
#
# Scopes: the scopes the spec accepts for the operation. Either one is enough when two are listed.

$script:EmpowSecOperations = @(
    # Partner API: authentication
    @{ Id = 'partnerIssueToken';            Api = 'Partner'; Method = 'POST';   Path = '/api/v1/reseller/oauth/token';                               Command = 'Connect-EmpowSec';                     Scopes = @() }
    # Partner API: companies
    @{ Id = 'partnerListCompanies';         Api = 'Partner'; Method = 'GET';    Path = '/api/v1/reseller/companies';                                 Command = 'Get-EmpowSecCompany';                  Scopes = @('companies:read') }
    @{ Id = 'partnerCreateCompany';         Api = 'Partner'; Method = 'POST';   Path = '/api/v1/reseller/companies';                                 Command = 'New-EmpowSecCompany';                  Scopes = @('companies:write') }
    @{ Id = 'partnerGetCompany';            Api = 'Partner'; Method = 'GET';    Path = '/api/v1/reseller/companies/{company}';                       Command = 'Get-EmpowSecCompany';                  Scopes = @('companies:read') }
    @{ Id = 'partnerUpdateCompany';         Api = 'Partner'; Method = 'PUT';    Path = '/api/v1/reseller/companies/{company}';                       Command = 'Set-EmpowSecCompany';                  Scopes = @('companies:write') }
    @{ Id = 'partnerPatchCompany';          Api = 'Partner'; Method = 'PATCH';  Path = '/api/v1/reseller/companies/{company}';                       Command = 'Set-EmpowSecCompany';                  Scopes = @('companies:write') }
    @{ Id = 'partnerDeleteCompany';         Api = 'Partner'; Method = 'DELETE'; Path = '/api/v1/reseller/companies/{company}';                       Command = 'Remove-EmpowSecCompany';               Scopes = @('companies:delete') }
    @{ Id = 'partnerSuspendCompany';        Api = 'Partner'; Method = 'POST';   Path = '/api/v1/reseller/companies/{company}/suspend';               Command = 'Suspend-EmpowSecCompany';              Scopes = @('companies:write') }
    @{ Id = 'partnerUnsuspendCompany';      Api = 'Partner'; Method = 'POST';   Path = '/api/v1/reseller/companies/{company}/unsuspend';             Command = 'Resume-EmpowSecCompany';               Scopes = @('companies:write') }
    # Partner API: seats
    @{ Id = 'partnerGetSeatSummary';        Api = 'Partner'; Method = 'GET';    Path = '/api/v1/reseller/seats/summary';                             Command = 'Get-EmpowSecSeatSummary';              Scopes = @('seats:read') }
    @{ Id = 'partnerGetCompanySeats';       Api = 'Partner'; Method = 'GET';    Path = '/api/v1/reseller/companies/{company}/seats';                 Command = 'Get-EmpowSecCompanySeat';              Scopes = @('seats:read') }
    @{ Id = 'partnerUpdateCompanySeats';    Api = 'Partner'; Method = 'PATCH';  Path = '/api/v1/reseller/companies/{company}/seats';                 Command = 'Set-EmpowSecCompanySeat';              Scopes = @('seats:write') }
    @{ Id = 'partnerSyncCompanySeats';      Api = 'Partner'; Method = 'POST';   Path = '/api/v1/reseller/companies/{company}/seats/sync';            Command = 'Sync-EmpowSecCompanySeat';             Scopes = @('seats:write') }
    # Partner API: users
    @{ Id = 'partnerListUsers';             Api = 'Partner'; Method = 'GET';    Path = '/api/v1/reseller/companies/{company}/users';                 Command = 'Get-EmpowSecCompanyUser';              Scopes = @('users:read') }
    @{ Id = 'partnerCreateUser';            Api = 'Partner'; Method = 'POST';   Path = '/api/v1/reseller/companies/{company}/users';                 Command = 'New-EmpowSecCompanyUser';              Scopes = @('users:write') }
    @{ Id = 'partnerGetUser';               Api = 'Partner'; Method = 'GET';    Path = '/api/v1/reseller/companies/{company}/users/{user}';          Command = 'Get-EmpowSecCompanyUser';              Scopes = @('users:read') }
    @{ Id = 'partnerUpdateUser';            Api = 'Partner'; Method = 'PUT';    Path = '/api/v1/reseller/companies/{company}/users/{user}';          Command = 'Set-EmpowSecCompanyUser';              Scopes = @('users:write') }
    @{ Id = 'partnerPatchUser';             Api = 'Partner'; Method = 'PATCH';  Path = '/api/v1/reseller/companies/{company}/users/{user}';          Command = 'Set-EmpowSecCompanyUser';              Scopes = @('users:write') }
    @{ Id = 'partnerRemoveUser';            Api = 'Partner'; Method = 'DELETE'; Path = '/api/v1/reseller/companies/{company}/users/{user}';          Command = 'Remove-EmpowSecCompanyUser';           Scopes = @('users:delete') }
    # Partner API: reports
    @{ Id = 'partnerUsageReport';           Api = 'Partner'; Method = 'GET';    Path = '/api/v1/reseller/reports/usage';                             Command = 'Get-EmpowSecUsageReport';              Scopes = @('reports:read') }
    @{ Id = 'partnerTrainingReport';        Api = 'Partner'; Method = 'GET';    Path = '/api/v1/reseller/reports/training';                          Command = 'Get-EmpowSecTrainingReport';           Scopes = @('reports:read') }
    @{ Id = 'partnerPhishingReport';        Api = 'Partner'; Method = 'GET';    Path = '/api/v1/reseller/reports/phishing';                          Command = 'Get-EmpowSecPhishingReport';           Scopes = @('reports:read') }
    @{ Id = 'partnerSmsReport';             Api = 'Partner'; Method = 'GET';    Path = '/api/v1/reseller/reports/phishing-sms';                      Command = 'Get-EmpowSecPhishingReport';           Scopes = @('reports:read') }
    @{ Id = 'partnerVoiceReport';           Api = 'Partner'; Method = 'GET';    Path = '/api/v1/reseller/reports/phishing-voice';                    Command = 'Get-EmpowSecPhishingReport';           Scopes = @('reports:read') }
    # Partner API: dead accounts
    @{ Id = 'partnerListDeadAccounts';      Api = 'Partner'; Method = 'GET';    Path = '/api/v1/reseller/dead-accounts';                             Command = 'Get-EmpowSecDeadAccount';              Scopes = @('reports:read') }
    @{ Id = 'partnerGetDeadAccount';        Api = 'Partner'; Method = 'GET';    Path = '/api/v1/reseller/dead-accounts/{lifecycle}';                 Command = 'Get-EmpowSecDeadAccount';              Scopes = @('reports:read') }
    @{ Id = 'partnerDismissDeadAccount';    Api = 'Partner'; Method = 'POST';   Path = '/api/v1/reseller/dead-accounts/{lifecycle}/dismiss';         Command = 'Deny-EmpowSecDeadAccount';             Scopes = @('users:write') }
    @{ Id = 'partnerReactivateDeadAccount'; Api = 'Partner'; Method = 'POST';   Path = '/api/v1/reseller/dead-accounts/{lifecycle}/reactivate';      Command = 'Restore-EmpowSecDeadAccount';          Scopes = @('users:write') }
    @{ Id = 'partnerRemoveDeadAccountNow';  Api = 'Partner'; Method = 'DELETE'; Path = '/api/v1/reseller/dead-accounts/{lifecycle}/remove-now';      Command = 'Remove-EmpowSecDeadAccount';           Scopes = @('users:delete') }
    # Company API: authentication
    @{ Id = 'companyIssueToken';            Api = 'Company'; Method = 'POST';   Path = '/api/v1/company/oauth/token';                                Command = 'Connect-EmpowSec';                     Scopes = @() }
    # Company API: users
    @{ Id = 'companyListUsers';             Api = 'Company'; Method = 'GET';    Path = '/api/v1/company/users';                                      Command = 'Get-EmpowSecUser';                     Scopes = @('users:read') }
    @{ Id = 'companyCreateUser';            Api = 'Company'; Method = 'POST';   Path = '/api/v1/company/users';                                      Command = 'New-EmpowSecUser';                     Scopes = @('users:write') }
    @{ Id = 'companyBulkCreateUsers';       Api = 'Company'; Method = 'POST';   Path = '/api/v1/company/users/bulk';                                 Command = 'Import-EmpowSecUser';                  Scopes = @('users:write') }
    @{ Id = 'companyGetUser';               Api = 'Company'; Method = 'GET';    Path = '/api/v1/company/users/{user}';                               Command = 'Get-EmpowSecUser';                     Scopes = @('users:read') }
    @{ Id = 'companyUpdateUser';            Api = 'Company'; Method = 'PUT';    Path = '/api/v1/company/users/{user}';                               Command = 'Set-EmpowSecUser';                     Scopes = @('users:write') }
    @{ Id = 'companyRemoveUser';            Api = 'Company'; Method = 'DELETE'; Path = '/api/v1/company/users/{user}';                               Command = 'Remove-EmpowSecUser';                  Scopes = @('users:delete') }
    # Company API: training data
    @{ Id = 'companyGetUserTraining';       Api = 'Company'; Method = 'GET';    Path = '/api/v1/company/users/{user}/training';                      Command = 'Get-EmpowSecUserTraining';             Scopes = @('users:read', 'training:read') }
    @{ Id = 'companyTrainingReport';        Api = 'Company'; Method = 'GET';    Path = '/api/v1/company/reports/training';                           Command = 'Get-EmpowSecTrainingReport';           Scopes = @('reports:read', 'training:read') }
    # Company API: phishing data
    @{ Id = 'companyGetUserPhishing';       Api = 'Company'; Method = 'GET';    Path = '/api/v1/company/users/{user}/phishing';                      Command = 'Get-EmpowSecUserPhishingResult';       Scopes = @('users:read', 'phishing:read') }
    @{ Id = 'companyPhishingReport';        Api = 'Company'; Method = 'GET';    Path = '/api/v1/company/reports/phishing';                           Command = 'Get-EmpowSecPhishingReport';           Scopes = @('reports:read', 'phishing:read') }
    @{ Id = 'companySmsReport';             Api = 'Company'; Method = 'GET';    Path = '/api/v1/company/reports/phishing-sms';                       Command = 'Get-EmpowSecPhishingReport';           Scopes = @('reports:read', 'phishing:read') }
    @{ Id = 'companyVoiceReport';           Api = 'Company'; Method = 'GET';    Path = '/api/v1/company/reports/phishing-voice';                     Command = 'Get-EmpowSecPhishingReport';           Scopes = @('reports:read', 'phishing:read') }
    @{ Id = 'companyRiskScores';            Api = 'Company'; Method = 'GET';    Path = '/api/v1/company/reports/risk-scores';                        Command = 'Get-EmpowSecRiskScore';                Scopes = @('reports:read', 'phishing:read') }
    # Company API: governance reports
    @{ Id = 'companyGovernanceReport';      Api = 'Company'; Method = 'GET';    Path = '/api/v1/company/reports/governance';                         Command = 'Get-EmpowSecGovernanceReport';         Scopes = @('reports:read', 'mail_security.governance:read') }
    @{ Id = 'companyListGovernanceEvidence'; Api = 'Company'; Method = 'GET';   Path = '/api/v1/company/governance/evidence';                        Command = 'Get-EmpowSecGovernanceEvidence';       Scopes = @('governance:read', 'mail_security.governance:read') }
    @{ Id = 'companyListCompliancePacks';   Api = 'Company'; Method = 'GET';    Path = '/api/v1/company/governance/compliance-packs';                Command = 'Get-EmpowSecCompliancePack';           Scopes = @('governance:read', 'mail_security.governance:read') }
    @{ Id = 'companyGetControlEvidence';    Api = 'Company'; Method = 'GET';    Path = '/api/v1/company/governance/compliance-controls/{control}/evidence'; Command = 'Get-EmpowSecComplianceControlEvidence'; Scopes = @('governance:read', 'mail_security.governance:read') }
    # Company API: SIEM connectors
    @{ Id = 'companyListSiemConnectors';    Api = 'Company'; Method = 'GET';    Path = '/api/v1/company/governance/siem-connectors';                 Command = 'Get-EmpowSecSiemConnector';            Scopes = @('governance.siem:write', 'governance:read', 'mail_security.governance:read') }
    @{ Id = 'companyCreateSiemConnector';   Api = 'Company'; Method = 'POST';   Path = '/api/v1/company/governance/siem-connectors';                 Command = 'New-EmpowSecSiemConnector';            Scopes = @('governance.siem:write') }
    @{ Id = 'companySiemHealth';            Api = 'Company'; Method = 'GET';    Path = '/api/v1/company/governance/siem-connectors/health';          Command = 'Get-EmpowSecSiemConnectorHealth';      Scopes = @('governance:read', 'mail_security.governance:read') }
    @{ Id = 'companyGetSiemConnector';      Api = 'Company'; Method = 'GET';    Path = '/api/v1/company/governance/siem-connectors/{connector}';     Command = 'Get-EmpowSecSiemConnector';            Scopes = @('governance.siem:write', 'governance:read', 'mail_security.governance:read') }
    @{ Id = 'companyUpdateSiemConnector';   Api = 'Company'; Method = 'PATCH';  Path = '/api/v1/company/governance/siem-connectors/{connector}';     Command = 'Set-EmpowSecSiemConnector';            Scopes = @('governance.siem:write') }
    @{ Id = 'companyDeleteSiemConnector';   Api = 'Company'; Method = 'DELETE'; Path = '/api/v1/company/governance/siem-connectors/{connector}';     Command = 'Remove-EmpowSecSiemConnector';         Scopes = @('governance.siem:write') }
    @{ Id = 'companyPauseSiemConnector';    Api = 'Company'; Method = 'POST';   Path = '/api/v1/company/governance/siem-connectors/{connector}/pause'; Command = 'Suspend-EmpowSecSiemConnector';      Scopes = @('governance.siem:write') }
    @{ Id = 'companyResumeSiemConnector';   Api = 'Company'; Method = 'POST';   Path = '/api/v1/company/governance/siem-connectors/{connector}/resume'; Command = 'Resume-EmpowSecSiemConnector';      Scopes = @('governance.siem:write') }
    @{ Id = 'companyListSiemDeliveries';    Api = 'Company'; Method = 'GET';    Path = '/api/v1/company/governance/siem-connectors/{connector}/deliveries'; Command = 'Get-EmpowSecSiemDelivery';      Scopes = @('governance.siem:write', 'governance:read', 'mail_security.governance:read') }
    @{ Id = 'companyRetrySiemDeliveries';   Api = 'Company'; Method = 'POST';   Path = '/api/v1/company/governance/siem-connectors/{connector}/deliveries/retry'; Command = 'Restart-EmpowSecSiemDelivery'; Scopes = @('governance.siem:write') }
    @{ Id = 'companyRetrySiemDelivery';     Api = 'Company'; Method = 'POST';   Path = '/api/v1/company/governance/siem-connectors/{connector}/deliveries/{delivery}/retry'; Command = 'Restart-EmpowSecSiemDelivery'; Scopes = @('governance.siem:write') }
    @{ Id = 'companyTestSiemConnector';     Api = 'Company'; Method = 'POST';   Path = '/api/v1/company/governance/siem-connectors/{connector}/test'; Command = 'Test-EmpowSecSiemConnector';          Scopes = @('governance.siem:write', 'governance:write', 'mail_security.governance:write') }
    # Company API: evidence exports
    @{ Id = 'companyListEvidenceExports';   Api = 'Company'; Method = 'GET';    Path = '/api/v1/company/governance/evidence-exports';                Command = 'Get-EmpowSecEvidenceExport';           Scopes = @('governance:read', 'mail_security.governance:read') }
    @{ Id = 'companyCreateEvidenceExport';  Api = 'Company'; Method = 'POST';   Path = '/api/v1/company/governance/evidence-exports';                Command = 'New-EmpowSecEvidenceExport';           Scopes = @('governance:write', 'mail_security.governance:write') }
    @{ Id = 'companyDownloadEvidenceExport'; Api = 'Company'; Method = 'GET';   Path = '/api/v1/company/governance/evidence-exports/{export}/download'; Command = 'Save-EmpowSecEvidenceExport';     Scopes = @('governance:read', 'mail_security.governance:read') }
)

$script:EmpowSecOperationIndex = @{}
foreach ($operation in $script:EmpowSecOperations) {
    $script:EmpowSecOperationIndex[$operation.Id] = $operation
}
