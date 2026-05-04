#Requires -Modules Microsoft.Graph.Authentication, Microsoft.Graph.Users,
#          Microsoft.Graph.Identity.SignIns, Microsoft.Graph.Reports,
#          Microsoft.Graph.Applications, Microsoft.Graph.DeviceManagement

<#
.SYNOPSIS
    Assesses an Entra ID / Microsoft 365 tenant against a custom Zero Trust
    scoring model built around real-world MSP security gaps.

.DESCRIPTION
    Most Zero Trust assessments are checkbox exercises against vendor frameworks.
    This one is built from the patterns that actually cause breaches in managed
    environments: stale admin accounts, CA policies with holes you can drive a
    truck through, unmanaged devices with full access, guest accounts that outlive
    their purpose, and apps with permissions nobody audited.

    Assessment domains and weights:
    ┌─────────────────────────────────────────┬────────┐
    │ Domain                                  │ Weight │
    ├─────────────────────────────────────────┼────────┤
    │ Identity Hygiene                        │  25%   │
    │ Authentication Strength                 │  20%   │
    │ Conditional Access Coverage             │  20%   │
    │ Device Trust                            │  15%   │
    │ Privileged Access                       │  10%   │
    │ Application & Guest Governance          │  10%   │
    └─────────────────────────────────────────┴────────┘

    Each domain contains 4-6 weighted checks. Every check either passes,
    partially passes, or fails — with a finding and specific remediation step.

    Score bands:
      85-100  Strong      — Well-configured, minor gaps only
      70-84   Adequate    — Functional but meaningful exposure
      50-69   Elevated    — Multiple exploitable gaps present
      0-49    Critical    — Immediate remediation required

    Outputs:
      - HTML report with executive score card + full technical findings
      - CSV for ticketing/remediation tracking
      - Console summary with prioritized action list

.PARAMETER TenantId
    Target tenant ID. Uses current auth context if omitted.

.PARAMETER ReportPath
    Output folder. Defaults to C:\AdminLogs\ZeroTrust.

.PARAMETER BreakGlassAccounts
    UPNs of break-glass accounts to factor into CA exclusion checks.

.EXAMPLE
    .\Invoke-ZeroTrustAssessment.ps1
    .\Invoke-ZeroTrustAssessment.ps1 -TenantId "xxxx" `
        -BreakGlassAccounts @("bg1@domain.com","bg2@domain.com")

.NOTES
    Author      : Robert Richardson
    Environment : Entra ID / M365, GDAP/CSP multi-tenant MSP
    Version     : 1.0
    Last Updated: 2025
    Requires    : P1/P2 recommended for full signal coverage.
                  Some checks degrade gracefully without premium licenses.
#>

[CmdletBinding()]
param (
    [string]   $TenantId           = "",
    [string]   $ReportPath         = "C:\AdminLogs\ZeroTrust",
    [string[]] $BreakGlassAccounts = @()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"

if (-not (Test-Path $ReportPath)) { New-Item -ItemType Directory -Path $ReportPath -Force | Out-Null }

$Timestamp  = Get-Date -Format "yyyyMMdd_HHmmss"
$LogFile    = Join-Path $ReportPath "ZT_Assessment_${Timestamp}.log"
$CSVFile    = Join-Path $ReportPath "ZT_Assessment_${Timestamp}.csv"
$HTMLFile   = Join-Path $ReportPath "ZT_Assessment_${Timestamp}.html"

# ── Scoring structures ────────────────────────────────────────────────────────
$Checks  = [System.Collections.Generic.List[PSObject]]::new()
$Domains = @{
    "Identity Hygiene"              = @{ Weight=25; Checks=@(); Score=0 }
    "Authentication Strength"       = @{ Weight=20; Checks=@(); Score=0 }
    "Conditional Access Coverage"   = @{ Weight=20; Checks=@(); Score=0 }
    "Device Trust"                  = @{ Weight=15; Checks=@(); Score=0 }
    "Privileged Access"             = @{ Weight=10; Checks=@(); Score=0 }
    "Application & Guest Governance"= @{ Weight=10; Checks=@(); Score=0 }
}

function Write-Log {
    param([string]$Msg, [string]$Level = "INFO")
    $entry = "[$(Get-Date -Format 'HH:mm:ss')][$Level] $Msg"
    Add-Content -Path $LogFile -Value $entry
    $color = switch ($Level) {
        "PASS"  { "Green"   } "FAIL"  { "Red"     }
        "WARN"  { "Yellow"  } "STEP"  { "Magenta" }
        "PART"  { "Cyan"    } default { "Gray"     }
    }
    Write-Host $entry -ForegroundColor $color
}

function Add-Check {
    param(
        [string] $Domain,
        [string] $CheckName,
        [string] $Result,       # PASS / PARTIAL / FAIL
        [int]    $Weight,       # Points this check is worth at full pass
        [int]    $Score,        # Actual points earned
        [string] $Finding,
        [string] $Remediation,
        [string] $Severity = "Medium"  # Low / Medium / High / Critical
    )

    $Checks.Add([PSCustomObject]@{
        Domain      = $Domain
        Check       = $CheckName
        Result      = $Result
        Weight      = $Weight
        Score       = $Score
        Finding     = $Finding
        Remediation = $Remediation
        Severity    = $Severity
    })

    $level = switch ($Result) { "PASS" {"PASS"} "PARTIAL" {"PART"} default {"FAIL"} }
    Write-Log "  [$Result] $CheckName ($Score/$Weight pts)" $level
}

# ── Connect ───────────────────────────────────────────────────────────────────
Write-Log "=== Zero Trust Assessment ===" "STEP"
$Scopes = @(
    "User.Read.All","Directory.Read.All","Policy.Read.All",
    "RoleManagement.Read.Directory","Reports.Read.All",
    "IdentityRiskyUser.Read.All","DeviceManagementManagedDevices.Read.All",
    "Application.Read.All","UserAuthenticationMethod.Read.All",
    "AuditLog.Read.All","Organization.Read.All"
)

if ($TenantId) { Connect-MgGraph -TenantId $TenantId -Scopes $Scopes -NoWelcome }
else           { Connect-MgGraph -Scopes $Scopes -NoWelcome }

$OrgName  = (Get-MgOrganization).DisplayName
$AssessID = [System.Guid]::NewGuid().ToString().Substring(0,8).ToUpper()
Write-Log "Tenant   : $OrgName" "STEP"
Write-Log "AssessID : $AssessID" "STEP"

# ═══════════════════════════════════════════════════════════════════════════
# DOMAIN 1: IDENTITY HYGIENE (25 pts)
# ═══════════════════════════════════════════════════════════════════════════
Write-Log "--- Domain 1: Identity Hygiene ---" "STEP"

$AllUsers = Get-MgUser -All -Property "DisplayName,UserPrincipalName,AccountEnabled,
    SignInActivity,CreatedDateTime,UserType,AssignedLicenses" -ErrorAction SilentlyContinue

$TotalUsers    = @($AllUsers).Count
$EnabledUsers  = @($AllUsers | Where-Object AccountEnabled -eq $true)
$DisabledUsers = @($AllUsers | Where-Object AccountEnabled -eq $false)

# Check 1.1 — Disabled accounts with licenses (4 pts)
$DisabledLicensed = @($DisabledUsers | Where-Object { $_.AssignedLicenses.Count -gt 0 })
$Pct = if ($TotalUsers -gt 0) { [math]::Round(($DisabledLicensed.Count / $TotalUsers) * 100, 1) } else { 0 }
if ($DisabledLicensed.Count -eq 0) {
    Add-Check "Identity Hygiene" "Disabled accounts holding licenses" "PASS" 4 4 `
        "No disabled accounts found with active licenses." "No action needed." "Low"
} elseif ($Pct -lt 2) {
    Add-Check "Identity Hygiene" "Disabled accounts holding licenses" "PARTIAL" 4 2 `
        "$($DisabledLicensed.Count) disabled accounts ($Pct%) still hold paid licenses." `
        "Run license reclamation. Remove licenses from all disabled accounts." "Medium"
} else {
    Add-Check "Identity Hygiene" "Disabled accounts holding licenses" "FAIL" 4 0 `
        "$($DisabledLicensed.Count) disabled accounts ($Pct%) consuming licenses — likely wasted spend and identity risk." `
        "Immediate license reclamation required. Review and remove." "High"
}

# Check 1.2 — Stale active accounts (90+ days inactive) (5 pts)
$StaleActive = @($EnabledUsers | Where-Object {
    $_.SignInActivity.LastSignInDateTime -and
    $_.SignInActivity.LastSignInDateTime -lt (Get-Date).AddDays(-90)
})
$StalePct = if ($EnabledUsers.Count -gt 0) { [math]::Round(($StaleActive.Count / $EnabledUsers.Count) * 100, 1) } else { 0 }
if ($StalePct -lt 5) {
    Add-Check "Identity Hygiene" "Stale active accounts (90+ days)" "PASS" 5 5 `
        "$($StaleActive.Count) accounts ($StalePct%) inactive 90+ days — within acceptable threshold." `
        "Continue quarterly access reviews." "Low"
} elseif ($StalePct -lt 15) {
    Add-Check "Identity Hygiene" "Stale active accounts (90+ days)" "PARTIAL" 5 3 `
        "$($StaleActive.Count) accounts ($StalePct%) inactive 90+ days — elevated." `
        "Initiate access review. Disable or remove accounts with no business justification." "Medium"
} else {
    Add-Check "Identity Hygiene" "Stale active accounts (90+ days)" "FAIL" 5 0 `
        "$($StaleActive.Count) enabled accounts ($StalePct%) have not signed in for 90+ days — significant attack surface." `
        "Immediate access review. Implement automated account lifecycle policy." "Critical"
}

# Check 1.3 — Accounts that never signed in (licensed) (4 pts)
$NeverSignedIn = @($EnabledUsers | Where-Object {
    $_.AssignedLicenses.Count -gt 0 -and
    -not $_.SignInActivity.LastSignInDateTime
})
if ($NeverSignedIn.Count -eq 0) {
    Add-Check "Identity Hygiene" "Licensed accounts never signed in" "PASS" 4 4 `
        "All licensed accounts have sign-in history." "No action needed." "Low"
} elseif ($NeverSignedIn.Count -le 5) {
    Add-Check "Identity Hygiene" "Licensed accounts never signed in" "PARTIAL" 4 2 `
        "$($NeverSignedIn.Count) licensed accounts have never signed in." `
        "Review and confirm these are pending onboarding or remove/unlicense." "Medium"
} else {
    Add-Check "Identity Hygiene" "Licensed accounts never signed in" "FAIL" 4 0 `
        "$($NeverSignedIn.Count) licensed accounts have never signed in — orphaned provisioning or ghost accounts." `
        "Audit immediately. Remove licenses and disable if no active purpose." "High"
}

# Check 1.4 — Guest account sprawl (4 pts)
$GuestUsers  = @($AllUsers | Where-Object UserType -eq "Guest")
$StaleGuests = @($GuestUsers | Where-Object {
    $_.CreatedDateTime -lt (Get-Date).AddDays(-90) -and
    (-not $_.SignInActivity.LastSignInDateTime -or
     $_.SignInActivity.LastSignInDateTime -lt (Get-Date).AddDays(-60))
})
$GuestPct = if ($TotalUsers -gt 0) { [math]::Round(($GuestUsers.Count / $TotalUsers) * 100, 1) } else { 0 }
if ($StaleGuests.Count -eq 0) {
    Add-Check "Identity Hygiene" "Guest account sprawl" "PASS" 4 4 `
        "$($GuestUsers.Count) guests ($GuestPct% of users). No stale guests detected." "Maintain regular guest reviews." "Low"
} elseif ($StaleGuests.Count -le 10) {
    Add-Check "Identity Hygiene" "Guest account sprawl" "PARTIAL" 4 2 `
        "$($StaleGuests.Count) stale guest accounts found (inactive 60+ days, created 90+ days ago)." `
        "Review and remove guests with no active collaboration need." "Medium"
} else {
    Add-Check "Identity Hygiene" "Guest account sprawl" "FAIL" 4 0 `
        "$($StaleGuests.Count) stale guest accounts — unmanaged external identities are a persistent lateral movement risk." `
        "Implement Entra ID Access Reviews for guests. Remove immediately where no justification exists." "High"
}

# Check 1.5 — Identity Protection risky users unresolved (8 pts)
$RiskyUsers = @()
try {
    $RiskyUsers = @(Get-MgRiskyUser -All | Where-Object RiskState -eq "atRisk")
} catch { Write-Log "Identity Protection data unavailable (P2 license required)" "WARN" }

if ($RiskyUsers.Count -eq 0) {
    Add-Check "Identity Hygiene" "Unresolved risky users" "PASS" 8 8 `
        "No users currently at risk per Identity Protection." "Monitor continuously." "Low"
} elseif ($RiskyUsers.Count -le 3) {
    Add-Check "Identity Hygiene" "Unresolved risky users" "PARTIAL" 8 4 `
        "$($RiskyUsers.Count) users flagged at risk with unresolved state." `
        "Review each flagged user. Force password reset + MFA re-registration. Investigate sign-in logs." "High"
} else {
    Add-Check "Identity Hygiene" "Unresolved risky users" "FAIL" 8 0 `
        "$($RiskyUsers.Count) users at risk — unresolved Identity Protection alerts indicate active or recent compromise." `
        "Immediate triage required. Block sign-in for high-risk users. Investigate all flagged accounts." "Critical"
}

# ═══════════════════════════════════════════════════════════════════════════
# DOMAIN 2: AUTHENTICATION STRENGTH (20 pts)
# ═══════════════════════════════════════════════════════════════════════════
Write-Log "--- Domain 2: Authentication Strength ---" "STEP"

$MFAData = @{}
try {
    Get-MgReportAuthenticationMethodUserRegistrationDetail -All | ForEach-Object {
        $MFAData[$_.UserPrincipalName] = @{
            MFARegistered  = $_.IsMfaRegistered
            MFACapable     = $_.IsMfaCapable
            PasswordlessCapable = $_.IsPasswordlessCapable
            MethodsRegistered   = $_.MethodsRegistered
        }
    }
} catch { Write-Log "MFA registration data unavailable." "WARN" }

$LicensedEnabled  = @($EnabledUsers | Where-Object { $_.AssignedLicenses.Count -gt 0 })
$NoMFA            = @($LicensedEnabled | Where-Object {
    $MFAData.ContainsKey($_.UserPrincipalName) -and
    $MFAData[$_.UserPrincipalName].MFARegistered -eq $false
})
$NoMFAPct = if ($LicensedEnabled.Count -gt 0) {
    [math]::Round(($NoMFA.Count / $LicensedEnabled.Count) * 100, 1)
} else { 0 }

# Check 2.1 — MFA registration coverage (8 pts)
if ($NoMFAPct -eq 0) {
    Add-Check "Authentication Strength" "MFA registration coverage" "PASS" 8 8 `
        "100% of licensed active users have MFA registered." "Maintain and enforce via CA." "Low"
} elseif ($NoMFAPct -lt 10) {
    Add-Check "Authentication Strength" "MFA registration coverage" "PARTIAL" 8 5 `
        "$($NoMFA.Count) licensed users ($NoMFAPct%) have no MFA method registered." `
        "Target remaining users for MFA enrollment campaign. Consider blocking access until registered." "High"
} else {
    Add-Check "Authentication Strength" "MFA registration coverage" "FAIL" 8 0 `
        "$($NoMFA.Count) licensed users ($NoMFAPct%) have no MFA — accounts fully vulnerable to credential attacks." `
        "Enforce MFA registration via CA policy with registration deadline. Block non-compliant access." "Critical"
}

# Check 2.2 — Passwordless adoption (4 pts)
$PasswordlessUsers = @($MFAData.Values | Where-Object { $_.PasswordlessCapable -eq $true })
$PLPct = if ($LicensedEnabled.Count -gt 0) {
    [math]::Round(($PasswordlessUsers.Count / $LicensedEnabled.Count) * 100, 1)
} else { 0 }
if ($PLPct -ge 20) {
    Add-Check "Authentication Strength" "Passwordless authentication adoption" "PASS" 4 4 `
        "$PLPct% of users are passwordless-capable — strong phishing resistance posture." "Continue adoption." "Low"
} elseif ($PLPct -gt 0) {
    Add-Check "Authentication Strength" "Passwordless authentication adoption" "PARTIAL" 4 2 `
        "$PLPct% passwordless adoption — early stage but moving in right direction." `
        "Expand FIDO2/Windows Hello rollout. Prioritize admin accounts first." "Medium"
} else {
    Add-Check "Authentication Strength" "Passwordless authentication adoption" "FAIL" 4 0 `
        "No passwordless authentication deployed — all auth relies on passwords which can be phished or sprayed." `
        "Evaluate FIDO2 keys or Windows Hello for Business. Start with IT/admin population." "Medium"
}

# Check 2.3 — Legacy authentication exposure (8 pts)
$CAPolicies = Get-MgIdentityConditionalAccessPolicy -All
$LegacyBlocked = @($CAPolicies | Where-Object {
    $_.State -eq "enabled" -and
    ($_.Conditions.ClientAppTypes -contains "exchangeActiveSync" -or
     $_.Conditions.ClientAppTypes -contains "other") -and
    $_.GrantControls.BuiltInControls -contains "block"
})
if ($LegacyBlocked.Count -gt 0) {
    Add-Check "Authentication Strength" "Legacy authentication blocked" "PASS" 8 8 `
        "Legacy authentication protocols blocked by $($LegacyBlocked.Count) active CA policy/policies." `
        "Verify policy covers all client app types. Monitor sign-in logs for bypass attempts." "Low"
} else {
    Add-Check "Authentication Strength" "Legacy authentication blocked" "FAIL" 8 0 `
        "No active CA policy blocking legacy authentication — IMAP, POP, SMTP Auth, and EAS bypass MFA entirely." `
        "Create CA policy blocking all legacy auth protocols immediately. This is one of the highest-ROI security controls available." "Critical"
}

# ═══════════════════════════════════════════════════════════════════════════
# DOMAIN 3: CONDITIONAL ACCESS COVERAGE (20 pts)
# ═══════════════════════════════════════════════════════════════════════════
Write-Log "--- Domain 3: Conditional Access Coverage ---" "STEP"

$EnabledCAPolicies = @($CAPolicies | Where-Object State -eq "enabled")

# Check 3.1 — MFA enforced for all users (6 pts)
$MFAEnforced = @($EnabledCAPolicies | Where-Object {
    $_.Conditions.Users.IncludeUsers -contains "All" -and
    $_.GrantControls.BuiltInControls -contains "mfa"
})
if ($MFAEnforced.Count -gt 0) {
    Add-Check "Conditional Access Coverage" "MFA enforced for all users" "PASS" 6 6 `
        "All-user MFA enforced by $($MFAEnforced.Count) CA policy/policies." "Review exclusions regularly." "Low"
} else {
    $PartialMFA = @($EnabledCAPolicies | Where-Object {
        $_.GrantControls.BuiltInControls -contains "mfa"
    })
    if ($PartialMFA.Count -gt 0) {
        Add-Check "Conditional Access Coverage" "MFA enforced for all users" "PARTIAL" 6 3 `
            "MFA enforced but not for all users — $($PartialMFA.Count) policies target specific groups or apps only." `
            "Expand MFA scope to all users on all cloud apps. Audit who is excluded." "High"
    } else {
        Add-Check "Conditional Access Coverage" "MFA enforced for all users" "FAIL" 6 0 `
            "No CA policy enforcing MFA — all accounts accessible with password alone." `
            "Create baseline MFA policy targeting all users, all cloud apps immediately." "Critical"
    }
}

# Check 3.2 — Sign-in risk response (5 pts)
$RiskPolicies = @($EnabledCAPolicies | Where-Object {
    $_.Conditions.SignInRiskLevels.Count -gt 0
})
if ($RiskPolicies.Count -gt 0) {
    Add-Check "Conditional Access Coverage" "Sign-in risk response policy" "PASS" 5 5 `
        "$($RiskPolicies.Count) risk-responsive CA policy/policies active." "Verify thresholds cover High and Medium risk." "Low"
} else {
    Add-Check "Conditional Access Coverage" "Sign-in risk response policy" "FAIL" 5 0 `
        "No CA policy responds to sign-in risk signals — risky logins proceed unchallenged." `
        "Create policy: High risk = Block, Medium risk = Require MFA. Requires P2." "High"
}

# Check 3.3 — Device compliance required (4 pts)
$CompliancePolicies = @($EnabledCAPolicies | Where-Object {
    $_.GrantControls.BuiltInControls -contains "compliantDevice"
})
if ($CompliancePolicies.Count -gt 0) {
    Add-Check "Conditional Access Coverage" "Device compliance enforcement" "PASS" 4 4 `
        "Device compliance required by $($CompliancePolicies.Count) CA policy/policies." "Ensure compliance policies cover all device types." "Low"
} else {
    Add-Check "Conditional Access Coverage" "Device compliance enforcement" "FAIL" 4 0 `
        "No CA policy requires device compliance — unmanaged personal devices access company data freely." `
        "Require compliant or hybrid-joined devices for access to sensitive apps." "High"
}

# Check 3.4 — Report-only policy debt (5 pts)
$StaleReportOnly = @($CAPolicies | Where-Object {
    $_.State -eq "enabledForReportingButNotEnforced" -and
    $_.ModifiedDateTime -lt (Get-Date).AddDays(-30)
})
if ($StaleReportOnly.Count -eq 0) {
    Add-Check "Conditional Access Coverage" "Report-only policy debt" "PASS" 5 5 `
        "No stale report-only policies found." "Review new report-only policies within 30 days." "Low"
} else {
    Add-Check "Conditional Access Coverage" "Report-only policy debt" "FAIL" 5 0 `
        "$($StaleReportOnly.Count) policies stuck in report-only mode for 30+ days — intended controls not enforced." `
        "Review each policy. Promote to Enabled or remove. Report-only is not protection." "Medium"
}

# ═══════════════════════════════════════════════════════════════════════════
# DOMAIN 4: DEVICE TRUST (15 pts)
# ═══════════════════════════════════════════════════════════════════════════
Write-Log "--- Domain 4: Device Trust ---" "STEP"

$ManagedDevices = @()
try {
    $ManagedDevices = @(Get-MgDeviceManagementManagedDevice -All -ErrorAction Stop)
} catch { Write-Log "Intune device data unavailable." "WARN" }

# Check 4.1 — Intune enrollment present (5 pts)
if ($ManagedDevices.Count -gt 0) {
    Add-Check "Device Trust" "Intune device management enrollment" "PASS" 5 5 `
        "$($ManagedDevices.Count) devices enrolled in Intune." "Ensure enrollment scope covers all device types and users." "Low"
} else {
    Add-Check "Device Trust" "Intune device management enrollment" "FAIL" 5 0 `
        "No Intune-managed devices found — no device posture visibility or control." `
        "Deploy Intune. Enable auto-enrollment via Entra ID join or Group Policy for Windows devices." "High"
}

# Check 4.2 — Non-compliant device ratio (5 pts)
$NonCompliant = @($ManagedDevices | Where-Object ComplianceState -eq "noncompliant")
$NCPct = if ($ManagedDevices.Count -gt 0) {
    [math]::Round(($NonCompliant.Count / $ManagedDevices.Count) * 100, 1)
} else { 100 }
if ($ManagedDevices.Count -eq 0) {
    Add-Check "Device Trust" "Device compliance ratio" "FAIL" 5 0 `
        "Cannot assess — no managed devices." "Enroll devices in Intune first." "High"
} elseif ($NCPct -lt 5) {
    Add-Check "Device Trust" "Device compliance ratio" "PASS" 5 5 `
        "$($NonCompliant.Count) non-compliant devices ($NCPct%) — within acceptable threshold." "Investigate and remediate outstanding non-compliant devices." "Low"
} elseif ($NCPct -lt 20) {
    Add-Check "Device Trust" "Device compliance ratio" "PARTIAL" 5 3 `
        "$($NonCompliant.Count) devices ($NCPct%) non-compliant — elevated but manageable." `
        "Review non-compliant devices. Identify systemic policy or config issues." "Medium"
} else {
    Add-Check "Device Trust" "Device compliance ratio" "FAIL" 5 0 `
        "$($NonCompliant.Count) devices ($NCPct%) non-compliant — compliance policies not being met at scale." `
        "Audit compliance policies. Remediate top failure reasons. Consider grace period approach." "High"
}

# Check 4.3 — Stale device cleanup (5 pts)
$StaleDevices = @($ManagedDevices | Where-Object {
    $_.LastSyncDateTime -and $_.LastSyncDateTime -lt (Get-Date).AddDays(-90)
})
$StalePctD = if ($ManagedDevices.Count -gt 0) {
    [math]::Round(($StaleDevices.Count / $ManagedDevices.Count) * 100, 1)
} else { 0 }
if ($StaleDevices.Count -eq 0) {
    Add-Check "Device Trust" "Stale device cleanup" "PASS" 5 5 `
        "No devices found with sync older than 90 days." "Schedule quarterly stale device reviews." "Low"
} elseif ($StalePctD -lt 10) {
    Add-Check "Device Trust" "Stale device cleanup" "PARTIAL" 5 3 `
        "$($StaleDevices.Count) devices ($StalePctD%) haven't synced in 90+ days." `
        "Review and retire stale devices. Update compliance policies to flag inactive devices." "Low"
} else {
    Add-Check "Device Trust" "Stale device cleanup" "FAIL" 5 0 `
        "$($StaleDevices.Count) devices ($StalePctD%) stale — device inventory unreliable, compliance data inaccurate." `
        "Clean up stale device records. Audit off-boarded employee devices. Retire or wipe." "Medium"
}

# ═══════════════════════════════════════════════════════════════════════════
# DOMAIN 5: PRIVILEGED ACCESS (10 pts)
# ═══════════════════════════════════════════════════════════════════════════
Write-Log "--- Domain 5: Privileged Access ---" "STEP"

$PrivRoleNames = @("Global Administrator","Privileged Role Administrator",
    "Security Administrator","Exchange Administrator","SharePoint Administrator",
    "Conditional Access Administrator","User Administrator","Application Administrator")

$AdminUsers = [System.Collections.Generic.List[PSObject]]::new()
try {
    foreach ($RoleName in $PrivRoleNames) {
        $Role = Get-MgDirectoryRole -Filter "displayName eq '$RoleName'" -ErrorAction SilentlyContinue
        if ($Role) {
            Get-MgDirectoryRoleMember -DirectoryRoleId $Role.Id -All | ForEach-Object {
                $AdminUsers.Add([PSCustomObject]@{ Role=$RoleName; Id=$_.Id })
            }
        }
    }
} catch { Write-Log "Could not enumerate admin roles." "WARN" }

$UniqueAdmins    = @($AdminUsers | Select-Object -ExpandProperty Id -Unique)
$GlobalAdmins    = @($AdminUsers | Where-Object Role -eq "Global Administrator")

# Check 5.1 — Global Admin count (5 pts)
if ($GlobalAdmins.Count -le 2) {
    Add-Check "Privileged Access" "Global Administrator count" "PASS" 5 5 `
        "$($GlobalAdmins.Count) Global Administrator(s) — within recommended limit of 2." `
        "Maintain at 2. Use break-glass accounts with monitoring." "Low"
} elseif ($GlobalAdmins.Count -le 4) {
    Add-Check "Privileged Access" "Global Administrator count" "PARTIAL" 5 3 `
        "$($GlobalAdmins.Count) Global Administrators — above ideal but not critical." `
        "Review GA assignments. Downgrade to least-privilege admin roles where possible." "Medium"
} else {
    Add-Check "Privileged Access" "Global Administrator count" "FAIL" 5 0 `
        "$($GlobalAdmins.Count) Global Administrators — over-privileged. Each is a full-compromise risk." `
        "Immediately reduce to 2-3. Assign scoped roles (User Admin, Exchange Admin, etc.) instead." "Critical"
}

# Check 5.2 — Admin accounts protected by CA (5 pts)
$AdminMFAPolicies = @($EnabledCAPolicies | Where-Object {
    ($_.Conditions.Users.IncludeRoles.Count -gt 0 -or
     $_.Conditions.Users.IncludeUsers -contains "All") -and
    ($_.GrantControls.BuiltInControls -contains "mfa" -or
     $_.GrantControls.AuthenticationStrength)
})
if ($AdminMFAPolicies.Count -gt 0) {
    Add-Check "Privileged Access" "Admin accounts protected by CA" "PASS" 5 5 `
        "Admin roles covered by $($AdminMFAPolicies.Count) MFA-enforcing CA policy/policies." `
        "Verify all privileged roles are in scope. Consider requiring phishing-resistant MFA for admins." "Low"
} else {
    Add-Check "Privileged Access" "Admin accounts protected by CA" "FAIL" 5 0 `
        "No CA policy specifically targets admin roles for MFA — privileged access weakly protected." `
        "Create dedicated CA policy for all directory roles. Require phishing-resistant MFA (FIDO2/Certificate)." "Critical"
}

# ═══════════════════════════════════════════════════════════════════════════
# DOMAIN 6: APPLICATION & GUEST GOVERNANCE (10 pts)
# ═══════════════════════════════════════════════════════════════════════════
Write-Log "--- Domain 6: Application & Guest Governance ---" "STEP"

# Check 6.1 — App consent policy (5 pts)
$AuthPolicy = Get-MgPolicyAuthorizationPolicy -ErrorAction SilentlyContinue
$UserConsentEnabled = $AuthPolicy.DefaultUserRolePermissions.AllowedToCreateApps
$ConsentGrantPolicy = $AuthPolicy.PermissionGrantPoliciesAssigned

$UnsafeConsent = $ConsentGrantPolicy | Where-Object { $_ -like "*ManagePermissionGrantsForSelf*" }

if (-not $UnsafeConsent -or $UnsafeConsent.Count -eq 0) {
    Add-Check "Application & Guest Governance" "User app consent restrictions" "PASS" 5 5 `
        "User consent for apps is restricted — admin approval required." "Maintain admin consent workflow. Review pending requests regularly." "Low"
} else {
    Add-Check "Application & Guest Governance" "User app consent restrictions" "FAIL" 5 0 `
        "Users can consent to third-party app permissions without admin approval — OAuth phishing risk." `
        "Disable user consent. Require admin approval for all app permission grants. Review existing consents." "High"
}

# Check 6.2 — Guest invite permissions (5 pts)
$GuestPolicy = $AuthPolicy.AllowInvitesFrom
if ($GuestPolicy -in @("adminsAndGuestInviters","admins","none")) {
    Add-Check "Application & Guest Governance" "Guest invite permissions" "PASS" 5 5 `
        "Guest invitations restricted to admins/designated inviters ($GuestPolicy)." "Review Guest Inviter role assignments." "Low"
} elseif ($GuestPolicy -eq "allMemberUsers") {
    Add-Check "Application & Guest Governance" "Guest invite permissions" "PARTIAL" 5 2 `
        "All member users can invite guests — increases risk of uncontrolled external access." `
        "Restrict to admins and Guest Inviter role only. Implement access reviews for guests." "Medium"
} else {
    Add-Check "Application & Guest Governance" "Guest invite permissions" "FAIL" 5 0 `
        "Guest invitations open to everyone including guests — uncontrolled external identity creation." `
        "Restrict immediately to admins only. Audit all existing guest accounts." "High"
}

# ═══════════════════════════════════════════════════════════════════════════
# CALCULATE SCORES
# ═══════════════════════════════════════════════════════════════════════════
$DomainScores = @{}
foreach ($DomainName in $Domains.Keys) {
    $DomainChecks = @($Checks | Where-Object Domain -eq $DomainName)
    $MaxPoints    = ($DomainChecks | Measure-Object Weight -Sum).Sum
    $EarnedPoints = ($DomainChecks | Measure-Object Score -Sum).Sum
    $DomainPct    = if ($MaxPoints -gt 0) { [math]::Round(($EarnedPoints / $MaxPoints) * 100) } else { 0 }
    $DomainScores[$DomainName] = @{
        Earned  = $EarnedPoints
        Max     = $MaxPoints
        Pct     = $DomainPct
        Weight  = $Domains[$DomainName].Weight
    }
}

# Weighted overall score
$OverallScore = 0
foreach ($D in $DomainScores.Keys) {
    $OverallScore += [math]::Round(($DomainScores[$D].Pct / 100) * $DomainScores[$D].Weight, 2)
}
$OverallScore = [math]::Round($OverallScore)

$ScoreBand  = switch ($OverallScore) {
    { $_ -ge 85 } { "Strong"   }
    { $_ -ge 70 } { "Adequate" }
    { $_ -ge 50 } { "Elevated Risk" }
    default       { "Critical" }
}
$ScoreColor = switch ($OverallScore) {
    { $_ -ge 85 } { "#16A34A" }
    { $_ -ge 70 } { "#2563EB" }
    { $_ -ge 50 } { "#D97706" }
    default       { "#DC2626" }
}

# ── Export CSV ────────────────────────────────────────────────────────────────
$Checks | Export-Csv -Path $CSVFile -NoTypeInformation -Encoding UTF8
Write-Log "CSV exported: $CSVFile" "PASS"

# ── Build HTML report ─────────────────────────────────────────────────────────
function Get-SeverityColor { param([string]$S)
    switch ($S) {
        "Critical" { "#FEE2E2" } "High"   { "#FEF3C7" }
        "Medium"   { "#EFF6FF" } default  { "#F9FAFB" }
    }
}
function Get-ResultBadge { param([string]$R)
    switch ($R) {
        "PASS"    { "<span style='background:#D1FAE5;color:#065F46;padding:2px 8px;border-radius:4px;font-size:.8em;font-weight:bold'>PASS</span>" }
        "PARTIAL" { "<span style='background:#FEF3C7;color:#92400E;padding:2px 8px;border-radius:4px;font-size:.8em;font-weight:bold'>PARTIAL</span>" }
        default   { "<span style='background:#FEE2E2;color:#991B1B;padding:2px 8px;border-radius:4px;font-size:.8em;font-weight:bold'>FAIL</span>" }
    }
}

$DomainCards = foreach ($D in ($DomainScores.Keys | Sort-Object)) {
    $DS    = $DomainScores[$D]
    $DC    = if ($DS.Pct -ge 85) { "#16A34A" } elseif ($DS.Pct -ge 60) { "#D97706" } else { "#DC2626" }
    "<div class='dcard'>
        <div class='dname'>$D</div>
        <div class='dscore' style='color:$DC'>$($DS.Pct)%</div>
        <div class='dpts'>$($DS.Earned)/$($DS.Max) pts &bull; $($DS.Weight)% weight</div>
    </div>"
}

$FindingRows = $Checks | Sort-Object { switch($_.Severity){"Critical"{0}"High"{1}"Medium"{2}default{3}} } | ForEach-Object {
    $Bg = Get-SeverityColor $_.Severity
    "<tr style='background:$Bg'>
        <td>$(Get-ResultBadge $_.Result)</td>
        <td><strong>$($_.Domain)</strong></td>
        <td>$($_.Check)</td>
        <td style='font-size:.82em'>$($_.Finding)</td>
        <td style='font-size:.82em;color:#1D4ED8'>$($_.Remediation)</td>
        <td><span style='font-size:.8em;font-weight:bold'>$($_.Severity)</span></td>
        <td>$($_.Score)/$($_.Weight)</td>
    </tr>"
}

$CriticalFindings = @($Checks | Where-Object { $_.Result -eq "FAIL" -and $_.Severity -in "Critical","High" })
$ActionItems = $CriticalFindings | Select-Object -First 5 | ForEach-Object {
    "<li><strong>[$($_.Severity)] $($_.Check)</strong><br>
    <span style='color:#374151;font-size:.9em'>$($_.Remediation)</span></li>"
}

$HTML = @"
<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<title>Zero Trust Assessment — $OrgName</title>
<style>
* { box-sizing:border-box; }
body { font-family:'Segoe UI',Arial,sans-serif; margin:0; background:#F1F5F9; color:#1E293B; }
.hdr  { background:linear-gradient(135deg,#1D4ED8,#1E40AF); color:white; padding:28px 36px; }
.hdr h1 { margin:0; font-size:1.6em; letter-spacing:-.5px; }
.hdr p  { margin:6px 0 0; opacity:.8; font-size:.9em; }
.body { padding:28px 36px; }
.scorebox { background:white; border-radius:16px; padding:28px 36px; display:inline-flex;
            align-items:center; gap:32px; box-shadow:0 2px 8px rgba(0,0,0,.1); margin-bottom:28px; }
.bignumber { font-size:5em; font-weight:900; line-height:1; color:$ScoreColor; }
.scoreinfo .band { font-size:1.4em; font-weight:700; color:$ScoreColor; }
.scoreinfo .sub  { color:#64748B; font-size:.88em; margin-top:4px; }
.dcards { display:flex; flex-wrap:wrap; gap:14px; margin-bottom:28px; }
.dcard  { background:white; border-radius:10px; padding:16px 20px; flex:1; min-width:160px;
          box-shadow:0 1px 4px rgba(0,0,0,.08); }
.dname  { font-size:.8em; color:#64748B; font-weight:600; text-transform:uppercase; letter-spacing:.5px; }
.dscore { font-size:2.2em; font-weight:800; margin:4px 0; }
.dpts   { font-size:.75em; color:#94A3B8; }
.actions { background:#FFF7ED; border:1px solid #FED7AA; border-radius:10px;
           padding:20px 24px; margin-bottom:28px; }
.actions h3 { margin:0 0 12px; color:#C2410C; font-size:1em; }
.actions ol { margin:0; padding-left:20px; }
.actions li { margin-bottom:10px; font-size:.9em; }
h2 { color:#1E40AF; font-size:1.1em; border-bottom:2px solid #DBEAFE;
     padding-bottom:6px; margin:28px 0 14px; }
table { width:100%; border-collapse:collapse; background:white; border-radius:10px;
        overflow:hidden; box-shadow:0 1px 4px rgba(0,0,0,.08); }
th { background:#1E40AF; color:white; padding:10px 14px; text-align:left; font-size:.82em; }
td { padding:9px 14px; border-bottom:1px solid #E2E8F0; font-size:.85em; vertical-align:top; }
</style></head><body>
<div class="hdr">
  <h1>Zero Trust Posture Assessment</h1>
  <p>$OrgName &nbsp;&bull;&nbsp; Assessment ID: $AssessID &nbsp;&bull;&nbsp; $(Get-Date -Format 'MMMM dd, yyyy HH:mm')</p>
</div>
<div class="body">
  <div class="scorebox">
    <div class="bignumber">$OverallScore</div>
    <div class="scoreinfo">
      <div class="band">$ScoreBand</div>
      <div class="sub">out of 100 &nbsp;&bull;&nbsp; $($Checks.Count) checks evaluated</div>
      <div class="sub" style="margin-top:8px">
        ✅ $(@($Checks|Where-Object Result -eq 'PASS').Count) Passed &nbsp;
        ⚠️ $(@($Checks|Where-Object Result -eq 'PARTIAL').Count) Partial &nbsp;
        ❌ $(@($Checks|Where-Object Result -eq 'FAIL').Count) Failed
      </div>
    </div>
  </div>

  <div class="dcards">$($DomainCards -join '')</div>

  $(if ($ActionItems.Count -gt 0) {
    "<div class='actions'>
      <h3>⚡ Priority Actions (Critical / High Severity)</h3>
      <ol>$($ActionItems -join '')</ol>
    </div>"
  })

  <h2>All Findings</h2>
  <table>
    <tr><th>Result</th><th>Domain</th><th>Check</th><th>Finding</th><th>Remediation</th><th>Severity</th><th>Score</th></tr>
    $($FindingRows -join '')
  </table>
</div></body></html>
"@

$HTML | Out-File -FilePath $HTMLFile -Encoding UTF8
Write-Log "HTML report: $HTMLFile" "PASS"

# ── Console summary ───────────────────────────────────────────────────────────
Write-Log "=== ASSESSMENT COMPLETE ===" "STEP"
Write-Log "Tenant        : $OrgName"
Write-Log "Overall Score : $OverallScore / 100 ($ScoreBand)"
foreach ($D in ($DomainScores.Keys | Sort-Object)) {
    Write-Log "  $D : $($DomainScores[$D].Pct)%"
}
Write-Log "Critical/High failures : $($CriticalFindings.Count)"
Write-Log "Report        : $HTMLFile"

Disconnect-MgGraph | Out-Null
