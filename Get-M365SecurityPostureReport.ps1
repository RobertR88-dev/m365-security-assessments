#Requires -Modules Microsoft.Graph.Authentication, Microsoft.Graph.Users,
#          Microsoft.Graph.Identity.SignIns, Microsoft.Graph.Reports,
#          Microsoft.Graph.Security, Microsoft.Graph.DeviceManagement

<#
.SYNOPSIS
    Generates a dual-audience Microsoft 365 security posture report — a clean
    executive summary with traffic-light scoring alongside a full technical
    findings appendix, all in one HTML document.

.DESCRIPTION
    Security reports typically serve one audience badly. This one is built for
    two — an executive who needs to understand risk in plain English, and a
    technical engineer who needs enough detail to act on it.

    Structure:
      Page 1 — Executive Summary
        - Overall posture score with trend indicator
        - Six traffic-light tiles (Identity, Auth, Email, Devices, Apps, Compliance)
        - Plain-English risk narrative
        - Top 3 recommended actions with business impact framing

      Page 2 — Technical Findings
        - MFA coverage breakdown by method type
        - Admin role inventory with last sign-in
        - Legacy authentication exposure detail
        - Secure Score component breakdown
        - Risky user and sign-in summary
        - Device compliance detail
        - License utilization summary
        - Email authentication posture (SPF/DKIM/DMARC)

    Data sources:
      - Microsoft Graph (users, sign-ins, CA, roles, devices, MFA)
      - Microsoft Secure Score API
      - Exchange Online (mail auth records)

.PARAMETER TenantId
    Target tenant. Uses current auth context if omitted.

.PARAMETER ReportPath
    Output folder. Defaults to C:\AdminLogs\SecurityPosture.

.PARAMETER PrimaryDomain
    Primary domain to check email authentication records (SPF/DKIM/DMARC).
    If omitted, uses the tenant's default domain.

.PARAMETER ClientName
    Display name for the client in the report. Defaults to tenant display name.

.EXAMPLE
    .\Get-M365SecurityPostureReport.ps1 -PrimaryDomain "contoso.com" -ClientName "Contoso Ltd"
    .\Get-M365SecurityPostureReport.ps1 -TenantId "xxxx" -PrimaryDomain "fabrikam.com"

.NOTES
    Author      : Robert Richardson
    Environment : Microsoft 365, Entra ID, Exchange Online, GDAP/CSP multi-tenant
    Version     : 1.1
    Last Updated: 2025
    Requires    : Exchange Online module for mail auth checks.
                  P1 recommended. Secure Score requires appropriate permissions.
#>

[CmdletBinding()]
param (
    [string] $TenantId    = "",
    [string] $ReportPath  = "C:\AdminLogs\SecurityPosture",
    [string] $PrimaryDomain = "",
    [string] $ClientName  = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"

if (-not (Test-Path $ReportPath)) { New-Item -ItemType Directory -Path $ReportPath -Force | Out-Null }

$Timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$LogFile   = Join-Path $ReportPath "Posture_${Timestamp}.log"
$HTMLFile  = Join-Path $ReportPath "Posture_${Timestamp}.html"
$ReportID  = [System.Guid]::NewGuid().ToString().Substring(0,8).ToUpper()

# Area scores (0-100 each)
$AreaScores = @{
    Identity   = 0; Authentication = 0; Email = 0
    Devices    = 0; Applications   = 0; Compliance = 0
}
$TechFindings = [System.Collections.Generic.List[PSObject]]::new()

function Write-Log {
    param([string]$Msg, [string]$Level = "INFO")
    $entry = "[$(Get-Date -Format 'HH:mm:ss')][$Level] $Msg"
    Add-Content -Path $LogFile -Value $entry
    $color = switch ($Level) {
        "OK"   {"Green"} "WARN" {"Yellow"} "STEP" {"Magenta"} default {"Cyan"}
    }
    Write-Host $entry -ForegroundColor $color
}

function Add-Finding {
    param([string]$Area, [string]$Check, [string]$Value,
          [string]$Status, [string]$Detail, [string]$Action = "")
    $TechFindings.Add([PSCustomObject]@{
        Area    = $Area;   Check  = $Check
        Value   = $Value;  Status = $Status
        Detail  = $Detail; Action = $Action
    })
}

# ── Connect ───────────────────────────────────────────────────────────────────
Write-Log "=== M365 Security Posture Report ===" "STEP"
$Scopes = @(
    "User.Read.All","Directory.Read.All","Policy.Read.All",
    "RoleManagement.Read.Directory","Reports.Read.All",
    "IdentityRiskyUser.Read.All","SecurityEvents.Read.All",
    "DeviceManagementManagedDevices.Read.All","Application.Read.All",
    "UserAuthenticationMethod.Read.All","AuditLog.Read.All",
    "Organization.Read.All","SecurityActions.Read.All"
)
if ($TenantId) { Connect-MgGraph -TenantId $TenantId -Scopes $Scopes -NoWelcome }
else           { Connect-MgGraph -Scopes $Scopes -NoWelcome }

$Org         = Get-MgOrganization
$OrgName     = if ($ClientName) { $ClientName } else { $Org.DisplayName }
$Domain      = if ($PrimaryDomain) { $PrimaryDomain } else { ($Org.VerifiedDomains | Where-Object IsDefault).Name }
Write-Log "Tenant: $OrgName | Domain: $Domain" "OK"

# ═══════════════════════════════════════════════════════════════════════════
# DATA COLLECTION
# ═══════════════════════════════════════════════════════════════════════════

# Users
Write-Log "Collecting user data..." "STEP"
$AllUsers = Get-MgUser -All -Property "DisplayName,UserPrincipalName,AccountEnabled,
    SignInActivity,AssignedLicenses,UserType,CreatedDateTime" -ErrorAction SilentlyContinue
$EnabledUsers  = @($AllUsers | Where-Object AccountEnabled -eq $true)
$LicensedUsers = @($EnabledUsers | Where-Object { $_.AssignedLicenses.Count -gt 0 })
$GuestUsers    = @($AllUsers | Where-Object UserType -eq "Guest")

# MFA data
Write-Log "Collecting MFA registration data..." "STEP"
$MFADetails = @{}
try {
    Get-MgReportAuthenticationMethodUserRegistrationDetail -All | ForEach-Object {
        $MFADetails[$_.UserPrincipalName] = $_
    }
} catch { Write-Log "MFA data limited." "WARN" }

$MFARegistered = @($LicensedUsers | Where-Object {
    $MFADetails.ContainsKey($_.UserPrincipalName) -and
    $MFADetails[$_.UserPrincipalName].IsMfaRegistered -eq $true
})
$MFACoverage = if ($LicensedUsers.Count -gt 0) {
    [math]::Round(($MFARegistered.Count / $LicensedUsers.Count) * 100)
} else { 0 }

# Method breakdown
$MethodCounts = @{ Authenticator=0; FIDO2=0; Phone=0; Email=0; TAP=0; Other=0 }
$MFADetails.Values | Where-Object IsMfaRegistered -eq $true | ForEach-Object {
    foreach ($M in $_.MethodsRegistered) {
        switch -Wildcard ($M) {
            "*microsoftAuthenticator*" { $MethodCounts.Authenticator++ }
            "*fido*"                   { $MethodCounts.FIDO2++ }
            "*phone*"                  { $MethodCounts.Phone++ }
            "*email*"                  { $MethodCounts.Email++ }
            "*temporaryAccessPass*"    { $MethodCounts.TAP++ }
            default                    { $MethodCounts.Other++ }
        }
    }
}

# CA Policies
Write-Log "Collecting CA policy data..." "STEP"
$CAPolicies       = Get-MgIdentityConditionalAccessPolicy -All
$EnabledPolicies  = @($CAPolicies | Where-Object State -eq "enabled")
$LegacyBlocked    = ($EnabledPolicies | Where-Object {
    ($_.Conditions.ClientAppTypes -contains "exchangeActiveSync" -or
     $_.Conditions.ClientAppTypes -contains "other") -and
    $_.GrantControls.BuiltInControls -contains "block"
}).Count -gt 0

# Admin roles
Write-Log "Collecting admin role data..." "STEP"
$AdminRoleData = [System.Collections.Generic.List[PSObject]]::new()
$PrivRoles = @("Global Administrator","Security Administrator","Exchange Administrator",
    "SharePoint Administrator","User Administrator","Conditional Access Administrator")
foreach ($RoleName in $PrivRoles) {
    try {
        $Role = Get-MgDirectoryRole -Filter "displayName eq '$RoleName'" -ErrorAction SilentlyContinue
        if ($Role) {
            Get-MgDirectoryRoleMember -DirectoryRoleId $Role.Id -All | ForEach-Object {
                try {
                    $U = Get-MgUser -UserId $_.Id -Property "DisplayName,UserPrincipalName,SignInActivity" -ErrorAction Stop
                    $AdminRoleData.Add([PSCustomObject]@{
                        Role        = $RoleName
                        DisplayName = $U.DisplayName
                        UPN         = $U.UserPrincipalName
                        LastSignIn  = if ($U.SignInActivity.LastSignInDateTime) {
                            $U.SignInActivity.LastSignInDateTime.ToString("yyyy-MM-dd")
                        } else { "Never" }
                    })
                } catch {}
            }
        }
    } catch {}
}
$GlobalAdminCount = @($AdminRoleData | Where-Object Role -eq "Global Administrator").Count

# Risky users
Write-Log "Collecting risk data..." "STEP"
$RiskyCount = 0; $HighRiskCount = 0
try {
    $Risky = Get-MgRiskyUser -All
    $RiskyCount    = @($Risky | Where-Object RiskState -eq "atRisk").Count
    $HighRiskCount = @($Risky | Where-Object { $_.RiskState -eq "atRisk" -and $_.RiskLevel -eq "high" }).Count
} catch { Write-Log "Risk data unavailable." "WARN" }

# Devices
Write-Log "Collecting device data..." "STEP"
$DeviceCount=0; $CompliantCount=0; $NonCompliantCount=0
try {
    $Devices         = Get-MgDeviceManagementManagedDevice -All -ErrorAction Stop
    $DeviceCount     = $Devices.Count
    $CompliantCount  = @($Devices | Where-Object ComplianceState -eq "compliant").Count
    $NonCompliantCount = @($Devices | Where-Object ComplianceState -eq "noncompliant").Count
} catch { Write-Log "Device data unavailable." "WARN" }

$DeviceCompliancePct = if ($DeviceCount -gt 0) {
    [math]::Round(($CompliantCount / $DeviceCount) * 100)
} else { 0 }

# Secure Score
Write-Log "Collecting Secure Score..." "STEP"
$SecureScore = 0; $SecureScoreMax = 0; $SecureScorePct = 0
try {
    $SSData         = Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/security/secureScores?`$top=1"
    $SS             = $SSData.value | Select-Object -First 1
    $SecureScore    = [math]::Round($SS.currentScore)
    $SecureScoreMax = [math]::Round($SS.maxScore)
    $SecureScorePct = if ($SecureScoreMax -gt 0) { [math]::Round(($SecureScore / $SecureScoreMax) * 100) } else { 0 }
} catch { Write-Log "Secure Score data unavailable." "WARN" }

# Email auth (DNS)
Write-Log "Checking email authentication records for $Domain..." "STEP"
function Get-TxtRecord { param([string]$Name, [string]$Type = "TXT")
    try {
        $R = Resolve-DnsName -Name $Name -Type $Type -ErrorAction Stop
        return $R
    } catch { return $null }
}
$SPF   = Get-TxtRecord $Domain "TXT" | Where-Object { $_.Strings -match "v=spf1" }
$DMARC = Get-TxtRecord "_dmarc.$Domain" "TXT"
$DKIM  = Get-TxtRecord "selector1._domainkey.$Domain" "CNAME"
$DKIM2 = Get-TxtRecord "selector2._domainkey.$Domain" "CNAME"

$SPFStatus   = if ($SPF)          { "Configured" } else { "MISSING" }
$DMARCStatus = if ($DMARC) {
    $DMARCStr = $DMARC.Strings -join ""
    if ($DMARCStr -match "p=reject")     { "Reject (Strong)" }
    elseif ($DMARCStr -match "p=quarantine") { "Quarantine (Medium)" }
    else                                 { "Monitor Only (Weak)" }
} else { "MISSING" }
$DKIMStatus  = if ($DKIM -or $DKIM2) { "Configured" } else { "Not Detected" }

# ═══════════════════════════════════════════════════════════════════════════
# SCORE EACH AREA
# ═══════════════════════════════════════════════════════════════════════════

# Identity (MFA coverage + risky users + stale accounts)
$StaleEnabled = @($EnabledUsers | Where-Object {
    $_.SignInActivity.LastSignInDateTime -and
    $_.SignInActivity.LastSignInDateTime -lt (Get-Date).AddDays(-90)
})
$StalePct = if ($EnabledUsers.Count -gt 0) { [math]::Round(($StaleEnabled.Count / $EnabledUsers.Count)*100) } else { 0 }
$AreaScores.Identity = [math]::Round(
    ($MFACoverage * 0.5) +
    ([math]::Max(0, 100 - ($RiskyCount * 20)) * 0.3) +
    ([math]::Max(0, 100 - ($StalePct * 3)) * 0.2)
)

# Authentication
$AuthScore = 0
if ($MFACoverage -ge 95) { $AuthScore += 40 } elseif ($MFACoverage -ge 80) { $AuthScore += 25 } else { $AuthScore += 10 }
if ($LegacyBlocked)      { $AuthScore += 40 } else { $AuthScore += 0 }
$PLCount = @($MFADetails.Values | Where-Object IsPasswordlessCapable -eq $true).Count
$PLPct   = if ($LicensedUsers.Count -gt 0) { [math]::Round(($PLCount/$LicensedUsers.Count)*100) } else { 0 }
if ($PLPct -ge 20) { $AuthScore += 20 } elseif ($PLPct -gt 0) { $AuthScore += 10 }
$AreaScores.Authentication = $AuthScore

# Email
$EmailScore = 0
if ($SPFStatus -eq "Configured")              { $EmailScore += 30 }
if ($DKIMStatus -eq "Configured")             { $EmailScore += 30 }
if ($DMARCStatus -eq "Reject (Strong)")       { $EmailScore += 40 }
elseif ($DMARCStatus -eq "Quarantine (Medium)") { $EmailScore += 25 }
elseif ($DMARCStatus -eq "Monitor Only (Weak)") { $EmailScore += 10 }
$AreaScores.Email = $EmailScore

# Devices
if ($DeviceCount -eq 0)          { $AreaScores.Devices = 10 }
elseif ($DeviceCompliancePct -ge 90) { $AreaScores.Devices = 95 }
elseif ($DeviceCompliancePct -ge 70) { $AreaScores.Devices = 70 }
else                              { $AreaScores.Devices = 40 }

# Applications
$AppScore = 50  # baseline
$AuthPolicy = Get-MgPolicyAuthorizationPolicy -ErrorAction SilentlyContinue
$UnsafeConsent = $AuthPolicy.PermissionGrantPoliciesAssigned | Where-Object { $_ -like "*ManagePermissionGrantsForSelf*" }
if (-not $UnsafeConsent) { $AppScore += 30 }
if ($GuestUsers.Count -lt ($AllUsers.Count * 0.05)) { $AppScore += 20 }
$AreaScores.Applications = [math]::Min($AppScore, 100)

# Compliance
$AreaScores.Compliance = if ($SecureScorePct -gt 0) { $SecureScorePct } else {
    [math]::Round(($AreaScores.Identity + $AreaScores.Authentication +
        $AreaScores.Email + $AreaScores.Devices + $AreaScores.Applications) / 5)
}

$OverallPosture = [math]::Round(($AreaScores.Values | Measure-Object -Average).Average)
$PostureBand    = switch ($OverallPosture) {
    { $_ -ge 80 } { "Strong" } { $_ -ge 65 } { "Adequate" }
    { $_ -ge 45 } { "Needs Improvement" } default { "At Risk" }
}

function Get-TrafficLight { param([int]$Score)
    if ($Score -ge 75) { return @{ Color="#16A34A"; Label="Good"; Bg="#D1FAE5" } }
    elseif ($Score -ge 50) { return @{ Color="#D97706"; Label="Fair"; Bg="#FEF3C7" } }
    else { return @{ Color="#DC2626"; Label="Poor"; Bg="#FEE2E2" } }
}

# ═══════════════════════════════════════════════════════════════════════════
# BUILD TECHNICAL FINDINGS
# ═══════════════════════════════════════════════════════════════════════════
Add-Finding "Identity" "Total licensed users"          "$($LicensedUsers.Count)"    "Info"   ""
Add-Finding "Identity" "MFA registered coverage"       "$MFACoverage%" $(if($MFACoverage -ge 95){"Good"}elseif($MFACoverage -ge 80){"Warning"}else{"Critical"}) "$($MFARegistered.Count) of $($LicensedUsers.Count) licensed users" $(if($MFACoverage -lt 95){"Enforce MFA registration via CA policy"})
Add-Finding "Identity" "Stale enabled accounts (90d)"  "$($StaleEnabled.Count) ($StalePct%)" $(if($StalePct -lt 5){"Good"}elseif($StalePct -lt 15){"Warning"}else{"Critical"}) "" $(if($StalePct -ge 5){"Initiate access review and disable stale accounts"})
Add-Finding "Identity" "Risky users unresolved"        "$RiskyCount ($HighRiskCount high)" $(if($RiskyCount -eq 0){"Good"}elseif($RiskyCount -le 3){"Warning"}else{"Critical"}) "" $(if($RiskyCount -gt 0){"Investigate and remediate flagged accounts"})
Add-Finding "Identity" "Guest accounts"                "$($GuestUsers.Count)" "Info" "$([math]::Round(($GuestUsers.Count/$AllUsers.Count)*100,1))% of all users"
Add-Finding "Authentication" "Legacy auth blocked"     $(if($LegacyBlocked){"Yes"}else{"No"}) $(if($LegacyBlocked){"Good"}else{"Critical"}) "" $(if(-not $LegacyBlocked){"Create CA policy blocking all legacy auth immediately"})
Add-Finding "Authentication" "Passwordless capable"    "$PLPct% of users"        $(if($PLPct -ge 20){"Good"}elseif($PLPct -gt 0){"Warning"}else{"Info"}) "$PLCount users"
Add-Finding "Authentication" "Authenticator app"       "$($MethodCounts.Authenticator) registrations" "Info" ""
Add-Finding "Authentication" "FIDO2 security keys"     "$($MethodCounts.FIDO2) registrations"         "Info" ""
Add-Finding "Authentication" "SMS/Phone auth"          "$($MethodCounts.Phone) registrations"         $(if($MethodCounts.Phone -gt ($LicensedUsers.Count * 0.3)){"Warning"}else{"Info"}) $(if($MethodCounts.Phone -gt 0){"Phone-based MFA is SIM-swappable. Migrate to Authenticator app or FIDO2."})
Add-Finding "Email"          "SPF record"              $SPFStatus  $(if($SPFStatus -eq "Configured"){"Good"}else{"Critical"}) "" $(if($SPFStatus -ne "Configured"){"Publish SPF record for $Domain"})
Add-Finding "Email"          "DKIM record"             $DKIMStatus $(if($DKIMStatus -eq "Configured"){"Good"}else{"Warning"}) "" $(if($DKIMStatus -ne "Configured"){"Enable DKIM signing in Exchange Online for $Domain"})
Add-Finding "Email"          "DMARC policy"            $DMARCStatus $(if($DMARCStatus -eq "Reject (Strong)"){"Good"}elseif($DMARCStatus -like "*Quarantine*"){"Warning"}else{"Critical"}) "" $(if($DMARCStatus -notlike "*Reject*"){"Advance DMARC to p=reject to prevent spoofing"})
Add-Finding "Devices"        "Intune enrolled devices" "$DeviceCount"            $(if($DeviceCount -gt 0){"Good"}else{"Critical"}) ""
Add-Finding "Devices"        "Compliant devices"       "$CompliantCount ($DeviceCompliancePct%)" $(if($DeviceCompliancePct -ge 90){"Good"}elseif($DeviceCompliancePct -ge 70){"Warning"}else{"Critical"}) "" $(if($DeviceCompliancePct -lt 90){"Review non-compliant device details in Intune"})
Add-Finding "Devices"        "Non-compliant devices"   "$NonCompliantCount"      $(if($NonCompliantCount -eq 0){"Good"}elseif($NonCompliantCount -le 5){"Warning"}else{"Critical"}) ""
Add-Finding "Applications"   "User app consent"        $(if($UnsafeConsent){"Unrestricted"}else{"Admin approval required"}) $(if($UnsafeConsent){"Critical"}else{"Good"}) "" $(if($UnsafeConsent){"Disable user consent. Require admin approval."})
Add-Finding "Applications"   "Global Administrators"   "$GlobalAdminCount"       $(if($GlobalAdminCount -le 2){"Good"}elseif($GlobalAdminCount -le 4){"Warning"}else{"Critical"}) "" $(if($GlobalAdminCount -gt 4){"Reduce to 2-3 max. Assign scoped roles."})
Add-Finding "Compliance"     "Secure Score"            "$SecureScore / $SecureScoreMax ($SecureScorePct%)" $(if($SecureScorePct -ge 70){"Good"}elseif($SecureScorePct -ge 50){"Warning"}else{"Critical"}) "" $(if($SecureScorePct -lt 70){"Review Secure Score recommendations in Microsoft 365 Defender portal"})

# ═══════════════════════════════════════════════════════════════════════════
# BUILD HTML
# ═══════════════════════════════════════════════════════════════════════════
$PostureColor = switch ($OverallPosture) {
    { $_ -ge 80 } { "#16A34A" } { $_ -ge 65 } { "#2563EB" }
    { $_ -ge 45 } { "#D97706" } default        { "#DC2626" }
}

# Executive narrative
$Narrative = "As of $(Get-Date -Format 'MMMM yyyy'), $OrgName has a security posture score of $OverallPosture/100 ($PostureBand). "
if ($MFACoverage -lt 80) { $Narrative += "Multi-factor authentication coverage is insufficient at $MFACoverage%, leaving accounts exposed to credential attacks. " }
if (-not $LegacyBlocked) { $Narrative += "Legacy email protocols remain unblocked, bypassing MFA entirely for affected accounts. " }
if ($RiskyCount -gt 0)   { $Narrative += "$RiskyCount user account(s) are currently flagged as at-risk by Microsoft's identity protection system. " }
if ($DMARCStatus -ne "Reject (Strong)") { $Narrative += "Email authentication is not fully configured, leaving the domain vulnerable to spoofing and impersonation. " }
if ($OverallPosture -ge 80) { $Narrative += "Overall the environment is well-managed with minor gaps to address through routine hygiene." }

# Top recommendations (executive-friendly language)
$TopRecs = [System.Collections.Generic.List[PSObject]]::new()
if (-not $LegacyBlocked)       { $TopRecs.Add([PSCustomObject]@{ Priority=1; Title="Block Legacy Email Protocols"; Business="Eliminates a major MFA bypass vector. One policy change, immediate impact."; Risk="Critical" }) }
if ($MFACoverage -lt 95)       { $TopRecs.Add([PSCustomObject]@{ Priority=2; Title="Complete MFA Enrollment ($($LicensedUsers.Count - $MFARegistered.Count) users remaining)"; Business="Each unregistered account is one phished password from a breach."; Risk="High" }) }
if ($DMARCStatus -ne "Reject (Strong)") { $TopRecs.Add([PSCustomObject]@{ Priority=3; Title="Strengthen Email Authentication to DMARC Reject"; Business="Prevents attackers from sending email that appears to come from your domain."; Risk="High" }) }
if ($RiskyCount -gt 0)         { $TopRecs.Add([PSCustomObject]@{ Priority=4; Title="Resolve $RiskyCount Flagged At-Risk User Account(s)"; Business="These accounts may already be compromised. Each day without action increases exposure."; Risk="Critical" }) }
if ($GlobalAdminCount -gt 4)   { $TopRecs.Add([PSCustomObject]@{ Priority=5; Title="Reduce Global Administrator Count ($GlobalAdminCount → 2)"; Business="Fewer admin accounts means fewer high-value targets for attackers."; Risk="High" }) }

$RecCards = $TopRecs | Select-Object -First 3 | ForEach-Object {
    $RiskBg = if ($_.Risk -eq "Critical") { "#FEE2E2" } else { "#FEF3C7" }
    $RiskC  = if ($_.Risk -eq "Critical") { "#DC2626" } else { "#D97706" }
    "<div style='background:$RiskBg;border-left:4px solid $RiskC;border-radius:6px;padding:14px 18px;margin-bottom:12px'>
        <div style='font-weight:700;color:#1E293B;margin-bottom:4px'>$($_.Priority). $($_.Title)</div>
        <div style='font-size:.88em;color:#475569'>$($_.Business)</div>
        <span style='font-size:.75em;font-weight:700;color:$RiskC;text-transform:uppercase'>$($_.Risk)</span>
    </div>"
}

# Traffic light tiles
$AreaOrder = @("Identity","Authentication","Email","Devices","Applications","Compliance")
$AreaIcons = @{ Identity="👤"; Authentication="🔐"; Email="✉️"; Devices="💻"; Applications="🔗"; Compliance="📋" }
$TileCells = $AreaOrder | ForEach-Object {
    $TL  = Get-TrafficLight $AreaScores[$_]
    $Icon = $AreaIcons[$_]
    "<div style='background:$($TL.Bg);border-radius:10px;padding:18px;text-align:center;flex:1;min-width:130px'>
        <div style='font-size:1.6em'>$Icon</div>
        <div style='font-size:1.6em;font-weight:800;color:$($TL.Color)'>$($AreaScores[$_])</div>
        <div style='font-size:.78em;font-weight:700;color:$($TL.Color)'>$($TL.Label)</div>
        <div style='font-size:.72em;color:#64748B;margin-top:2px'>$_</div>
    </div>"
}

# Admin table
$AdminRows = $AdminRoleData | Sort-Object Role | ForEach-Object {
    $Stale = $_.LastSignIn -ne "Never" -and ([datetime]$_.LastSignIn) -lt (Get-Date).AddDays(-90)
    $Bg    = if ($Stale) { "#FEF3C7" } else { "#F9FAFB" }
    "<tr style='background:$Bg'><td>$($_.Role)</td><td>$($_.DisplayName)</td>
    <td style='font-size:.85em'>$($_.UPN)</td>
    <td$(if($Stale){" style='color:#D97706;font-weight:bold'"})>$($_.LastSignIn)</td></tr>"
}

# Tech findings table
$StatusBadge = @{
    "Good"     = "<span style='background:#D1FAE5;color:#065F46;padding:2px 8px;border-radius:4px;font-size:.78em;font-weight:700'>Good</span>"
    "Warning"  = "<span style='background:#FEF3C7;color:#92400E;padding:2px 8px;border-radius:4px;font-size:.78em;font-weight:700'>Warning</span>"
    "Critical" = "<span style='background:#FEE2E2;color:#991B1B;padding:2px 8px;border-radius:4px;font-size:.78em;font-weight:700'>Critical</span>"
    "Info"     = "<span style='background:#EFF6FF;color:#1E40AF;padding:2px 8px;border-radius:4px;font-size:.78em;font-weight:700'>Info</span>"
}

$TechRows = $TechFindings | ForEach-Object {
    $Badge = $StatusBadge[$_.Status]
    "<tr><td><strong>$($_.Area)</strong></td><td>$($_.Check)</td>
    <td><strong>$($_.Value)</strong></td><td>$Badge</td>
    <td style='font-size:.82em;color:#374151'>$($_.Detail)</td>
    <td style='font-size:.82em;color:#1D4ED8'>$($_.Action)</td></tr>"
}

$HTML = @"
<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<title>M365 Security Posture — $OrgName</title>
<style>
* { box-sizing:border-box; }
body { font-family:'Segoe UI',Arial,sans-serif; margin:0; background:#F8FAFC; color:#1E293B; }
.hdr  { background:linear-gradient(135deg,#0F172A,#1E40AF); color:white; padding:28px 36px; }
.hdr h1 { margin:0; font-size:1.5em; letter-spacing:-.3px; }
.hdr .meta { margin:6px 0 0; opacity:.7; font-size:.85em; }
.body { padding:28px 36px; max-width:1400px; }
.section { background:white; border-radius:12px; padding:24px 28px;
           box-shadow:0 1px 4px rgba(0,0,0,.08); margin-bottom:24px; }
.section h2 { margin:0 0 16px; font-size:1em; color:#1E40AF; text-transform:uppercase;
              letter-spacing:.8px; border-bottom:2px solid #DBEAFE; padding-bottom:8px; }
.score-hero { display:flex; align-items:center; gap:28px; margin-bottom:20px; }
.big-score { font-size:6em; font-weight:900; color:$PostureColor; line-height:1; }
.score-meta .band  { font-size:1.5em; font-weight:700; color:$PostureColor; }
.score-meta .sub   { color:#64748B; font-size:.88em; margin-top:4px; }
.tiles { display:flex; flex-wrap:wrap; gap:12px; margin-bottom:20px; }
.divider { border:none; border-top:3px dashed #CBD5E1; margin:32px 0;
           position:relative; text-align:center; }
.divider::after { content:"TECHNICAL FINDINGS"; position:absolute; top:-12px;
    left:50%; transform:translateX(-50%); background:#F8FAFC; padding:0 16px;
    font-size:.72em; color:#94A3B8; font-weight:700; letter-spacing:1px; }
table { width:100%; border-collapse:collapse; }
th { background:#0F172A; color:white; padding:9px 12px; text-align:left; font-size:.82em; }
td { padding:8px 12px; border-bottom:1px solid #E2E8F0; font-size:.85em; vertical-align:top; }
</style></head><body>
<div class="hdr">
  <h1>Microsoft 365 Security Posture Report</h1>
  <div class="meta">$OrgName &nbsp;&bull;&nbsp; $Domain &nbsp;&bull;&nbsp;
    Report ID: $ReportID &nbsp;&bull;&nbsp; $(Get-Date -Format 'MMMM dd, yyyy')</div>
</div>
<div class="body">

  <!-- EXECUTIVE SUMMARY -->
  <div class="section">
    <h2>Executive Summary</h2>
    <div class="score-hero">
      <div class="big-score">$OverallPosture</div>
      <div class="score-meta">
        <div class="band">$PostureBand</div>
        <div class="sub">Overall Security Posture Score</div>
        <div class="sub" style="margin-top:8px;font-size:.8em">
          Secure Score: $SecureScore/$SecureScoreMax &nbsp;&bull;&nbsp;
          MFA Coverage: $MFACoverage% &nbsp;&bull;&nbsp;
          At-Risk Users: $RiskyCount
        </div>
      </div>
    </div>
    <div class="tiles">$($TileCells -join '')</div>
    <p style="color:#475569;font-size:.92em;line-height:1.6;margin:16px 0">$Narrative</p>
  </div>

  <!-- RECOMMENDATIONS -->
  <div class="section">
    <h2>Priority Recommendations</h2>
    $($RecCards -join '')
  </div>

  <hr class="divider">

  <!-- IDENTITY DETAIL -->
  <div class="section">
    <h2>Identity & Authentication Detail</h2>
    <table><tr><th>Check</th><th>Value</th><th>Status</th><th>Notes</th><th>Action</th></tr>
    $($TechRows -join '')
    </table>
  </div>

  <!-- ADMIN ROLES -->
  <div class="section">
    <h2>Privileged Role Inventory</h2>
    <table><tr><th>Role</th><th>Name</th><th>UPN</th><th>Last Sign-In</th></tr>
    $(if ($AdminRows.Count -gt 0) { $AdminRows -join '' }
      else { "<tr><td colspan='4' style='color:#94A3B8'>No privileged role data available.</td></tr>" })
    </table>
  </div>

  <!-- CA POLICIES -->
  <div class="section">
    <h2>Conditional Access Summary</h2>
    <table><tr><th>Metric</th><th>Value</th></tr>
    <tr><td>Total CA policies</td><td>$($CAPolicies.Count)</td></tr>
    <tr><td>Enabled policies</td><td>$($EnabledPolicies.Count)</td></tr>
    <tr><td>Legacy auth blocked</td><td>$(if($LegacyBlocked){"<span style='color:#16A34A;font-weight:700'>Yes</span>"}else{"<span style='color:#DC2626;font-weight:700'>No — Action Required</span>"})</td></tr>
    <tr><td>Report-only policies</td><td>$(@($CAPolicies|Where-Object State -eq 'enabledForReportingButNotEnforced').Count)</td></tr>
    <tr><td>Disabled policies</td><td>$(@($CAPolicies|Where-Object State -eq 'disabled').Count)</td></tr>
    </table>
  </div>

</div></body></html>
"@

$HTML | Out-File -FilePath $HTMLFile -Encoding UTF8
Write-Log "Report: $HTMLFile" "OK"
Write-Log "=== POSTURE SUMMARY ===" "STEP"
Write-Log "Overall : $OverallPosture / 100 ($PostureBand)"
foreach ($A in $AreaOrder) { Write-Log "  $A : $($AreaScores[$A])" }
Write-Log "Report  : $HTMLFile"

Disconnect-MgGraph | Out-Null
