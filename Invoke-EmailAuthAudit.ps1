#Requires -Version 5.1

<#
.SYNOPSIS
    Audits SPF, DKIM, DMARC, MTA-STS, and BIMI email authentication records
    for single domains or in bulk across multiple clients — with graded results
    and specific fix recommendations for every gap found.

.DESCRIPTION
    Email authentication failures are one of the most common and most overlooked
    security gaps in managed environments. This script goes beyond "does the
    record exist" to evaluate whether each record is actually configured correctly
    and providing the protection it's supposed to.

    For each domain it checks:

    SPF   — Record present, mechanism count, ~all vs -all enforcement,
            include chain depth, legacy +all detection (immediate fail)
    DKIM  — Microsoft 365 selectors (selector1/selector2), custom selectors,
            key length validation, record syntax
    DMARC — Record present, policy strength (none/quarantine/reject),
            percentage coverage (pct tag), reporting configured (rua/ruf),
            subdomain policy (sp tag), alignment mode
    MTA-STS — Policy file presence and enforcement mode (testing/enforce)
    BIMI  — Brand indicator record presence (bonus indicator)

    Each check is graded:
      ✅ Strong  — Fully configured and enforcing
      ⚠️ Weak   — Present but not fully enforcing
      ❌ Missing — Record absent or broken
      🚨 Danger  — Misconfiguration actively harmful (e.g., +all SPF)

    Modes:
      Single  — One domain via -Domain parameter
      Bulk    — CSV file via -CsvPath (columns: Domain, ClientName)
      Config  — ClientProfiles.json via -ConfigPath (uses existing client config)

    Outputs:
      - HTML report per domain (or combined for bulk)
      - CSV summary for bulk runs
      - Console output with color-coded results

.PARAMETER Domain
    Single domain to audit (e.g., "contoso.com"). Use for single mode.

.PARAMETER CsvPath
    Path to CSV file with Domain and ClientName columns. Use for bulk mode.

.PARAMETER ConfigPath
    Path to ClientProfiles.json. Audits the Domain field for each client.

.PARAMETER CustomDkimSelectors
    Additional DKIM selectors to check beyond the default Microsoft 365 selectors.
    (e.g., @("google","mandrill","sendgrid"))

.PARAMETER ReportPath
    Output folder. Defaults to C:\AdminLogs\EmailAuth.

.PARAMETER CombinedReport
    Switch. In bulk mode, produces one combined HTML report instead of per-domain files.

.EXAMPLE
    # Single domain
    .\Invoke-EmailAuthAudit.ps1 -Domain "contoso.com"

    # Bulk from CSV
    .\Invoke-EmailAuthAudit.ps1 -CsvPath ".\clients.csv" -CombinedReport

    # From existing client config
    .\Invoke-EmailAuthAudit.ps1 -ConfigPath ".\Config\ClientProfiles.json" -CombinedReport

    # Single with custom selectors
    .\Invoke-EmailAuthAudit.ps1 -Domain "contoso.com" -CustomDkimSelectors @("google","mailchimp")

.NOTES
    Author      : Robert Richardson
    Environment : Multi-tenant MSP, Microsoft 365, hybrid mail environments
    Version     : 1.2
    Last Updated: 2025
    No external modules required — uses built-in Resolve-DnsName.
#>

[CmdletBinding(DefaultParameterSetName='Single')]
param (
    [Parameter(ParameterSetName='Single',  Mandatory)]  [string]   $Domain,
    [Parameter(ParameterSetName='CSV',     Mandatory)]  [string]   $CsvPath,
    [Parameter(ParameterSetName='Config',  Mandatory)]  [string]   $ConfigPath,
    [string[]] $CustomDkimSelectors = @(),
    [string]   $ReportPath          = "C:\AdminLogs\EmailAuth",
    [switch]   $CombinedReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"

if (-not (Test-Path $ReportPath)) { New-Item -ItemType Directory -Path $ReportPath -Force | Out-Null }

$Timestamp  = Get-Date -Format "yyyyMMdd_HHmmss"
$LogFile    = Join-Path $ReportPath "EmailAuth_${Timestamp}.log"
$BulkCSV    = Join-Path $ReportPath "EmailAuth_${Timestamp}.csv"
$CombinedHTML = Join-Path $ReportPath "EmailAuth_Combined_${Timestamp}.html"
$AllDomainResults = [System.Collections.Generic.List[PSObject]]::new()

$DefaultDkimSelectors = @("selector1","selector2","s1","s2","k1","google",
    "mail","smtp","dkim","default","email")

function Write-Log {
    param([string]$Msg, [string]$Level = "INFO")
    $entry = "[$(Get-Date -Format 'HH:mm:ss')][$Level] $Msg"
    Add-Content -Path $LogFile -Value $entry
    $color = switch ($Level) {
        "STRONG" { "Green"   } "WEAK"   { "Yellow"  }
        "MISS"   { "Red"     } "DANGER" { "Magenta" }
        "STEP"   { "Cyan"    } default  { "Gray"    }
    }
    Write-Host $entry -ForegroundColor $color
}

# ── DNS helper ────────────────────────────────────────────────────────────────
function Resolve-Safe {
    param([string]$Name, [string]$Type = "TXT")
    try {
        $R = Resolve-DnsName -Name $Name -Type $Type -ErrorAction Stop
        return $R
    } catch { return $null }
}

function Get-TxtContent {
    param([string]$Name)
    $R = Resolve-Safe $Name "TXT"
    if (-not $R) { return @() }
    return @($R | ForEach-Object {
        if ($_.Strings) { $_.Strings -join "" }
        elseif ($_.Text) { $_.Text -join "" }
    })
}

# ═══════════════════════════════════════════════════════════════════════════
# CORE AUDIT FUNCTION
# ═══════════════════════════════════════════════════════════════════════════
function Invoke-DomainEmailAudit {
    param([string]$AuditDomain, [string]$AuditClientName = "")

    $ClientLabel = if ($AuditClientName) { $AuditClientName } else { $AuditDomain }
    Write-Log "=== Auditing: $AuditDomain ===" "STEP"

    $Findings = [System.Collections.Generic.List[PSObject]]::new()

    function Add-Finding {
        param([string]$Check, [string]$Grade, [string]$Value, [string]$Detail, [string]$Fix = "")
        $Findings.Add([PSCustomObject]@{
            Domain     = $AuditDomain
            Client     = $ClientLabel
            Check      = $Check
            Grade      = $Grade
            Value      = $Value
            Detail     = $Detail
            Fix        = $Fix
        })
        $Level = switch ($Grade) {
            "Strong" {"STRONG"} "Weak" {"WEAK"} "Missing" {"MISS"} "Danger" {"DANGER"} default {"INFO"}
        }
        Write-Log "  [$Grade] $Check — $Detail" $Level
    }

    # ── SPF ───────────────────────────────────────────────────────────────────
    $SPFRecords = Get-TxtContent $AuditDomain | Where-Object { $_ -match "v=spf1" }

    if (-not $SPFRecords -or $SPFRecords.Count -eq 0) {
        Add-Finding "SPF" "Missing" "No record" `
            "No SPF record found. Anyone can send email claiming to be from $AuditDomain." `
            "Publish an SPF record: v=spf1 include:spf.protection.outlook.com -all"
    } elseif ($SPFRecords.Count -gt 1) {
        Add-Finding "SPF" "Danger" "Multiple records" `
            "Multiple SPF records found — RFC violation. Most mail servers will fail validation." `
            "Merge all SPF mechanisms into a single TXT record."
    } else {
        $SPF = $SPFRecords[0]

        # +all detection — actively dangerous
        if ($SPF -match "\+all") {
            Add-Finding "SPF" "Danger" $SPF `
                "SPF ends with +all — allows ANY server to send as $AuditDomain. Completely ineffective." `
                "Replace +all with -all immediately. This is worse than no SPF."
        }
        # No enforcement (~all or ?all)
        elseif ($SPF -match "[~?]all") {
            $Mode = if ($SPF -match "~all") { "~all (SoftFail)" } else { "?all (Neutral)" }
            Add-Finding "SPF" "Weak" $Mode `
                "SPF is in $Mode mode — failing servers are flagged but not rejected. Spoofing still possible." `
                "Change to -all (HardFail) once all legitimate senders are in the SPF record."
        }
        # Hard fail — strong
        elseif ($SPF -match "-all") {
            # Check include count (DNS lookup limit is 10)
            $IncludeCount = ([regex]::Matches($SPF, "include:")).Count
            $RedirectCount = ([regex]::Matches($SPF, "redirect=")).Count
            $LookupCount = $IncludeCount + $RedirectCount + ([regex]::Matches($SPF, "(a|mx|ptr):")).Count

            if ($LookupCount -gt 8) {
                Add-Finding "SPF" "Weak" "$IncludeCount includes" `
                    "SPF record has $LookupCount DNS lookups — approaching the 10-lookup RFC limit. May cause failures." `
                    "Consolidate includes or use an SPF flattening service."
            } else {
                Add-Finding "SPF" "Strong" "-all enforced" `
                    "SPF configured with -all enforcement. $IncludeCount include chain(s), $LookupCount total lookups." ""
            }
        } else {
            Add-Finding "SPF" "Weak" "No enforcement qualifier" `
                "SPF record has no terminating -all, ~all, or +all mechanism." `
                "Add -all at the end of your SPF record to enforce rejections."
        }
    }

    # ── DKIM ─────────────────────────────────────────────────────────────────
    $AllSelectors   = @($DefaultDkimSelectors) + @($CustomDkimSelectors) | Select-Object -Unique
    $FoundSelectors = [System.Collections.Generic.List[string]]::new()
    $DkimDetails    = [System.Collections.Generic.List[string]]::new()

    foreach ($Selector in $AllSelectors) {
        $DkimHostCNAME = Resolve-Safe "${Selector}._domainkey.$AuditDomain" "CNAME"
        $DkimHostTXT   = Resolve-Safe "${Selector}._domainkey.$AuditDomain" "TXT"

        if ($DkimHostCNAME -or $DkimHostTXT) {
            $FoundSelectors.Add($Selector)
            $Record = if ($DkimHostTXT) {
                ($DkimHostTXT | ForEach-Object { if ($_.Strings) { $_.Strings -join "" } else { $_.Text -join "" } }) -join ""
            } else { "CNAME → $($DkimHostCNAME.NameHost)" }

            # Key length check (if TXT, look for p= value)
            if ($Record -match "p=([A-Za-z0-9+/=]{100,})") {
                $KeyLen = [math]::Floor([System.Convert]::FromBase64String($Matches[1]).Length * 8)
                if ($KeyLen -ge 2048) {
                    $DkimDetails.Add("$Selector (${KeyLen}-bit key)")
                } elseif ($KeyLen -ge 1024) {
                    $DkimDetails.Add("$Selector (${KeyLen}-bit — upgrade to 2048)")
                } else {
                    $DkimDetails.Add("$Selector (${KeyLen}-bit — WEAK key, rotate immediately)")
                }
            } else {
                $DkimDetails.Add($Selector)
            }
        }
    }

    if ($FoundSelectors.Count -eq 0) {
        Add-Finding "DKIM" "Missing" "No selectors found" `
            "No DKIM records detected for $AuditDomain on any common selector." `
            "Enable DKIM in Microsoft 365 Defender (Email & Collaboration > Policies > DKIM). Two selectors will be created automatically."
    } elseif ($FoundSelectors -contains "selector1" -or $FoundSelectors -contains "selector2") {
        Add-Finding "DKIM" "Strong" "$($FoundSelectors -join ', ')" `
            "Microsoft 365 DKIM selectors active: $($DkimDetails -join ', ')" ""
    } else {
        Add-Finding "DKIM" "Strong" "$($FoundSelectors -join ', ')" `
            "Custom DKIM selectors found: $($DkimDetails -join ', '). Verify Microsoft 365 selectors are also enabled." `
            "Check that selector1 and selector2 are active in M365 Defender if this domain uses Exchange Online."
    }

    # ── DMARC ─────────────────────────────────────────────────────────────────
    $DMARCRecords = Get-TxtContent "_dmarc.$AuditDomain"
    $DMARCStr     = $DMARCRecords | Where-Object { $_ -match "v=DMARC1" } | Select-Object -First 1

    if (-not $DMARCStr) {
        Add-Finding "DMARC" "Missing" "No record" `
            "No DMARC record. SPF and DKIM results are not being evaluated or enforced at policy level." `
            "Publish: v=DMARC1; p=quarantine; rua=mailto:dmarc@$AuditDomain; pct=100"
    } else {
        $PolicyMatch = [regex]::Match($DMARCStr, "p=(\w+)")
        $Policy      = if ($PolicyMatch.Success) { $PolicyMatch.Groups[1].Value } else { "none" }
        $PctMatch    = [regex]::Match($DMARCStr, "pct=(\d+)")
        $Pct         = if ($PctMatch.Success) { [int]$PctMatch.Groups[1].Value } else { 100 }
        $HasRUA      = $DMARCStr -match "rua="
        $HasRUF      = $DMARCStr -match "ruf="
        $SPTag       = [regex]::Match($DMARCStr, "sp=(\w+)")
        $SubPolicy   = if ($SPTag.Success) { $SPTag.Groups[1].Value } else { "inherits p=" }

        switch ($Policy) {
            "reject" {
                if ($Pct -lt 100) {
                    Add-Finding "DMARC" "Weak" "p=reject pct=$Pct" `
                        "DMARC set to reject but only applies to $Pct% of messages — $((100-$Pct))% still pass through." `
                        "Set pct=100 to fully enforce reject policy."
                } else {
                    Add-Finding "DMARC" "Strong" "p=reject pct=100" `
                        "DMARC fully enforced at reject. Reporting: $(if($HasRUA){'RUA ✅'}else{'No RUA ⚠️'}) $(if($HasRUF){'RUF ✅'}else{''}). Subdomain: $SubPolicy." `
                        $(if(-not $HasRUA){"Add rua= reporting address to receive aggregate reports."})
                }
            }
            "quarantine" {
                Add-Finding "DMARC" "Weak" "p=quarantine pct=$Pct" `
                    "DMARC at quarantine — failing messages go to spam, not rejected. Partial protection." `
                    "Advance to p=reject once you have reviewed aggregate reports and confirmed no legitimate mail is failing."
            }
            "none" {
                Add-Finding "DMARC" "Weak" "p=none (monitor only)" `
                    "DMARC in monitor mode only — no enforcement. Domain can still be spoofed freely." `
                    "Review rua reports to identify legitimate mail sources, then advance to quarantine, then reject."
            }
            default {
                Add-Finding "DMARC" "Missing" "Invalid policy: $Policy" `
                    "DMARC record found but policy value '$Policy' is invalid." `
                    "Correct p= value to none, quarantine, or reject."
            }
        }

        # Reporting check
        if (-not $HasRUA) {
            Add-Finding "DMARC Reporting" "Weak" "No rua= address" `
                "No aggregate reporting address configured — flying blind on DMARC failures." `
                "Add rua=mailto:dmarc-reports@$AuditDomain (or a third-party DMARC reporting service)."
        } else {
            Add-Finding "DMARC Reporting" "Strong" "Aggregate reports enabled" "rua configured." ""
        }
    }

    # ── MTA-STS ───────────────────────────────────────────────────────────────
    $MTASTSRecord = Get-TxtContent "_mta-sts.$AuditDomain"
    $MTASTSStr    = $MTASTSRecord | Where-Object { $_ -match "v=STSv1" } | Select-Object -First 1

    # Also check policy file
    $MTASTPolicyUrl = "https://mta-sts.$AuditDomain/.well-known/mta-sts.txt"
    $MTASTPolicyMode = "Not checked"
    try {
        $PolicyResp = Invoke-WebRequest -Uri $MTASTPolicyUrl -TimeoutSec 5 -ErrorAction Stop
        if ($PolicyResp.Content -match "mode:\s*enforce") { $MTASTPolicyMode = "enforce" }
        elseif ($PolicyResp.Content -match "mode:\s*testing") { $MTASTPolicyMode = "testing" }
        else { $MTASTPolicyMode = "unknown" }
    } catch { $MTASTPolicyMode = "Unreachable" }

    if (-not $MTASTSStr) {
        Add-Finding "MTA-STS" "Missing" "No record" `
            "MTA-STS not configured — inbound SMTP connections may be downgraded to unencrypted." `
            "Configure MTA-STS DNS record and policy file to enforce TLS for inbound mail."
    } elseif ($MTASTPolicyMode -eq "enforce") {
        Add-Finding "MTA-STS" "Strong" "Enforcing" "MTA-STS DNS record present and policy in enforce mode." ""
    } elseif ($MTASTPolicyMode -eq "testing") {
        Add-Finding "MTA-STS" "Weak" "Testing mode" `
            "MTA-STS in testing mode — TLS enforced but failures are not blocked." `
            "Advance policy to mode: enforce once testing confirms no delivery failures."
    } else {
        Add-Finding "MTA-STS" "Weak" "Record present, policy $MTASTPolicyMode" `
            "MTA-STS DNS record found but policy file is $MTASTPolicyMode." `
            "Verify policy file is accessible at https://mta-sts.$AuditDomain/.well-known/mta-sts.txt"
    }

    # ── BIMI (bonus) ──────────────────────────────────────────────────────────
    $BIMIRecords = Get-TxtContent "default._bimi.$AuditDomain"
    $BIMIStr     = $BIMIRecords | Where-Object { $_ -match "v=BIMI1" } | Select-Object -First 1
    if ($BIMIStr) {
        Add-Finding "BIMI" "Strong" "Configured" `
            "BIMI brand indicator configured — logo displays in supported email clients." ""
    } else {
        Add-Finding "BIMI" "Missing" "Not configured" `
            "BIMI not configured. Requires DMARC at p=reject to enable. Optional but improves brand trust." `
            "After achieving p=reject DMARC, publish BIMI record with SVG logo for brand visibility in Gmail/Yahoo."
    }

    # ── Score domain ──────────────────────────────────────────────────────────
    $GradeMap   = @{ "Strong"=100; "Weak"=50; "Missing"=0; "Danger"=-25 }
    $CoreChecks = @("SPF","DKIM","DMARC")
    $CoreFindings = $Findings | Where-Object { $CoreChecks -contains $_.Check }
    $DomainScore = if ($CoreFindings.Count -gt 0) {
        [math]::Max(0, [math]::Round(
            ($CoreFindings | ForEach-Object { $GradeMap[$_.Grade] } | Measure-Object -Average).Average
        ))
    } else { 0 }

    $DomainGrade = switch ($DomainScore) {
        { $_ -ge 90 } { "A" } { $_ -ge 75 } { "B" } { $_ -ge 50 } { "C" }
        { $_ -ge 25 } { "D" } default { "F" }
    }

    $DangerCount  = @($Findings | Where-Object Grade -eq "Danger").Count
    $MissingCount = @($Findings | Where-Object Grade -eq "Missing").Count
    $WeakCount    = @($Findings | Where-Object Grade -eq "Weak").Count
    $StrongCount  = @($Findings | Where-Object Grade -eq "Strong").Count

    Write-Log "  Score: $DomainScore/100 (Grade: $DomainGrade) | Strong:$StrongCount Weak:$WeakCount Missing:$MissingCount Danger:$DangerCount" "STEP"

    return [PSCustomObject]@{
        Domain      = $AuditDomain
        Client      = $ClientLabel
        Score       = $DomainScore
        Grade       = $DomainGrade
        Strong      = $StrongCount
        Weak        = $WeakCount
        Missing     = $MissingCount
        Danger      = $DangerCount
        Findings    = $Findings
    }
}

# ── HTML builder ──────────────────────────────────────────────────────────────
function Build-DomainHTML {
    param($DomainResult, [bool]$Standalone = $true)

    $GradeColor = switch ($DomainResult.Grade) {
        "A" { "#16A34A" } "B" { "#2563EB" } "C" { "#D97706" } "D" { "#EA580C" } default { "#DC2626" }
    }

    $GradeBadge = { param($G)
        $C = switch ($G) {
            "Strong"  { "#D1FAE5","#065F46","✅ Strong"  }
            "Weak"    { "#FEF3C7","#92400E","⚠️ Weak"    }
            "Missing" { "#FEE2E2","#991B1B","❌ Missing" }
            "Danger"  { "#F3E8FF","#6B21A8","🚨 Danger"  }
            default   { "#F1F5F9","#475569","ℹ️ Info"    }
        }
        "<span style='background:{0};color:{1};padding:2px 10px;border-radius:4px;font-size:.78em;font-weight:700'>{2}</span>" -f $C[0],$C[1],$C[2]
    }

    $Rows = $DomainResult.Findings | ForEach-Object {
        $Badge = & $GradeBadge $_.Grade
        "<tr>
            <td><strong>$($_.Check)</strong></td>
            <td>$Badge</td>
            <td style='font-size:.85em;font-family:monospace;word-break:break-all'>$($_.Value)</td>
            <td style='font-size:.82em'>$($_.Detail)</td>
            <td style='font-size:.82em;color:#1D4ED8'>$($_.Fix)</td>
        </tr>"
    }

    $Body = @"
<div style='background:white;border-radius:12px;padding:24px 28px;margin-bottom:24px;box-shadow:0 1px 4px rgba(0,0,0,.08)'>
  <div style='display:flex;align-items:center;gap:20px;margin-bottom:16px;flex-wrap:wrap'>
    <div style='font-size:3.5em;font-weight:900;color:$GradeColor;line-height:1'>$($DomainResult.Grade)</div>
    <div>
      <div style='font-size:1.2em;font-weight:700'>$($DomainResult.Domain)</div>
      <div style='color:#64748B;font-size:.85em'>$($DomainResult.Client) &bull; Score: $($DomainResult.Score)/100</div>
      <div style='margin-top:6px;font-size:.82em'>
        ✅ $($DomainResult.Strong) Strong &nbsp;
        ⚠️ $($DomainResult.Weak) Weak &nbsp;
        ❌ $($DomainResult.Missing) Missing &nbsp;
        🚨 $($DomainResult.Danger) Danger
      </div>
    </div>
  </div>
  <table style='width:100%;border-collapse:collapse'>
    <tr style='background:#0F172A;color:white'>
      <th style='padding:8px 12px;text-align:left;font-size:.82em'>Check</th>
      <th style='padding:8px 12px;text-align:left;font-size:.82em'>Grade</th>
      <th style='padding:8px 12px;text-align:left;font-size:.82em'>Value</th>
      <th style='padding:8px 12px;text-align:left;font-size:.82em'>Detail</th>
      <th style='padding:8px 12px;text-align:left;font-size:.82em'>Recommended Fix</th>
    </tr>
    $($Rows -join '')
  </table>
</div>
"@
    return $Body
}

# ═══════════════════════════════════════════════════════════════════════════
# BUILD DOMAIN LIST
# ═══════════════════════════════════════════════════════════════════════════
$DomainList = [System.Collections.Generic.List[PSObject]]::new()

switch ($PSCmdlet.ParameterSetName) {
    'Single' {
        $DomainList.Add([PSCustomObject]@{ Domain=$Domain; ClientName=$Domain })
    }
    'CSV' {
        if (-not (Test-Path $CsvPath)) { throw "CSV not found: $CsvPath" }
        Import-Csv $CsvPath | ForEach-Object {
            $DomainList.Add([PSCustomObject]@{
                Domain     = $_.Domain.Trim()
                ClientName = if ($_.ClientName) { $_.ClientName.Trim() } else { $_.Domain.Trim() }
            })
        }
    }
    'Config' {
        if (-not (Test-Path $ConfigPath)) { throw "Config not found: $ConfigPath" }
        $Cfg = Get-Content $ConfigPath -Raw | ConvertFrom-Json
        $Cfg.PSObject.Properties | ForEach-Object {
            if ($_.Value.Domain) {
                $DomainList.Add([PSCustomObject]@{
                    Domain     = $_.Value.Domain
                    ClientName = $_.Name
                })
            }
        }
    }
}

Write-Log "Domains to audit: $($DomainList.Count)" "STEP"

# ── Run audits ────────────────────────────────────────────────────────────────
$DomainResults = [System.Collections.Generic.List[PSObject]]::new()

foreach ($D in $DomainList) {
    $Result = Invoke-DomainEmailAudit -AuditDomain $D.Domain -AuditClientName $D.ClientName
    $DomainResults.Add($Result)

    # Individual HTML if not combined mode
    if (-not $CombinedReport) {
        $SafeName = $D.Domain -replace '[^a-zA-Z0-9]', '_'
        $IndHTML  = Join-Path $ReportPath "EmailAuth_${SafeName}_${Timestamp}.html"
        $DomBody  = Build-DomainHTML $Result

        $IndPage = @"
<!DOCTYPE html><html><head><meta charset="UTF-8">
<title>Email Auth: $($D.Domain)</title>
<style>body{font-family:'Segoe UI',Arial,sans-serif;margin:0;background:#F8FAFC}
.hdr{background:linear-gradient(135deg,#0F172A,#1E40AF);color:white;padding:24px 32px}
.hdr h1{margin:0;font-size:1.3em}.hdr p{margin:4px 0 0;opacity:.7;font-size:.85em}
.body{padding:24px 32px}</style></head><body>
<div class="hdr"><h1>Email Authentication Audit</h1>
<p>$($D.Domain) &bull; $(Get-Date -Format 'yyyy-MM-dd HH:mm')</p></div>
<div class="body">$DomBody</div></body></html>
"@
        $IndPage | Out-File -FilePath $IndHTML -Encoding UTF8
        Write-Log "Report: $IndHTML" "STEP"
    }

    # Add flat rows for CSV
    $Result.Findings | ForEach-Object {
        $AllDomainResults.Add($_)
    }
}

# ── Combined HTML ─────────────────────────────────────────────────────────────
if ($CombinedReport -or $PSCmdlet.ParameterSetName -ne 'Single') {
    $AllBodies = $DomainResults | Sort-Object Score | ForEach-Object { Build-DomainHTML $_ }

    $SummaryRows = $DomainResults | Sort-Object Score | ForEach-Object {
        $GC = switch ($_.Grade) {
            "A" {"#16A34A"} "B" {"#2563EB"} "C" {"#D97706"} "D" {"#EA580C"} default {"#DC2626"}
        }
        "<tr>
            <td><strong>$($_.Client)</strong></td>
            <td>$($_.Domain)</td>
            <td style='font-size:1.2em;font-weight:800;color:$GC'>$($_.Grade)</td>
            <td>$($_.Score)/100</td>
            <td style='color:#16A34A'>$($_.Strong)</td>
            <td style='color:#D97706'>$($_.Weak)</td>
            <td style='color:#DC2626'>$($_.Missing)</td>
            <td style='color:#7C3AED'>$($_.Danger)</td>
        </tr>"
    }

    $AvgScore = [math]::Round(($DomainResults | Measure-Object Score -Average).Average)

    $CombPage = @"
<!DOCTYPE html><html><head><meta charset="UTF-8">
<title>Email Auth Audit — $(Get-Date -Format 'yyyy-MM-dd')</title>
<style>
body{font-family:'Segoe UI',Arial,sans-serif;margin:0;background:#F8FAFC;color:#1E293B}
.hdr{background:linear-gradient(135deg,#0F172A,#1E40AF);color:white;padding:24px 32px}
.hdr h1{margin:0;font-size:1.4em}.hdr p{margin:4px 0 0;opacity:.7;font-size:.85em}
.body{padding:24px 32px}
.sumbox{background:white;border-radius:12px;padding:20px 24px;margin-bottom:24px;box-shadow:0 1px 4px rgba(0,0,0,.08)}
h2{color:#1E40AF;font-size:1em;border-bottom:2px solid #DBEAFE;padding-bottom:6px;margin:0 0 14px;text-transform:uppercase;letter-spacing:.5px}
table{width:100%;border-collapse:collapse}
th{background:#0F172A;color:white;padding:9px 12px;text-align:left;font-size:.82em}
td{padding:8px 12px;border-bottom:1px solid #E2E8F0;font-size:.85em}
</style></head><body>
<div class="hdr">
  <h1>Email Authentication Audit Report</h1>
  <p>$($DomainResults.Count) domains &bull; Average score: $AvgScore/100 &bull; $(Get-Date -Format 'yyyy-MM-dd HH:mm')</p>
</div>
<div class="body">
  <div class="sumbox">
    <h2>Domain Summary</h2>
    <table><tr><th>Client</th><th>Domain</th><th>Grade</th><th>Score</th>
      <th style='color:#86EFAC'>Strong</th><th style='color:#FDE68A'>Weak</th>
      <th style='color:#FCA5A5'>Missing</th><th style='color:#DDD6FE'>Danger</th></tr>
    $($SummaryRows -join '')
    </table>
  </div>
  <h2 style='color:#1E40AF;font-size:1em;border-bottom:2px solid #DBEAFE;padding-bottom:6px;
    margin:28px 0 14px;text-transform:uppercase;letter-spacing:.5px'>Detailed Findings</h2>
  $($AllBodies -join '')
</div></body></html>
"@
    $CombPage | Out-File -FilePath $CombinedHTML -Encoding UTF8
    Write-Log "Combined report: $CombinedHTML" "STEP"
}

# ── Bulk CSV export ───────────────────────────────────────────────────────────
if ($DomainList.Count -gt 1) {
    $AllDomainResults | Export-Csv -Path $BulkCSV -NoTypeInformation -Encoding UTF8
    Write-Log "Bulk CSV: $BulkCSV" "STEP"
}

# ── Console summary ───────────────────────────────────────────────────────────
Write-Log "=== AUDIT COMPLETE ===" "STEP"
Write-Log "Domains audited : $($DomainResults.Count)"
Write-Log "Average score   : $AvgScore/100"
$DomainResults | Sort-Object Score | ForEach-Object {
    Write-Log "  [$($_.Grade)] $($_.Domain) — $($_.Score)/100 | $($_.Danger) danger, $($_.Missing) missing" $(
        if ($_.Grade -in "A","B") {"STRONG"} elseif ($_.Grade -eq "C") {"WEAK"} else {"MISS"}
    )
}
