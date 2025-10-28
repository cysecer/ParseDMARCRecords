<#  Run from the dmarc\ root folder.
    Output: .\DMARC_Alerts.csv with all failed SPF/DKIM records
#>

param(
    [string]$Root = ".",
    [string]$OutCsv = ".\DMARC_Report.csv",
    [string]$CsvPath = "",               # CSV file with a SourceIP column
    [int]$DelayMs = 500                  # delay between web requests (avoid rate limits)
)


function Resolve-PTR {
    param([string]$ip)
    try {
        $res = Resolve-DnsName -ErrorAction Stop -Name $ip -Type PTR
        # Resolve-DnsName returns multiple; join them
        ($res | Select-Object -ExpandProperty NameHost) -join '; '
    } catch {
        # Try .NET fallback
        try {
            $he = [System.Net.Dns]::GetHostEntry($ip)
            ($he.HostName) -join '; '
        } catch { return "" }
    }
}

function Get-IpApi {
    param([string]$ip)
    try {
        # ip-api.com is simple and free for non-commercial use, limited to ~45 req/min
        $uri = "http://ip-api.com/json/$ip?fields=status,country,regionName,city,isp,org,as,query,zip,timezone"
        $resp = Invoke-RestMethod -Uri $uri -Method Get -TimeoutSec 15 -ErrorAction Stop
        if ($resp.status -ne 'success') { return $null }
        return $resp
    } catch { return $null }
}

function Get-Rdap {
    param([string]$ip)
    try {
        # Use ARIN RDAP as a general RDAP endpoint; RDAP redirects as needed
        $uri = "https://rdap.arin.net/registry/ip/$ip"
        $resp = Invoke-RestMethod -Uri $uri -Method Get -TimeoutSec 20 -ErrorAction Stop
        return $resp
    } catch {
        return $null
    }
}

#DMARC XML Has UNIX Epoch Time Format. Convert to normal
function Convert-FromUnixEpoch {
    param([long]$Epoch)
    try {
        if ($Epoch -lt 100000000000) {
            return [DateTimeOffset]::FromUnixTimeSeconds([int64]$Epoch).ToLocalTime().DateTime
        } else {
            return [DateTimeOffset]::FromUnixTimeMilliseconds([int64]$Epoch).ToLocalTime().DateTime
        }
    } catch { return $null }
}

$results = New-Object System.Collections.Generic.List[Object]
$failRegex = 'fail|softfail|temperror|permerror'

Write-Host "Start Script..."
Write-Host "Be patient - requires a lot of time to look up all ip infos and parse the informations"

Get-ChildItem -Path $Root -Recurse -Filter *.xml | ForEach-Object {
    Write-Host "######### Processing File #########"
    $file = $_.FullName
    try {
        [xml]$xml = Get-Content -LiteralPath $file -ErrorAction Stop
        if (-not $xml.feedback) { return }

        $md = $xml.feedback.report_metadata
        $pp = $xml.feedback.policy_published
        $records = $xml.feedback.record
        if (-not $records) { return }

        $orgName       = "$($md.org_name)".Trim()
        $reporterEmail = "$($md.email)".Trim()
        $reportId      = "$($md.report_id)".Trim()
        $dateStart     = Convert-FromUnixEpoch -Epoch $md.date_range.begin
        $dateEnd       = Convert-FromUnixEpoch -Epoch $md.date_range.end

        $pubDomain = "$($pp.domain)".Trim()
        $pubAdkim  = "$($pp.adkim)".Trim()
        $pubAspf   = "$($pp.aspf)".Trim()
        $pubP      = "$($pp.p)".Trim()
        $pubSp     = "$($pp.sp)".Trim()
        $pubPct    = "$($pp.pct)".Trim()

        foreach ($rec in $records) {
            Write-Host "## Processing Record..."
            $row   = $rec.row
            $ident = $rec.identifiers
            $auth  = $rec.auth_results

            $sourceIp    = "$($row.source_ip)".Trim()
            $count       = [int]$row.count
            $disp        = "$($row.policy_evaluated.disposition)".Trim()
            $polDkim     = "$($row.policy_evaluated.dkim)".Trim()
            $polSpf      = "$($row.policy_evaluated.spf)".Trim()

            # Some reports have multiple <reason> nodes
            $reasons = @()
            foreach ($r in @($row.policy_evaluated.reason)) {
                if ($r) {
                    $reasons += (($r.type, $r.comment) -join ': ')
                }
            }
            $reasonJoined = ($reasons -join ' | ').Trim()

            $headerFrom   = "$($ident.header_from)".Trim()
            $envelopeFrom = "$($ident.envelope_from)".Trim()
            $envelopeTo   = "$($ident.envelope_to)".Trim()

            $spfNodes  = @($auth.spf) | Where-Object { $_ }
            $dkimNodes = @($auth.dkim) | Where-Object { $_ }

            $spfFailDomains  = ($spfNodes  | Where-Object { $_.result -match $failRegex } | Select-Object -ExpandProperty domain) -join '; '
            $spfAll          = ($spfNodes  | ForEach-Object { "{0}:{1}" -f $_.domain, $_.result }) -join '; '
            $spfFirst        = ($spfNodes  | Select-Object -First 1 -ExpandProperty result)

            $dkimFailDomains = ($dkimNodes | Where-Object { $_.result -match $failRegex } | Select-Object -ExpandProperty domain) -join '; '
            $dkimAll         = ($dkimNodes | ForEach-Object { "{0}/{1}:{2}" -f $_.domain, $_.selector, $_.result }) -join '; '
            $dkimFirst       = ($dkimNodes | Select-Object -First 1 -ExpandProperty result)
            $dkimSelectors   = ($dkimNodes | ForEach-Object { $_.selector } | Where-Object { $_ }) -join '; '

            # IP Infos
            # PTR / Reverse DNS
            Write-Host "Processing IP Infos..."
            $ip = $sourceIp
            $ptr = Resolve-PTR -ip $ip

            Start-Sleep -Milliseconds $DelayMs

            # ip-api data (ASN, ISP, country, city)
            $info = Get-IpApi -ip $ip

            Start-Sleep -Milliseconds $DelayMs

            # RDAP (registration / abuse contact)
            $rdap = Get-Rdap -ip $ip

            # Extract useful RDAP fields (best-effort)
            $rdapName = ""
            $rdapHandle = ""
            $abuseEmails = @()
            if ($rdap) {
                if ($rdap.name) { $rdapName = $rdap.name }
                if ($rdap.handle) { $rdapHandle = $rdap.handle }
                # RDAP 'entities' often contain abuse contact(s)
                if ($rdap.entities) {
                    foreach ($e in $rdap.entities) {
                        if ($e.roles -and ($e.roles -contains 'abuse' -or $e.roles -contains 'administrative' -or $e.roles -contains 'registrant')) {
                            if ($e.vcardArray) {
                                # vcardArray: ["vcard", [ [ "email", {}, "text", "abuse@example.com" ], ... ]]
                                $v = $e.vcardArray
                                if ($v -and $v.Count -ge 2) {
                                    foreach ($item in $v[1]) {
                                        if ($item[0] -eq 'email') { $abuseEmails += $item[3] }
                                    }
                                }
                            }
                        }
                    }
                }
            }


            # Alert condition: policy says fail OR any underlying SPF/DKIM result shows failure
            $policyFailed = ($polDkim -eq 'fail' -or $polSpf -eq 'fail')
            $rawFailed    = ($spfFailDomains -ne '' -or $dkimFailDomains -ne '')

            
            
            Write-Host "Save to Object..."
            if ($policyFailed -or $rawFailed) {
                $results.Add([pscustomobject]@{
                    ReportFile          = $file
                    OrgName             = $orgName
                    ReporterEmail       = $reporterEmail
                    ReportID            = $reportId
                    ReportStart         = $dateStart
                    ReportEnd           = $dateEnd

                    PolicyDomain        = $pubDomain
                    PolicyP             = $pubP
                    PolicySP            = $pubSp
                    PolicyADKIM         = $pubAdkim
                    PolicyASPF          = $pubAspf
                    PolicyPct           = $pubPct

                    SourceIP            = $sourceIp
                    Count               = $count
                    Disposition         = $disp
                    PolicyDKIM          = $polDkim
                    PolicySPF           = $polSpf
                    PolicyReason        = $reasonJoined

                    HeaderFrom          = $headerFrom
                    EnvelopeFrom        = $envelopeFrom
                    EnvelopeTo          = $envelopeTo

                    SPF_FirstResult     = $spfFirst
                    SPF_AllResults      = $spfAll
                    SPF_FailingDomains  = $spfFailDomains

                    DKIM_FirstResult    = $dkimFirst
                    DKIM_AllResults     = $dkimAll
                    DKIM_Selectors      = $dkimSelectors
                    DKIM_FailingDomains = $dkimFailDomains

                    Alignment           = (($polSpf -eq 'pass') -and ($polDkim -eq 'pass'))
                    IP           = $ip
                    PTR          = $ptr
                    ASN          = if ($info) { $info.as } else { ($rdap.autnum -join '; ' ) -as [string] }
                    ISP          = if ($info) { $info.isp } else { $rdapName }
                    ORG          = if ($info) { $info.org } else { $rdapName }
                    Country      = if ($info) { $info.country } else { ($rdap.country -join '; ') -as [string] }
                    Region       = if ($info) { $info.regionName } else { '' }
                    City         = if ($info) { $info.city } else { '' }
                    Zip          = if ($info) { $info.zip } else { '' }
                    Timezone     = if ($info) { $info.timezone } else { '' }
                    RDAP_Handle  = $rdapHandle
                    RDAP_Name    = $rdapName
                    AbuseEmails  = ($abuseEmails | Sort-Object -Unique) -join '; '
                })
            }
        }
    } catch {
        Write-Warning "Failed to parse '$file': $($_.Exception.Message)"
    }
}

$results | Sort-Object ReportStart, SourceIP | Export-Csv -NoTypeInformation -Encoding UTF8 -Path $OutCsv

Write-Host "`Saved alerts to: $OutCsv"

