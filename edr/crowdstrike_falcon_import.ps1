<#
  ARTEX IOC -> CrowdStrike Falcon custom IOCs (IOC Management), via PSFalcon.
  1. Install-Module -Name PSFalcon -Scope CurrentUser
  2. Create a Falcon API client with scope "IOC Management: Read + Write"
  3. Request-FalconToken -ClientId <id> -ClientSecret <secret> [-Cloud us-1|us-2|eu-1|us-gov-1]
  4. .\crowdstrike_falcon_import.ps1            (add -WhatIf to preview)
  SHA256 hashes are set to PREVENT (block execution); MD5 hashes to DETECT. Domains/IPs are DETECT (Falcon cannot block network IOCs).
  Monitor-tier IPs/domains are NO_ACTION (visible in searches/dashboards, no alerts).
#>
[CmdletBinding(SupportsShouldProcess)] param()
Import-Module PSFalcon
$rows = Import-Csv (Join-Path $PSScriptRoot 'crowdstrike_falcon_iocs.csv')
$existing = @{}
Get-FalconIoc -Filter "tags:'ARTEX'" -Detailed -All -ErrorAction SilentlyContinue | ForEach-Object { $existing["$($_.type)|$($_.value)"] = $_.id }
$new = foreach ($r in $rows) {
    if ($existing.ContainsKey("$($r.type)|$($r.value)")) { continue }
    $o = @{ type = $r.type; value = $r.value; action = $r.action; platforms = @($r.platforms -split ';')
            description = $r.description; tags = @('ARTEX'); applied_globally = $true }
    if ($r.severity) { $o['severity'] = $r.severity }
    $o
}
Write-Host "$($rows.Count) ARTEX IOCs in file, $($existing.Count) already in Falcon, $(@($new).Count) to add."
for ($i = 0; $i -lt @($new).Count; $i += 200) {
    $batch = @($new)[$i..([Math]::Min($i + 199, @($new).Count - 1))]
    if ($PSCmdlet.ShouldProcess("$($batch.Count) IOCs", 'New-FalconIoc')) { New-FalconIoc -Array $batch | Out-Null }
}
Write-Host 'Done. Review in Falcon: Endpoint security > IOC management (filter tag: ARTEX).'
