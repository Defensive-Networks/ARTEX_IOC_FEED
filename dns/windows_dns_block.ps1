#Requires -RunAsAdministrator
<#
  ARTEX IOC - Windows DNS Server query-resolution policies (deny). Run on each DNS server.
  Re-run to refresh. Remove with:  .\windows_dns_block.ps1 -Remove
#>
param([switch]$Remove)
Get-DnsServerQueryResolutionPolicy | Where-Object Name -like 'ARTEX-*' | ForEach-Object { Remove-DnsServerQueryResolutionPolicy -Name $_.Name -Force }
if ($Remove) { Write-Host 'ARTEX DNS policies removed.'; return }
$doms = Get-Content (Join-Path $PSScriptRoot 'domains_block.txt') | Where-Object { $_ -and -not $_.StartsWith('#') }
$i = 0
foreach ($d in $doms) {
    $i++
    Add-DnsServerQueryResolutionPolicy -Name ("ARTEX-{0:D3}" -f $i) -Action DENY -FQDN "EQ,$d,*.$d" -ProcessingOrder 1 | Out-Null
}
Write-Host "Added $i ARTEX DNS deny policies."
