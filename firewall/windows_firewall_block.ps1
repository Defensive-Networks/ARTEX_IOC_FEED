#Requires -RunAsAdministrator
<#
  ARTEX IOC - Windows Defender Firewall block rules (inbound + outbound)
  Usage (PowerShell as Administrator, from this folder):   .\windows_firewall_block.ps1
  Re-run any time to refresh. Remove with:   .\windows_firewall_block.ps1 -Remove
#>
param([switch]$Remove)
$prefix = 'ARTEX IOC'
Get-NetFirewallRule -DisplayName "$prefix*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
if ($Remove) { Write-Host 'ARTEX rules removed.'; return }
$list = Join-Path $PSScriptRoot 'ip_block_all.txt'
$ips = Get-Content $list | Where-Object { $_ -and -not $_.StartsWith('#') }
$n = 0
for ($i = 0; $i -lt $ips.Count; $i += 400) {
    $chunk = $ips[$i..([Math]::Min($i + 399, $ips.Count - 1))]
    $n++
    New-NetFirewallRule -DisplayName "$prefix block outbound $n" -Direction Outbound -Action Block -RemoteAddress $chunk -Profile Any | Out-Null
    New-NetFirewallRule -DisplayName "$prefix block inbound $n"  -Direction Inbound  -Action Block -RemoteAddress $chunk -Profile Any | Out-Null
}
Write-Host "Blocked $($ips.Count) ARTEX addresses in $($n * 2) firewall rules."
