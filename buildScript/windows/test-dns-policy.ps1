$ErrorActionPreference = 'Stop'
# Load the production serializer and exercise the real local provider once.
$probe = Join-Path $PSScriptRoot '../../source/sing-box/route/nf_dns_policy.ps1'
. $probe
$settingsTest = [pscustomobject]@{
    SuffixSearchList = @('a.invalid','b.invalid')
    UseSuffixSearchList = $true
    UseDevolution = $false
    DevolutionLevel = 2
}
$linksTest = @([pscustomobject]@{InterfaceIndex=10;ConnectionSpecificSuffix='wifi.invalid'})
function Get-TestDigest {
    (Get-NFPolicySample $settingsTest $linksTest 'primary.invalid' 0 $true).digest
}
$original = Get-TestDigest
if ($original.Length -ne 64 -or (Get-TestDigest) -ne $original) { throw 'unstable digest' }
$linksTest[0].ConnectionSpecificSuffix = 'ethernet.invalid'
if ((Get-TestDigest) -eq $original) { throw 'connection suffix ignored' }
$linksTest[0].ConnectionSpecificSuffix = 'wifi.invalid'
$settingsTest.SuffixSearchList = @('b.invalid','a.invalid')
if ((Get-TestDigest) -eq $original) { throw 'search order ignored' }
$settingsTest.SuffixSearchList = @('c.invalid')
if ((Get-TestDigest) -eq $original) { throw 'search list ignored' }
Write-Host 'PASS connection suffix and ordered global search list isolation'
