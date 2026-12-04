#Requires -Version 4.0
# Buduje BestAudit-<wersja>.exe: program uruchamiający z BestAudit.ps1 w środku (zasób).
# Kompilator csc z .NET Framework 4 jest w każdym Windows – bez SDK i bez pakietów z internetu.
# Wersja i dane w Właściwościach pliku pochodzą z $Version w skrypcie; opis pliku = nazwa w oknie uprawnień Windows. CI podpisuje skrypt przed budową, a exe po niej.
param(
    [string]$Script = (Join-Path $PSScriptRoot '..\BestAudit\BestAudit.ps1'),
    [string]$OutDir = (Get-Location).Path
)
$ErrorActionPreference = 'Stop'

$Script = (Resolve-Path $Script).Path
$v = (Select-String -Path $Script -Pattern "^\`$Version\s*=\s*'(.+)'").Matches[0].Groups[1].Value
$fv = ((@($v -split '\.') + @(0, 0, 0, 0))[0..3]) -join '.'   # 1.6 -> 1.6.0.0, 1.6.1 -> 1.6.1.0 (AssemblyVersion ma najwyżej 4 części)
$out = Join-Path $OutDir "BestAudit-$v.exe"
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'

$info = Join-Path ([IO.Path]::GetTempPath()) "BestAudit-$v-AssemblyInfo.cs"
@"
using System.Reflection;
[assembly: AssemblyTitle("BestAudit")]
[assembly: AssemblyDescription("BestAudit")]
[assembly: AssemblyCompany("Best-IT Sp. z o.o.")]
[assembly: AssemblyProduct("BestAudit")]
[assembly: AssemblyCopyright("Best-IT Sp. z o.o.")]
[assembly: AssemblyVersion("$fv")]
[assembly: AssemblyFileVersion("$fv")]
[assembly: AssemblyInformationalVersion("$v")]
"@ | Set-Content $info -Encoding ascii

& $csc /nologo /target:exe /platform:anycpu /optimize+ "/out:$out" "/win32icon:$(Join-Path $PSScriptRoot 'BestAudit.ico')" "/resource:$Script,BestAudit.ps1" (Join-Path $PSScriptRoot 'BestAudit.cs') $info
if ($LASTEXITCODE) { throw "csc: kod $LASTEXITCODE" }
Remove-Item $info
$out
