# Test wysyłki od początku do końca: BestAudit.ps1 (Send-Upload) -> usługa odbioru (server/) -> atrapa Nextclouda.
# CI uruchamia go w Windows PowerShell 5.1 - tak jak u klienta. Lokalnie: usługa na 127.0.0.1:8080 i tests/e2e/fakenc.py.
param([string]$Url = 'http://127.0.0.1:8080/v1/wynik', [string]$NcDir)
$ErrorActionPreference = 'Stop'
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('ba_' + [guid]::NewGuid()); $env:ProgramData = $tmp
. (Join-Path $PSScriptRoot '../../src/BestAudit/BestAudit.ps1')
New-Item -ItemType Directory -Force -Path $Data | Out-Null
$UploadUrl = $Url
Add-Type -AssemblyName System.IO.Compression.FileSystem
$src = Join-Path $tmp 'wynik'; New-Item -ItemType Directory -Path $src | Out-Null
'{"wersja_skryptu":"test","host_id":"abcdef123456"}' | Set-Content (Join-Path $src 'manifest.json') -Encoding UTF8
'a,b' | Set-Content (Join-Path $src 'perf_000001.csv') -Encoding UTF8
$zip = Join-Path $tmp 'BestAudit_test_20261103.zip'; [IO.Compression.ZipFile]::CreateFromDirectory($src, $zip)
$c = [pscustomobject]@{ firma = 'Biuro Testowe'; nip = '5260250995'; osoba = 'Jan Test'; email = 'jan@test.pl'; telefon = '600100200'; uzytkownicy = 4
    zgody = @{ raport = $true; marketing_email = $false; marketing_telefon = $true } }
$json = Join-Path $tmp 'zgloszenie.json'
$fail = 0; $n = 0
function Check($Ok, $Msg) { $script:n++; if ($Ok) { Write-Host "ok  $Msg" } else { Write-Host "FAIL $Msg"; $script:fail++ } }
try {
    $h = Invoke-WebRequest ($Url -replace '/v1/wynik$', '/healthz') -UseBasicParsing
    Check ($h.StatusCode -eq 200 -and $h.Content -eq "ok`n") 'healthz: Nextcloud przyjmuje zapis'
    New-Submission $c $zip | ConvertTo-Json -Depth 4 | Set-Content $json -Encoding UTF8
    $id = Send-Upload $zip $json
    Check ($id -match '^[0-9a-f]{12}$') "przyjęte, numer zgłoszenia $id"
    if ($NcDir) {
        $saved = @(Get-ChildItem $NcDir -Recurse -File | Where-Object { $_.DirectoryName -like "*_5260250995_$id" })
        Check ($saved.Count -eq 2 -and ($saved | Where-Object Name -eq 'BestAudit_test_20261103.zip').Length -eq (Get-Item $zip).Length) 'w Nextcloudzie: ZIP (bez zmian) i zgłoszenie'
    }
    (Get-Content $json -Raw) -replace '"5260250995"', '"5260250994"' | Set-Content $json -Encoding UTF8
    try { Send-Upload $zip $json | Out-Null; Check $false 'zły NIP odrzucony' } catch { Check ("$_" -match 'HTTP 400: nieprawidłowy NIP') "zły NIP odrzucony z powodem: $_" }
    $UploadUrl = 'http://127.0.0.1:9/v1/wynik'
    try { Send-Upload $zip $json | Out-Null; Check $false 'brak połączenia = wyjątek' } catch { Check $true 'brak połączenia = wyjątek (okno pokaże wysyłkę e-mailem)' }
} catch { Check $false "nieoczekiwany błąd: $_" }
finally { Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue }
Write-Host "NIEUDANE: $fail z $n"
if ($fail) { throw "wysyłka: NIEUDANE $fail z $n" }
