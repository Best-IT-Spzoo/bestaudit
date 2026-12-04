# Testy logiki, która nie wymaga Windows: pseudonimizacja, tłumaczenie liczników, formaty.
# Uruchom: pwsh -File tests/BestAudit.Tests.ps1  (lub powershell.exe na Windows; CI robi oba)
$ErrorActionPreference = 'Stop'
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('ba_' + [guid]::NewGuid())
$env:ProgramData = $tmp
. (Join-Path $PSScriptRoot '../src/BestAudit/BestAudit.ps1')
New-Item -ItemType Directory -Force -Path $Data | Out-Null
[Threading.Thread]::CurrentThread.CurrentCulture = 'pl-PL'   # przecinek dziesiętny nie może trafić do CSV

function Assert($Cond, $Msg) { if (-not $Cond) { throw "FAIL: $Msg" }; Write-Host "ok  $Msg" }

try {
    Assert ($UploadUrl -eq 'https://audyt.b24.best-it.pl/v1/wynik') 'adres usługi odbioru: audyt.b24.best-it.pl (1.6 miała audyt.best-it.pl - Cloudflare, 404)'
    Assert ((Get-Pseudonym 'Baza' 'Kowalski_Sp_zoo') -eq 'DB_01') 'pierwsza baza -> DB_01'
    Assert ((Get-Pseudonym 'Baza' 'Nowak JDG') -eq 'DB_02') 'druga baza -> DB_02'
    Assert ((Get-Pseudonym 'Baza' 'KOWALSKI_SP_ZOO') -eq 'DB_01') 'ten sam symbol bez względu na wielkość liter'
    Assert ((Get-Pseudonym 'Baza' 'TempDB') -eq 'tempdb') 'bazy systemowe bez zmian'
    Assert ((Get-Pseudonym 'Baza' '') -eq '(zasoby)') 'DB_NAME = NULL (resource db)'
    Assert ((Get-Pseudonym 'Instancja' 'INSERTGT') -eq 'SQL_01') 'instancja -> SQL_01'
    $script:MapRows = $null
    Assert ((Get-Pseudonym 'Baza' 'Nowak JDG') -eq 'DB_02') 'mapa trwała po ponownym odczycie z dysku'
    Assert ((Get-Pseudonym 'Baza' 'Trzecia') -eq 'DB_03') 'numeracja ciągła po odczycie z dysku'
    Assert ((Protect-Text "Cannot open database 'Kowalski_Sp_zoo' on INSERTGT") -eq "Cannot open database 'DB_01' on SQL_01") 'log bez prawdziwych nazw'
    $realMap = $MapFile; $MapFile = New-Item -ItemType Directory -Path (Join-Path $tmp 'nieczytelna') | ForEach-Object FullName   # odczyt mapy się nie uda
    $script:MapRows = $null; try { [void](Get-Map) } catch { }
    Assert ($null -eq $script:MapRows) 'nieudany odczyt mapy nie zostawia pustej mapy (nie nadpisze pliku)'
    Add-Log 'test: dziennik przy nieczytelnej mapie'; Assert $true 'dziennik nie przerywa programu przy błędzie'
    $MapFile = $realMap; $script:MapRows = $null

    $en  = @{ 'Processor' = '238'; '% Processor Time' = '6'; 'LogicalDisk' = '236'; 'Avg. Disk sec/Read' = '208' }
    $loc = @{ '238' = 'Procesor'; '6' = 'Czas procesora (%)'; '236' = 'Dysk logiczny'; '208' = 'Średni czas odczytu z dysku (s)' }
    Assert ((Convert-CounterPath '\Processor(*)\% Processor Time' $en $loc) -eq '\Procesor(*)\Czas procesora (%)') 'tłumaczenie licznika z instancją'
    Assert ((Convert-CounterPath '\LogicalDisk(_Total)\Avg. Disk sec/Read' $en $loc) -eq '\Dysk logiczny(_Total)\Średni czas odczytu z dysku (s)') 'tłumaczenie z kropką w nazwie'
    Assert ((Convert-CounterPath '\Terminal Services\Active Sessions' $en $loc) -eq '\Terminal Services\Active Sessions') 'nieznane nazwy bez zmian'

    Assert ((F 12.5) -eq '12.5') 'liczby z kropką mimo pl-PL'
    Assert ((F ([DBNull]::Value)) -eq '') 'NULL z SQL -> pusty'
    Assert ((ConvertTo-Utc '2026-10-25T00:30:00.0000000Z').Hour -eq 0) 'ISO UTC bez przesunięcia strefy'
    Assert ((ConvertFrom-LocalText '2026-11-20 06:00').Kind -eq 'Utc') 'data z menu -> UTC'
    Assert ((Get-HostId).Length -eq 12) 'host_id 12 znaków'
    try { [Text.Encoding]::RegisterProvider([Text.CodePagesEncodingProvider]::Instance) } catch { }   # pwsh: cp1250 spoza .NET Core; PS 5.1 ma je wbudowane
    $cp = [Text.Encoding]::GetEncoding(1250)
    $pf = Join-Path $Data 'perf_000001.csv'
    [IO.File]::WriteAllText($pf, '"(PDH-CSV 4.0)","\\desktop-ab1\Pamięć\Dostępna pamięć (MB)","\\DESKTOP-AB1\Dysk logiczny(C:)\Odczyty dysku/s"' + "`r`n" + '"10/21/2026 14:39:26.026","8740","0"', $cp)
    Protect-PerfFile $pf 'DESKTOP-AB1' $cp
    $raw = [IO.File]::ReadAllBytes($pf); $txt = [IO.File]::ReadAllText($pf, [Text.Encoding]::UTF8)
    Assert ($raw[0] -eq 0xEF -and $raw[1] -eq 0xBB) 'perf CSV zapisany jako UTF-8 z BOM'
    Assert ($txt -notmatch 'DESKTOP-AB1') 'nazwa komputera usunięta (bez względu na wielkość liter)'
    Assert ($txt -match [regex]::Escape('\\SERWER\Pamięć\Dostępna pamięć (MB)')) 'polskie znaki zachowane, host = SERWER'
    Assert ((Get-SqlServerName ([pscustomobject]@{ Name = 'MSSQLSERVER' })) -eq '.') 'instancja domyślna -> .'
    Assert ((Get-SqlServerName ([pscustomobject]@{ Name = 'INSERTGT' })) -eq '.\INSERTGT') 'instancja nazwana -> .\NAZWA'
    Assert ((Get-SqlServerName ([pscustomobject]@{ Name = 'SERWERSQL\MSSQL'; Server = 'SERWERSQL\MSSQL' })) -eq 'SERWERSQL\MSSQL') 'zdalna -> adres jak podano'
    $gl = New-GrantQuery ([pscustomobject]@{ Remote = $false }) 'ZARZĄDZANIE NT\SYSTEM' 'FROM WINDOWS' ''
    Assert ($gl -match '0x010100000000000512000000' -and $gl -match "N'ZARZĄDZANIE NT\\SYSTEM'") 'grant lokalny: SYSTEM po SID'
    $gr = New-GrantQuery ([pscustomobject]@{ Remote = $true }) 'bestaudit' "WITH PASSWORD = N''Xy9'', CHECK_POLICY = OFF" 'Xy9'
    Assert ($gr -match "WHERE name = N'bestaudit'" -and $gr -match [regex]::Escape("N' WITH PASSWORD = N''Xy9'', CHECK_POLICY = OFF'") -and $gr -match [regex]::Escape("N'Xy9' <> N''")) 'grant zdalny: login SQL po nazwie, hasło w literale'
    $gd = New-GrantQuery ([pscustomobject]@{ Remote = $true }) "FIRMA\APP01$" 'FROM WINDOWS' ''
    Assert ($gd -match [regex]::Escape("N'FIRMA\APP01$'") -and $gd -match "N'' <> N''") 'grant zdalny w domenie: konto komputera, bez hasła'
    Assert ((Get-Pseudonym 'Host' 'SERWERSQL') -eq 'SQLHOST_01' -and (Protect-Text 'Login failed on SERWERSQL') -eq 'Login failed on SQLHOST_01') 'nazwa zdalnego serwera ukryta w logu'
    Assert ((Test-Nip '526-025-09-95') -and -not (Test-Nip '5260250994') -and -not (Test-Nip '123456789')) 'NIP: suma kontrolna i myślniki'
    $ok = [pscustomobject]@{ firma = 'Biuro'; nip = '5260250995'; osoba = 'Jan Kowalski'; email = 'jan@biuro.pl'; telefon = '+48 600 100 200'; uzytkownicy = 4; zgody = @{ raport = $true; marketing_email = $false; marketing_telefon = $true } }
    Assert ($null -eq (Get-ContactError $ok)) 'formularz: poprawne dane'
    $bad = $ok.PSObject.Copy(); $bad.zgody = @{ raport = $false }
    Assert ((Get-ContactError $bad) -match 'prośbę') 'formularz: bez prośby o raport nie wysyłamy'
    $bad = $ok.PSObject.Copy(); $bad.email = 'jan@biuro'
    Assert ((Get-ContactError $bad) -match 'e-mail') 'formularz: zły e-mail'
    Assert ((Get-FieldError 'nip' '123') -match 'NIP' -and (Get-FieldError 'nip' '') -match 'Podaj' -and $null -eq (Get-FieldError 'nip' '526-025-09-95')) 'formularz: NIP sprawdzany przy wpisywaniu'
    Assert ((Get-FieldError 'telefon' '600 100') -and $null -eq (Get-FieldError 'firma' ' Biuro ')) 'formularz: pojedyncze pola'
    $zf = Join-Path $tmp 'BestAudit_x.zip'; [IO.File]::WriteAllText($zf, 'abc')
    $sub = New-Submission $ok $zf
    Assert ($sub.zgody.raport.zgoda -and -not $sub.zgody.marketing_email.zgoda -and $sub.zgody.marketing_telefon.zgoda -and $sub.zgody.raport.tresc -eq $Consents.raport) 'zgłoszenie: zgody osobno, z treścią'
    Assert ($sub.sha256_wyniku -eq 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad' -and $sub.wersja_zgod -eq $ConsentVersion) 'zgłoszenie: skrót pliku wyniku i wersja zgód'
    if ($IsWindows -or $PSVersionTable.PSVersion.Major -le 5) {   # okno da się zbudować tylko na Windows (CI: windows-latest)
        Add-Type -AssemblyName System.Windows.Forms, System.Drawing
        $form = New-GuiForm
        Assert ($script:Gui.title.Text -eq 'Pomiar obciążenia serwera' -and $script:Gui.info.Text) 'okno: widok startowy'
        Assert ($script:Gui.logo.Image.Width -gt 0 -and $form.Icon -and $form.Text -eq 'BestAudit') 'okno: nazwa BestAudit, logo i ikona Best-IT'   # Visible przycisków = false, dopóki okno nie jest pokazane
        Say 'test logu'; Assert ($script:Gui.log.Text -match 'test logu') 'okno: komunikaty trafiają do okna'
        Set-Step 3 'test kroku'; Assert ($script:Gui.step.Text -eq 'Krok 3 z 7: test kroku' -and $script:Gui.progress.Value -gt 0) 'okno: krok instalacji w jednej linii z paskiem postępu'
        Assert ($script:Gui.close.Text -eq 'Zamknij okno' -and $script:Gui.stop.Text -eq 'Zakończ pomiar wcześniej' -and $script:Gui.tip.GetToolTip($script:Gui.close) -match 'Pomiar działa dalej') 'okno: przyciski mówią, co zamykają'
        Assert ($script:Gui.timer.Interval -eq 30000) 'okno: stan odświeża się sam'
        $form.Dispose(); $script:Gui = $null
        Assert ((Get-Command Show-SendDialog) -ne $null) 'okno wysyłki istnieje'
        $sd = @{}; foreach ($k2 in $ContactFields.Keys) { $sd[$k2] = New-Object Windows.Forms.TextBox }; $er2 = @{}; foreach ($k2 in $ContactFields.Keys) { $er2[$k2] = New-Object Windows.Forms.Label }
        $script:SendDlg = @{ tb = $sd; err = $er2; k = @{ raport = (New-Object Windows.Forms.CheckBox) }; ok = (New-Object Windows.Forms.Button); req = (New-Object Windows.Forms.Label); touched = @{ nip = $true } }
        $sd.nip.Text = '123'; Update-SendDialog
        Assert (-not $script:SendDlg.ok.Enabled -and $er2.nip.Text -match 'NIP' -and -not $er2.firma.Text) 'wysyłka: błąd pod wypełnianym polem, Wyślij nieaktywny'
        $sd.firma.Text = 'Biuro'; $sd.nip.Text = '5260250995'; $sd.osoba.Text = 'Jan'; $sd.email.Text = 'jan@biuro.pl'; $sd.telefon.Text = '600100200'; $script:SendDlg.k.raport.Checked = $true; Update-SendDialog
        Assert ($script:SendDlg.ok.Enabled -and -not $er2.nip.Text) 'wysyłka: komplet danych = Wyślij aktywny'
        $Desktop = New-Item -ItemType Directory -Path (Join-Path $tmp 'pulpit') | ForEach-Object FullName; New-DesktopShortcut
        Assert (Test-Path (Join-Path $Desktop 'BestAudit.lnk')) 'skrót na pulpicie przekazanym w -Desktop'
        [IO.File]::WriteAllText((Join-Path $Root 'BestAudit.ps1'), 'x')
        $Launcher = Join-Path $tmp 'obcy.exe'; [IO.File]::WriteAllText($Launcher, 'MZ'); Copy-Launcher
        Assert (-not (Test-Path (Join-Path $Root 'BestAudit.exe'))) 'exe bez podpisu Best-IT nie trafia do folderu programu'
        [IO.File]::WriteAllText((Join-Path $Root 'BestAudit.exe'), 'MZ'); New-DesktopShortcut
        $l = (New-Object -ComObject WScript.Shell).CreateShortcut((Join-Path $Desktop 'BestAudit.lnk'))
        Assert ($l.TargetPath -eq (Join-Path $Root 'BestAudit.exe') -and $l.IconLocation -like '*BestAudit.exe,0') 'skrót przez BestAudit.exe (z jego ikoną), gdy jest w folderze programu'
        Save-State ([pscustomobject]@{ StartUtc = '2026-10-01T08:00:00Z'; EndUtc = '2026-10-02T08:00:00Z'; Finalized = $true; Zip = 'C:\x.zip'; Instances = @() })
        $form = New-GuiForm
        Assert ($script:Gui.title.Text -eq 'Pomiar zakończony' -and $script:Gui.again.Text -match 'Nowy pomiar') 'okno: po zakończonym pomiarze link do nowego pomiaru'
        Invoke-GuiAction 'again'
        Assert ($script:Gui.title.Text -eq 'Nowy pomiar obciążenia serwera' -and $script:Gui.again.Text -match 'Wróć') 'okno: nowy pomiar bez odinstalowania - wybór czasu'
        Invoke-GuiAction 'again'
        Assert ($script:Gui.title.Text -eq 'Pomiar zakończony') 'okno: powrót do wyniku poprzedniego pomiaru'
        $form.Dispose(); $script:Gui = $null; Remove-Item $StateFile
        if (Test-Admin) {   # CI (windows-latest) działa jako administrator; lokalnie bez uprawnień test by zablokował folder tymczasowy
            Set-RootAcl; Add-Log 'po 1. instalacji'
            Set-RootAcl; Set-RootAcl   # ponowny pomiar: w 1.4 pliki z poprzedniego dostawały pustą listę uprawnień
            Assert ((Get-Content (Join-Path $Data 'log.txt') -Raw) -match 'po 1. instalacji' -and (Import-Csv $MapFile).Count) 'ponowna instalacja: log i mapa_baz.csv czytelne dla administratora'
            $sddl = (Get-Acl $MapFile).Sddl; $rootSddl = (Get-Acl $Root).Sddl   # w komunikacie błędu: co dokładnie zostało w uprawnieniach
            $aces = @([regex]::Matches(($sddl -replace '^.*?D:[A-Z]*', ''), '\(([^)]*)\)') | ForEach-Object { $_.Groups[1].Value })
            # LA = wbudowane konto Administrator: na CI (runneradmin) folder zachowuje jego wpis; to administrator, więc bez znaczenia dla bezpieczeństwa
            Assert (@($aces | Where-Object { ($_ -split ';')[5] -notin 'SY', 'BA', 'LA' }).Count -eq 0 -and @($aces | Where-Object { ($_ -split ';')[1] -match 'ID' }).Count -ge 2) "pliki programu: tylko Administratorzy i SYSTEM (dziedziczone) | plik: $sddl | folder: $rootSddl"
        }
    }
    Write-Host "`nWszystkie testy OK" -ForegroundColor Green
} finally { Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue }
