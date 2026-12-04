#Requires -Version 4.0
<#
.SYNOPSIS
    BestAudit - pomiar realnego obciążenia serwera (CPU, RAM, dysk, sieć, SQL Server)
    przed wyceną migracji do Best-Chmury. Best-IT Sp. z o.o.

.DESCRIPTION
    Bez parametrów: okno (WinForms) z opisem, wyborem okresu i przyciskami. -Action Menu: to samo w konsoli.
    Pomiar działa w tle jako zadanie harmonogramu (konto SYSTEM) - wylogowanie
    z pulpitu zdalnego ani restart serwera go nie przerywają.
    Wymaga: Windows Server 2012 R2 lub nowszy, PowerShell 4.0+, uprawnienia administratora.

.EXAMPLE
    .\BestAudit.ps1                                         # menu z opisem
    .\BestAudit.ps1 -Action Install -Days 5 -Yes            # 5 dni od teraz, bez pytań
    .\BestAudit.ps1 -Action Install -Start '2026-11-20 06:00' -End '2026-11-26 20:00' -Yes
    .\BestAudit.ps1 -Action Install -Days 14 -SqlUser sa    # gdy admin Windows nie jest sysadminem SQL
    .\BestAudit.ps1 -Action Install -Days 5 -SqlServer 'SERWERSQL\MSSQL'   # SQL na osobnym serwerze (uruchamiamy na serwerze aplikacji)
    .\BestAudit.ps1 -Action Status | Stop | Uninstall
#>
[CmdletBinding()]
param(
    [ValidateSet('Gui', 'Menu', 'Install', 'Status', 'Stop', 'Uninstall', 'Tick')]
    [string]$Action = 'Gui',
    [ValidateRange(1, 60)][int]$Days = 5,
    [string]$Start,                              # 'RRRR-MM-DD GG:MM' czas lokalny serwera
    [string]$End,
    [string]$SqlUser,                            # login SQL z rolą sysadmin; hasło zawsze pytane, nigdy zapisywane
    [switch]$NoSql,
    [string[]]$SqlServer,                        # instancje na innych serwerach, np. 'SERWERSQL\MSSQL' (lokalne wykrywane same)
    [string]$LatencyTarget = 'google.com:443,chmura.b24.best-it.pl:443', # łącze klienta + droga do serwerowni Best-IT
    [string]$Desktop = [Environment]::GetFolderPath('Desktop'),  # pulpit na skrót; okno przekazuje go przez UAC, bo uprawnienia może wpisać inne konto
    [string]$Launcher,                           # BestAudit.exe, który uruchomił skrypt (podaje go sam exe) - trafia do folderu programu dla skrótu
    [switch]$Yes
)

$ErrorActionPreference = 'Stop'
$Version   = '1.7'
$Root      = Join-Path $env:ProgramData 'BestAudit'
$Data      = Join-Path $Root 'dane'
$Out       = Join-Path $Root 'WYNIK'
$StateFile = Join-Path $Root 'stan.json'
$MapFile   = Join-Path $Root 'mapa_baz.csv'
$Name      = 'BestAudit'   # nazwa zadania harmonogramu i zestawu liczników
$Inv       = [Globalization.CultureInfo]::InvariantCulture
$SystemDbs = 'master', 'model', 'msdb', 'tempdb'

$Counters = @(
    '\Processor(*)\% Processor Time'
    '\System\Processor Queue Length'
    '\Memory\Available MBytes'
    '\Memory\Committed Bytes'
    '\Memory\Pages/sec'
    '\LogicalDisk(*)\Disk Reads/sec'
    '\LogicalDisk(*)\Disk Writes/sec'
    '\LogicalDisk(*)\Disk Read Bytes/sec'
    '\LogicalDisk(*)\Disk Write Bytes/sec'
    '\LogicalDisk(*)\Avg. Disk sec/Read'
    '\LogicalDisk(*)\Avg. Disk sec/Write'
    '\LogicalDisk(*)\Current Disk Queue Length'
    '\LogicalDisk(*)\Free Megabytes'
    '\Network Interface(*)\Bytes Received/sec'
    '\Network Interface(*)\Bytes Sent/sec'
)
$OptionalCounters = @(   # nie na każdym serwerze istnieją; bez nich zestaw i tak powstanie
    '\Processor Information(_Total)\% Processor Performance'
    '\Terminal Services\Active Sessions'
    '\Terminal Services\Inactive Sessions'
    '\Network Adapter(*)\Bytes Received/sec'   # 1.0: Network Interface pokazał same zera na VM z VirtIO
    '\Network Adapter(*)\Bytes Sent/sec'
)

#region Zapytania SQL
# {WHO} = istniejący login (lokalnie SYSTEM po SID, zdalnie po nazwie); {NAME}/{CREATE} = jak go założyć; {PWD} tylko dla loginu SQL
$WhoSystem = '(SELECT name FROM sys.server_principals WHERE sid = 0x010100000000000512000000)'
$QGrant = @'
SET NOCOUNT ON;
DECLARE @c int = 0, @v int = 0, @d int = 0, @q nvarchar(600);
DECLARE @n sysname = {WHO};
IF @n IS NULL
BEGIN
    SET @n = N'{NAME}';
    SET @q = N'CREATE LOGIN ' + QUOTENAME(@n) + N' {CREATE}'; EXEC (@q); SET @c = 1;
END
ELSE IF N'{PWD}' <> N''
BEGIN SET @q = N'ALTER LOGIN ' + QUOTENAME(@n) + N' WITH PASSWORD = N''{PWD}'''; EXEC (@q); END;
IF ISNULL(IS_SRVROLEMEMBER('sysadmin', @n), 0) = 0
BEGIN
    IF NOT EXISTS (SELECT 1 FROM sys.server_permissions p JOIN sys.server_principals s ON s.principal_id = p.grantee_principal_id
                   WHERE s.name = @n AND p.permission_name = 'VIEW SERVER STATE' AND p.state IN ('G', 'W'))
    BEGIN SET @q = N'GRANT VIEW SERVER STATE TO ' + QUOTENAME(@n); EXEC (@q); SET @v = 1; END;
    IF NOT EXISTS (SELECT 1 FROM sys.server_permissions p JOIN sys.server_principals s ON s.principal_id = p.grantee_principal_id
                   WHERE s.name = @n AND p.permission_name = 'VIEW ANY DEFINITION' AND p.state IN ('G', 'W'))
    BEGIN SET @q = N'GRANT VIEW ANY DEFINITION TO ' + QUOTENAME(@n); EXEC (@q); SET @d = 1; END;
END;
SELECT @c AS created, @v AS vss, @d AS vad;
'@

$QRevoke = @'
SET NOCOUNT ON;
DECLARE @q nvarchar(400), @n sysname = {WHO};
IF @n IS NOT NULL
BEGIN
    IF {VSS} = 1 BEGIN SET @q = N'REVOKE VIEW SERVER STATE FROM ' + QUOTENAME(@n); EXEC (@q); END;
    IF {VAD} = 1 BEGIN SET @q = N'REVOKE VIEW ANY DEFINITION FROM ' + QUOTENAME(@n); EXEC (@q); END;
    IF {CRE} = 1 BEGIN SET @q = N'DROP LOGIN ' + QUOTENAME(@n); EXEC (@q); END;
END;
SELECT 1 AS ok;
'@

$QInfo = @'
SELECT CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(50)) AS wersja,
       CAST(SERVERPROPERTY('ProductLevel') AS nvarchar(50)) AS poziom,
       CAST(SERVERPROPERTY('Edition') AS nvarchar(128)) AS edycja,
       (SELECT cpu_count FROM sys.dm_os_sys_info) AS cpu,
       (SELECT CAST(value_in_use AS int) FROM sys.configurations WHERE name = 'max server memory (MB)') AS max_mem_mb,
       (SELECT CONVERT(varchar(33), sqlserver_start_time, 126) FROM sys.dm_os_sys_info) AS start_lokalny
'@

$QDbs = @'
SELECT name AS db, recovery_model_desc AS model_odtw, compatibility_level AS zgodnosc, state_desc AS stan,
       CONVERT(varchar(33), create_date, 126) AS utworzona_lokalnie
FROM sys.databases
'@

$QBak = @'
SELECT database_name AS db, type AS typ, COUNT(*) AS ile, CONVERT(varchar(33), MAX(backup_finish_date), 126) AS ostatni_lokalnie,
       CAST(AVG(backup_size) / 1048576 AS bigint) AS sr_mb, CAST(AVG(compressed_backup_size) / 1048576 AS bigint) AS sr_skomp_mb
FROM msdb.dbo.backupset
WHERE backup_finish_date > DATEADD(DAY, -30, GETDATE())
GROUP BY database_name, type
'@

$QIo = @'
SELECT DB_NAME(f.database_id) AS db, f.file_id, mf.type_desc AS typ,
       f.num_of_reads, f.num_of_bytes_read, f.io_stall_read_ms,
       f.num_of_writes, f.num_of_bytes_written, f.io_stall_write_ms
FROM sys.dm_io_virtual_file_stats(NULL, NULL) f
JOIN sys.master_files mf ON mf.database_id = f.database_id AND mf.file_id = f.file_id
'@

$QPerf = @'
SELECT RTRIM(counter_name) AS licznik, cntr_value AS wartosc
FROM sys.dm_os_performance_counters
WHERE (object_name LIKE '%:General Statistics%' AND counter_name IN ('User Connections', 'Logins/sec'))
   OR (object_name LIKE '%:SQL Statistics%'     AND counter_name IN ('Batch Requests/sec', 'SQL Compilations/sec'))
   OR (object_name LIKE '%:Buffer Manager%'     AND counter_name IN ('Page life expectancy', 'Page reads/sec', 'Page writes/sec'))
   OR (object_name LIKE '%:Memory Manager%'     AND counter_name IN ('Memory Grants Pending', 'Target Server Memory (KB)', 'Total Server Memory (KB)'))
'@

$QSess = @'
SELECT ISNULL(NULLIF(program_name, ''), '(brak)') AS program, COUNT(*) AS sesje, COUNT(DISTINCT host_name) AS hosty,
       SUM(CASE WHEN status IN ('running', 'runnable') THEN 1 ELSE 0 END) AS aktywne
FROM sys.dm_exec_sessions WHERE is_user_process = 1
GROUP BY program_name
'@

$QWaits = @'
SELECT TOP 20 wait_type, waiting_tasks_count, wait_time_ms, signal_wait_time_ms
FROM sys.dm_os_wait_stats
WHERE wait_time_ms > 0
  AND wait_type NOT LIKE '%SLEEP%' AND wait_type NOT LIKE '%QUEUE%' AND wait_type NOT LIKE 'XE%'
  AND wait_type NOT LIKE 'BROKER%' AND wait_type NOT LIKE 'CLR%' AND wait_type NOT LIKE 'HADR%'
  AND wait_type NOT IN ('WAITFOR', 'DIRTY_PAGE_POLL', 'REQUEST_FOR_DEADLOCK_SEARCH', 'SQLTRACE_BUFFER_FLUSH',
                        'FT_IFTS_SCHEDULER_IDLE_WAIT', 'ONDEMAND_TASK_QUEUE', 'PWAIT_ALL_COMPONENTS_INITIALIZED',
                        'PREEMPTIVE_XE_DISPATCHER', 'QDS_SHUTDOWN_QUEUE', 'SOS_WORK_DISPATCHER')
ORDER BY wait_time_ms DESC
'@

# shortcut: rozmiar = przydział plików, nie zajętość wewnątrz bazy (ta wymaga dostępu do każdej bazy); zajętość przybliża sr_mb z backupów
$QSize = @'
SELECT DB_NAME(database_id) AS db, type_desc AS typ, CAST(SUM(CAST(size AS bigint)) * 8 / 1024 AS bigint) AS mb
FROM sys.master_files GROUP BY database_id, type_desc
'@

$QLog = @'
SET NOCOUNT ON;
CREATE TABLE #l (db sysname, log_mb float, uzycie_pct float, st int);
INSERT #l EXEC ('DBCC SQLPERF(LOGSPACE) WITH NO_INFOMSGS');
SELECT db, log_mb, uzycie_pct FROM #l;
'@

$QHost = @'
SELECT (SELECT cpu_count FROM sys.dm_os_sys_info) AS cpu,
       m.total_physical_memory_kb / 1024 AS ram_mb, m.available_physical_memory_kb / 1024 AS wolne_mb,
       r.cpu_sys, r.cpu_sys_max, r.cpu_sql
FROM sys.dm_os_sys_memory m
CROSS JOIN (SELECT AVG(100 - rec.value('(./Record/SchedulerMonitorEvent/SystemHealth/SystemIdle)[1]', 'int')) AS cpu_sys,
                   MAX(100 - rec.value('(./Record/SchedulerMonitorEvent/SystemHealth/SystemIdle)[1]', 'int')) AS cpu_sys_max,
                   AVG(rec.value('(./Record/SchedulerMonitorEvent/SystemHealth/ProcessUtilization)[1]', 'int')) AS cpu_sql
            FROM (SELECT TOP 5 CONVERT(xml, record) AS rec FROM sys.dm_os_ring_buffers
                  WHERE ring_buffer_type = N'RING_BUFFER_SCHEDULER_MONITOR' AND record LIKE N'%<SystemHealth>%'
                  ORDER BY timestamp DESC) t) r
'@

$QVol = @'
SELECT DISTINCT vs.volume_mount_point AS wolumen, CAST(vs.total_bytes / 1073741824.0 AS decimal(10, 1)) AS rozmiar_gb,
       CAST(vs.available_bytes / 1073741824.0 AS decimal(10, 1)) AS wolne_gb
FROM sys.master_files f CROSS APPLY sys.dm_os_volume_stats(f.database_id, f.file_id) vs
'@

$QBuf = @'
SELECT DB_NAME(database_id) AS db, COUNT_BIG(*) * 8 / 1024 AS mb
FROM sys.dm_os_buffer_descriptors GROUP BY database_id
'@
#endregion

#region Pomocnicze
function Say([string]$Msg, [string]$Color = 'Gray') {
    if ($script:Gui) { $script:Gui.log.AppendText($Msg.Trim() + "`r`n"); [Windows.Forms.Application]::DoEvents(); return }
    Write-Host $Msg -ForegroundColor $Color
}

$InstallSteps = 7
function Set-Step([int]$N, [string]$Text) {
    # Co teraz robi instalacja: w oknie pasek postępu i jedna linia (żeby nikt nie uznał, że program się zawiesił), w konsoli [N/7]
    if (Test-Path $Data) { Add-Log "Instalacja [$N/$InstallSteps] $Text" }
    if (-not $script:Gui) { Write-Host "[$N/$InstallSteps] $Text" -ForegroundColor Cyan; return }
    $c = $script:Gui
    foreach ($ctl in 'lperiod', 'period', 'from', 'to', 'remote', 'server', 'hint') { $c[$ctl].Visible = $false }
    $c.progress.Visible = $c.step.Visible = $true
    $c.progress.Value = [int][math]::Min(100, ($N - 1) * 100 / $InstallSteps)
    $c.step.Text = "Krok $N z ${InstallSteps}: $Text"
    $c.step.Refresh(); [Windows.Forms.Application]::DoEvents()
}

function F($v) {   # liczby z kropką i daty ISO - CSV nie może zależeć od ustawień regionalnych serwera
    if ($null -eq $v -or $v -is [DBNull]) { return '' }
    if ($v -is [datetime]) { return $v.ToString('o') }
    if ($v -is [double] -or $v -is [single] -or $v -is [decimal]) { return ([double]$v).ToString('0.###', $Inv) }
    [string]$v
}

function ConvertTo-Utc($v) {
    if ($v -is [datetime]) { return $v.ToUniversalTime() }
    [datetime]::Parse([string]$v, $Inv, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
}

function ConvertFrom-LocalText([string]$s) {
    [datetime]::ParseExact($s.Trim(), [string[]]@('yyyy-MM-dd HH:mm', 'yyyy-MM-dd'), $Inv,
        [Globalization.DateTimeStyles]::AssumeLocal).ToUniversalTime()
}

function Get-HostId {
    $h = [Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($env:COMPUTERNAME.ToUpper()))
    (-join ($h | ForEach-Object { $_.ToString('x2') })).Substring(0, 12)
}

function Invoke-Native([string]$Exe) {
    $ErrorActionPreference = 'Continue'   # stderr programu nie może przerwać skryptu
    $t = & $Exe @args 2>&1 | Out-String
    [pscustomobject]@{ Code = $LASTEXITCODE; Text = $t.Trim() }
}

function Assert-Admin {
    $p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Uruchom PowerShell jako Administrator.' }
}

function Set-RootAcl {
    # Folder programu tylko dla Administratorów i SYSTEM (skrypt działa jako SYSTEM - zwykły użytkownik nie może go podmienić).
    # Uprawnienia ustawiamy na folderze, a zawartość je dziedziczy (/reset). W 1.4 było /inheritance:r ... /T: pliki
    # z poprzedniego pomiaru (mapa_baz.csv, log.txt, WYNIK) dostawały pustą listę uprawnień i nawet administrator
    # widział 'Odmowa dostępu'. /reset naprawia też takie pliki - właściciel (Administratorzy) zawsze może zmienić uprawnienia.
    $r = Invoke-Native icacls.exe $Root /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /Q
    if ($r.Code -eq 0 -and (Get-ChildItem $Root -Force | Select-Object -First 1)) { $r = Invoke-Native icacls.exe (Join-Path $Root '*') /reset /T /Q }
    if ($r.Code -ne 0) { throw "icacls: $($r.Text)" }
}

function Read-State { if (Test-Path $StateFile) { Get-Content $StateFile -Raw -Encoding UTF8 | ConvertFrom-Json } }
function Save-State($St) { $St | ConvertTo-Json -Depth 5 | Set-Content $StateFile -Encoding UTF8 }

function Add-Rows([string]$File, $Rows) {
    if (@($Rows).Count) { $Rows | Export-Csv -Path (Join-Path $Data $File) -Append -NoTypeInformation -Encoding UTF8 }
}

function Add-Log([string]$Msg) {
    # dziennik nie może przerwać programu: w oknie błąd zapisu w obsłudze błędu kończył się oknem wyjątku .NET
    try {
        if (Test-Path $Data) {
            Add-Content -Path (Join-Path $Data 'log.txt') -Value ('{0} {1}' -f [datetime]::UtcNow.ToString('o'), (Protect-Text $Msg)) -Encoding UTF8
        }
    } catch { }
}
#endregion

#region Pseudonimizacja - prawdziwe nazwy zostają tylko w mapa_baz.csv na serwerze klienta
function Get-Map {
    if ($null -eq $script:MapRows) {   # pamięć dopiero po udanym odczycie - inaczej pusta mapa nadpisałaby plik i numeracja DB_xx zaczęłaby się od nowa
        $rows = New-Object Collections.ArrayList
        if (Test-Path $MapFile) { foreach ($r in Import-Csv $MapFile -Encoding UTF8) { [void]$rows.Add($r) } }
        $script:MapRows = $rows
    }
    , $script:MapRows
}

function Get-Pseudonym([string]$Kind, [string]$Real) {
    if ([string]::IsNullOrEmpty($Real)) { return '(zasoby)' }
    if ($Kind -eq 'Baza' -and $SystemDbs -contains $Real) { return $Real.ToLower() }
    $map = Get-Map
    $hit = $map | Where-Object { $_.Typ -eq $Kind -and $_.Nazwa -eq $Real } | Select-Object -First 1
    if ($hit) { return $hit.Alias }
    $prefix = @{ Baza = 'DB'; Instancja = 'SQL'; Host = 'SQLHOST' }[$Kind]
    $row = [pscustomobject]@{ Typ = $Kind; Alias = ('{0}_{1:D2}' -f $prefix, (@($map | Where-Object { $_.Typ -eq $Kind }).Count + 1)); Nazwa = $Real }
    [void]$map.Add($row)
    $map | Export-Csv $MapFile -NoTypeInformation -Encoding UTF8
    $row.Alias
}

function Protect-Text([string]$Text) {
    $map = Get-Map
    foreach ($r in ($map | Sort-Object { $_.Nazwa.Length } -Descending)) {
        if ($r.Nazwa.Length -ge 3) { $Text = $Text -replace [regex]::Escape($r.Nazwa), $r.Alias }
    }
    $Text
}
#endregion

#region Liczniki wydajności (logman, co 15 s)
function Get-PerflibNames([string]$Lang) {
    (Get-ItemProperty -Path "Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Perflib\$Lang" -Name Counter).Counter
}

function Convert-CounterPath([string]$Path, [hashtable]$EnIdx, [hashtable]$LocName) {
    # polski Windows nie przyjmie angielskich nazw liczników - tłumaczymy przez indeksy Perflib
    if ($Path -notmatch '^\\([^\\(]+)(\([^)]*\))?\\(.+)$') { return $Path }
    $tr = { param($n) $i = $EnIdx[$n]; if ($i -and $LocName[$i]) { $LocName[$i] } else { $n } }
    '\' + (& $tr $Matches[1]) + $Matches[2] + '\' + (& $tr $Matches[3])
}

function Get-LocalCounters {
    $enIdx = @{}; $loc = @{}
    try {
        $en = Get-PerflibNames '009'
        for ($i = 0; $i -lt $en.Count - 1; $i += 2) { if (-not $enIdx.ContainsKey($en[$i + 1])) { $enIdx[$en[$i + 1]] = $en[$i] } }
        $lc = Get-PerflibNames 'CurrentLanguage'
        for ($i = 0; $i -lt $lc.Count - 1; $i += 2) { $loc[$lc[$i]] = $lc[$i + 1] }
    } catch { Add-Log "Brak tabel Perflib, zostają nazwy angielskie: $($_.Exception.Message)" }
    foreach ($p in ($Counters + $OptionalCounters)) {
        [pscustomobject]@{ En = $p; Local = (Convert-CounterPath $p $enIdx $loc); Optional = ($OptionalCounters -contains $p) }
    }
}

function New-Collector {
    $all = @(Get-LocalCounters)
    $all | Select-Object En, Local | Export-Csv (Join-Path $Data 'counters_map.csv') -NoTypeInformation -Encoding UTF8
    $cf = Join-Path $Root 'counters.txt'
    foreach ($set in @($all), @($all | Where-Object { -not $_.Optional })) {
        $set | ForEach-Object Local | Set-Content $cf -Encoding Unicode
        Invoke-Native logman.exe delete $Name | Out-Null
        $r = Invoke-Native logman.exe create counter $Name -cf $cf -si 00:00:15 -f csv -v nnnnnn -o (Join-Path $Data 'perf')
        if ($r.Code -eq 0) { return }
        Add-Log "logman create: $($r.Text)"
    }
    throw "Nie udało się utworzyć zestawu liczników: $($r.Text)"
}

function Get-CollectorStatus {   # 0 zatrzymany, 1 działa, -1 brak (COM - niezależne od języka systemu)
    try { $s = New-Object -ComObject Pla.DataCollectorSet; $s.Query($Name, $null); [int]$s.Status } catch { -1 }
}
#endregion

#region SQL
function Get-SqlInstances {
    $keys = 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Microsoft SQL Server\Instance Names\SQL'
    @($keys | Where-Object { Test-Path $_ } | ForEach-Object { (Get-Item $_).GetValueNames() }) | Sort-Object -Unique
}

function Get-SqlServerName($I) { if ($I.Server) { $I.Server } elseif ($I.Name -eq 'MSSQLSERVER') { '.' } else { '.\' + $I.Name } }

function Protect-Secret([string]$Plain) {
    Add-Type -AssemblyName System.Security
    [Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes($Plain), $null, 'LocalMachine'))
}

function Get-TickCredential($I) {   # zadanie (SYSTEM) loguje się loginem SQL tylko do zdalnych serwerów w grupie roboczej
    if (-not $I.Pwd) { return $null }
    Add-Type -AssemblyName System.Security
    $plain = [Text.Encoding]::UTF8.GetString([Security.Cryptography.ProtectedData]::Unprotect([Convert]::FromBase64String($I.Pwd), $null, 'LocalMachine'))
    $sec = New-Object Security.SecureString; foreach ($ch in $plain.ToCharArray()) { $sec.AppendChar($ch) }; $sec.MakeReadOnly()
    New-Object Data.SqlClient.SqlCredential($I.Login, $sec)
}

function Invoke-Sql([string]$Server, [string]$Query, $Credential) {
    $cs = "Server=$Server;Database=master;Connect Timeout=10;Application Name=BestAudit"
    $cn = if ($Credential) { New-Object Data.SqlClient.SqlConnection($cs, $Credential) }
          else { New-Object Data.SqlClient.SqlConnection("$cs;Integrated Security=SSPI") }
    try {
        $cn.Open()
        $cmd = $cn.CreateCommand(); $cmd.CommandText = $Query; $cmd.CommandTimeout = 60
        $t = New-Object Data.DataTable; $t.Load($cmd.ExecuteReader())
        foreach ($r in $t.Rows) {
            $o = [ordered]@{}
            foreach ($c in $t.Columns) { $o[$c.ColumnName] = F $r[$c] }
            [pscustomobject]$o
        }
    } finally { $cn.Dispose() }
}

function Invoke-SqlAdmin([string]$Instance, [string]$Query) {
    # najpierw konto Windows, potem login SQL; hasło żyje tylko w pamięci tego procesu ($Instance = adres serwera)
    try { return Invoke-Sql $Instance $Query $script:SqlCred }
    catch {
        if ($script:SqlCred -or ($Yes -and -not $SqlUser)) { throw }
        Say ('  {0}: logowanie kontem Windows nieudane ({1})' -f $Instance, $_.Exception.Message) Yellow
        if ($script:Gui) {
            $d = Show-SqlLoginDialog $Instance
            if (-not $d) { throw 'pominięto na życzenie' }
            $u = $d.User; $pw = $d.Pass
        } else {
            $u = if ($SqlUser) { $SqlUser } else { Read-Host '  Login SQL z rolą sysadmin (np. sa), Enter = pomiń tę instancję' }
            if (-not $u) { throw 'pominięto na życzenie' }
            $pw = Read-Host "  Hasło dla $u" -AsSecureString; $pw.MakeReadOnly()
        }
        $script:SqlCred = New-Object Data.SqlClient.SqlCredential($u, $pw)
        Invoke-Sql $Instance $Query $script:SqlCred
    }
}

function New-GrantQuery($I, [string]$Name, [string]$Create, [string]$Secret) {
    $who = if ($I.Remote) { "(SELECT name FROM sys.server_principals WHERE name = N'{0}')" -f $Name.Replace("'", "''") } else { $WhoSystem }
    $QGrant.Replace('{WHO}', $who).Replace('{NAME}', $Name.Replace("'", "''")).Replace('{CREATE}', $Create).Replace('{PWD}', $Secret)
}

function Get-RemoteLogin {
    # domena: SYSTEM łączy się zdalnie jako konto komputera (bez hasła); grupa robocza: osobny login SQL z losowym hasłem
    $cs = Get-CimInstance Win32_ComputerSystem
    if ($cs.PartOfDomain) {
        $nb = (Get-CimInstance Win32_NTDomain | Where-Object { $_.DnsForestName } | Select-Object -First 1).DomainName
        return [pscustomobject]@{ Name = ('{0}\{1}$' -f $nb, $env:COMPUTERNAME); Create = 'FROM WINDOWS'; Pwd = '' }
    }
    $b = New-Object byte[] 24; (New-Object Security.Cryptography.RNGCryptoServiceProvider).GetBytes($b)
    $pass = ([Convert]::ToBase64String($b) -replace '[+/=]', '') + 'Aa1'
    [pscustomobject]@{ Name = 'bestaudit'; Create = ("WITH PASSWORD = N''{0}'', CHECK_POLICY = OFF" -f $pass); Pwd = $pass }
}

function Initialize-Sql($OldState) {
    $script:SqlInst = @(); $script:SqlInv = @()
    $sysName = (New-Object Security.Principal.SecurityIdentifier 'S-1-5-18').Translate([Security.Principal.NTAccount]).Value
    $smallRam = (Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory -le 64GB
    $list = @(Get-SqlInstances | ForEach-Object { [pscustomobject]@{ Name = $_; Server = ''; Remote = $false } }) +
            @($SqlServer | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ Name = $_.Trim(); Server = $_.Trim(); Remote = $true } })
    $remoteLogin = $null
    foreach ($e in $list) {
        if ($e.Remote) { [void](Get-Pseudonym 'Host' ($e.Name -split '[\\,]')[0]) }   # nazwa serwera nie może wyciec w komunikatach błędów
        $i = [pscustomobject]@{ Name = $e.Name; Server = $e.Server; Remote = $e.Remote; Alias = (Get-Pseudonym 'Instancja' $e.Name)
            Login = ''; Pwd = ''; Ok = $false; Created = 0; Vss = 0; Vad = 0; BufferOk = ($smallRam -and -not $e.Remote) }
        $srv = Get-SqlServerName $i
        if ($script:Gui) { $script:Gui.step.Text = "Krok 2 z ${InstallSteps}: SQL Server $($i.Alias)$(if ($e.Remote) { ' (zdalny)' }) – uprawnienia i lista baz"; [Windows.Forms.Application]::DoEvents() }
        try {
            if ($e.Remote) {
                if (-not $remoteLogin) { $remoteLogin = Get-RemoteLogin }
                if ($remoteLogin.Pwd -and [int](@(Invoke-SqlAdmin $srv "SELECT CAST(SERVERPROPERTY('IsIntegratedSecurityOnly') AS int) AS w")[0].w)) {
                    throw 'serwer przyjmuje tylko logowanie Windows, a ten komputer nie jest w domenie - uruchom BestAudit także na serwerze SQL'
                }
                $i.Login = $remoteLogin.Name
                $g = @(Invoke-SqlAdmin $srv (New-GrantQuery $i $remoteLogin.Name $remoteLogin.Create $remoteLogin.Pwd))[0]
                if ($remoteLogin.Pwd) { $i.Pwd = Protect-Secret $remoteLogin.Pwd }
            } else {
                $g = @(Invoke-SqlAdmin $srv (New-GrantQuery $i $sysName 'FROM WINDOWS' ''))[0]
            }
            $i.Created = [int]$g.created; $i.Vss = [int]$g.vss; $i.Vad = [int]$g.vad
            $info = @(Invoke-SqlAdmin $srv $QInfo)[0]
            $dbs = @(Invoke-SqlAdmin $srv $QDbs | ForEach-Object { $_.db = Get-Pseudonym 'Baza' $_.db; $_ })
            $bak = @(Invoke-SqlAdmin $srv $QBak | ForEach-Object { $_.db = Get-Pseudonym 'Baza' $_.db; $_ })
            $hostInfo = $(try { @(Invoke-SqlAdmin $srv $QHost)[0] } catch { $null })
            $vol = @($(try { Invoke-SqlAdmin $srv $QVol } catch { }))
            if ($info.edycja -match 'Express') { $i.BufferOk = $true }   # bufor Express jest mały z definicji
            $i.Ok = $true
            $script:SqlInv += [ordered]@{ instancja = $i.Alias; zdalna = $e.Remote; info = $info; bazy = $dbs; backup_30d = $bak
                host = [ordered]@{ cpu = $(if ($hostInfo) { $hostInfo.cpu }); ram_mb = $(if ($hostInfo) { $hostInfo.ram_mb }); wolumeny = $vol } }
            Say ('  {0} -> {1}{2}: {3}, baz: {4}' -f $e.Name, $i.Alias, $(if ($e.Remote) { ' (zdalny)' } else { '' }), $info.edycja, $dbs.Count) Green
        } catch { Say ('  {0}: pominięto ({1})' -f $e.Name, $_.Exception.Message) Yellow }
        # uprawnienia nadane w poprzednim, nieodinstalowanym pomiarze też trzeba kiedyś cofnąć
        $old = @($OldState.Instances) | Where-Object { $_.Name -eq $e.Name } | Select-Object -First 1
        if ($old) { $i.Created = [int]($i.Created -or $old.Created); $i.Vss = [int]($i.Vss -or $old.Vss); $i.Vad = [int]($i.Vad -or $old.Vad) }
        $script:SqlInst += $i
    }
}

function Add-SqlRows([string]$File, $Rows, [string]$Ts, [string]$Inst) {
    $out = foreach ($r in $Rows) {
        if ($r.PSObject.Properties['db']) { $r.db = Get-Pseudonym 'Baza' $r.db }
        if ($r.PSObject.Properties['program']) { $r.program = Protect-Text $r.program }
        $r | Select-Object @{ n = 'ts_utc'; e = { $Ts } }, @{ n = 'instancja'; e = { $Inst } }, *
    }
    Add-Rows $File $out
}
#endregion

#region Próbki zbierane co 5 minut (zadanie harmonogramu, konto SYSTEM)
function Measure-Sql($St) {
    $ts = [datetime]::UtcNow.ToString('o')
    foreach ($i in @($St.Instances | Where-Object { $_.Ok })) {
        $sec = [ordered]@{ 'sql_io.csv' = $QIo; 'sql_perf.csv' = $QPerf; 'sql_sessions.csv' = $QSess; 'sql_waits.csv' = $QWaits; 'sql_host.csv' = $QHost }
        if ($St.Ticks % 12 -eq 0) { $sec['sql_dbsize.csv'] = $QSize; $sec['sql_logspace.csv'] = $QLog }   # co godzinę
        if ($St.Ticks % 6 -eq 0 -and $i.BufferOk) { $sec['sql_buffer.csv'] = $QBuf }                         # co 30 min
        $srv = Get-SqlServerName $i; $cred = Get-TickCredential $i
        foreach ($f in $sec.Keys) {
            try { Add-SqlRows $f (Invoke-Sql $srv $sec[$f] $cred) $ts $i.Alias }
            catch { Add-Log ('BŁĄD {0} {1}: {2}' -f $i.Alias, $f, $_.Exception.Message) }
        }
    }
}

function Measure-Processes($St) {
    $prevFile = Join-Path $Root 'proc_prev.json'
    $prev = @{}
    if (Test-Path $prevFile) { (Get-Content $prevFile -Raw | ConvertFrom-Json).PSObject.Properties | ForEach-Object { $prev[$_.Name] = [double]$_.Value } }
    $now = [datetime]::UtcNow; $cur = @{}; $agg = @{}; $sessions = @{}
    foreach ($p in Get-Process) {
        if ($p.Id -eq 0) { continue }   # Idle = czas bezczynności
        try { $cpu = $p.TotalProcessorTime.TotalSeconds; $key = '{0}_{1}' -f $p.Id, $p.StartTime.Ticks } catch { continue }
        $cur[$key] = $cpu
        $d = if ($prev.ContainsKey($key)) { $cpu - $prev[$key] } else { $cpu }   # nowy proces: cały jego czas przypada na ten interwał
        $typ = if ($p.SessionId -eq 0) { 'usl' } else { 'uzt' }
        $k = $p.ProcessName + '|' + $typ
        if (-not $agg[$k]) { $agg[$k] = [pscustomobject]@{ nazwa = $p.ProcessName; typ = $typ; n = 0; cpu_s = 0.0; ram_mb = 0.0 } }
        $a = $agg[$k]; $a.n += 1; $a.cpu_s += $d; $a.ram_mb += $p.PrivateMemorySize64 / 1MB
        # shortcut: sesja konsoli bez zalogowanego użytkownika też się liczy; wystarczy do kosztu sesji RDS na naszych VM
        if ($p.SessionId -gt 0) { $sessions[$p.SessionId] = 1 }
    }
    $cur | ConvertTo-Json -Compress | Set-Content $prevFile
    if (-not $St.LastTickUtc -or $prev.Count -eq 0) { return }   # pierwsza próbka to tylko punkt odniesienia

    $dt = ($now - (ConvertTo-Utc $St.LastTickUtc)).TotalSeconds
    $ts = $now.ToString('o')
    $all = @($agg.Values)
    $sel = @{}
    foreach ($a in (@($all | Sort-Object cpu_s -Descending | Select-Object -First 25) + @($all | Sort-Object ram_mb -Descending | Select-Object -First 25))) {
        $sel[$a.nazwa + '|' + $a.typ] = $a
    }
    $u = @($all | Where-Object { $_.typ -eq 'uzt' })
    $rows = @(foreach ($a in $sel.Values) {
        [pscustomobject]@{ ts_utc = $ts; dt_s = (F $dt); nazwa = $a.nazwa; typ = $a.typ; n = $a.n; cpu_s = (F $a.cpu_s); ram_mb = (F $a.ram_mb) }
    })
    $rows += [pscustomobject]@{ ts_utc = $ts; dt_s = (F $dt); nazwa = '__SESJE_UZYTKOWNIKOW__'; typ = 'uzt'; n = $sessions.Count
        cpu_s = (F ($u | Measure-Object cpu_s -Sum).Sum); ram_mb = (F ($u | Measure-Object ram_mb -Sum).Sum) }
    Add-Rows 'proc.csv' $rows
}

function Measure-Latency($St) {
    foreach ($t in @($St.LatencyTarget -split ',' | Where-Object { $_.Trim() })) {
        $h, $port = $t.Trim().Split(':')
        $ms = @(); $fail = 0
        for ($i = 0; $i -lt 3; $i++) {
            $c = New-Object Net.Sockets.TcpClient
            try {
                $sw = [Diagnostics.Stopwatch]::StartNew()
                $ar = $c.BeginConnect($h, [int]$port, $null, $null)
                if ($ar.AsyncWaitHandle.WaitOne(3000) -and $c.Connected) { $ms += $sw.Elapsed.TotalMilliseconds } else { $fail++ }
            } catch { $fail++ } finally { $c.Close() }
        }
        $m = $ms | Measure-Object -Minimum -Average
        Add-Rows 'latency.csv' ([pscustomobject]@{ ts_utc = [datetime]::UtcNow.ToString('o'); cel = $t.Trim(); ok = $ms.Count; bledy = $fail; min_ms = (F $m.Minimum); sr_ms = (F $m.Average) })
    }
}

function Invoke-Tick {
    $st = Read-State
    if (-not $st -or $st.Finalized) { return }
    $now = [datetime]::UtcNow
    if ($now -lt (ConvertTo-Utc $st.StartUtc)) { return }
    if ($now -ge (ConvertTo-Utc $st.EndUtc)) { [void](Complete-Audit $st); return }
    if ((Get-CollectorStatus) -ne 1) {   # pierwsza próbka albo po restarcie serwera
        $r = Invoke-Native logman.exe start $Name
        Add-Log ('Start liczników: kod {0} {1}' -f $r.Code, $r.Text)
    }
    foreach ($step in 'Measure-Processes', 'Measure-Latency', 'Measure-Sql') {
        try { & $step $st } catch { Add-Log ('BŁĄD {0}: {1}' -f $step, $_.Exception.Message) }
    }
    $st.Ticks += 1; $st.LastTickUtc = $now.ToString('o'); Save-State $st
}
#endregion

#region Inwentaryzacja, manifest, pakowanie
function Get-Volumes {
    @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object {
        [ordered]@{ litera = $_.DeviceID; fs = $_.FileSystem; rozmiar_gb = [math]::Round($_.Size / 1GB, 1); wolne_gb = [math]::Round($_.FreeSpace / 1GB, 1) }
    })
}

function Get-InstalledSoftware {
    $keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    Get-ItemProperty $keys -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -and $_.SystemComponent -ne 1 -and $_.DisplayName -notmatch '^(Security )?Update for|^Hotfix' } |
        ForEach-Object { '{0} | {1} | {2}' -f $_.DisplayName.Trim(), $_.DisplayVersion, $_.Publisher } |
        Sort-Object -Unique
}

function Get-Inventory($SqlInv, $Software = @(Get-InstalledSoftware)) {
    $os = Get-CimInstance Win32_OperatingSystem
    $cs = Get-CimInstance Win32_ComputerSystem
    [ordered]@{
        wersja_skryptu = $Version
        host_id        = Get-HostId
        zebrano_utc    = [datetime]::UtcNow.ToString('o')
        system         = [ordered]@{ nazwa = $os.Caption; wersja = $os.Version; jezyk = $os.OSLanguage; uptime_h = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalHours, 1) }
        maszyna        = [ordered]@{ producent = $cs.Manufacturer; model = $cs.Model; hypervisor = $cs.HypervisorPresent; rola_domeny = $cs.DomainRole; ram_gb = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1) }
        cpu            = @(Get-CimInstance Win32_Processor | ForEach-Object { [ordered]@{ model = $_.Name.Trim(); rdzenie = $_.NumberOfCores; watki = $_.NumberOfLogicalProcessors; mhz = $_.MaxClockSpeed } })
        wolumeny       = @(Get-Volumes)
        dyski          = @($(try { Get-PhysicalDisk | ForEach-Object { [ordered]@{ model = $_.FriendlyName; typ = [string]$_.MediaType; magistrala = [string]$_.BusType; rozmiar_gb = [math]::Round($_.Size / 1GB) } } } catch { }))
        role           = @($(try { Get-WindowsFeature | Where-Object { $_.Installed -and $_.FeatureType -ne 'Feature' } | ForEach-Object Name } catch { }))
        karty_sieciowe = @($(try { Get-NetAdapter | ForEach-Object { [ordered]@{ opis = $_.InterfaceDescription; stan = [string]$_.Status; mbps = [math]::Round($_.Speed / 1e6) } } } catch { }))
        udzialy_smb    = $(try { @(Get-SmbShare | Where-Object { -not $_.Special }).Count } catch { $null })   # shortcut: bez rozmiarów folderów (skanowanie TB plików); zajętość dysków jest w wolumeny
        oprogramowanie = @($Software)
        sql            = @($SqlInv)
    }
}

function Write-Manifest($St) {
    $tz = [TimeZoneInfo]::Local
    [ordered]@{
        wersja_skryptu       = $Version
        host_id              = Get-HostId
        start_utc            = $St.StartUtc
        koniec_utc           = $St.EndUtc
        zakonczono_utc       = $(if ($St.Finalized) { [datetime]::UtcNow.ToString('o') } else { '' })
        strefa               = $tz.Id
        offset_min_teraz     = $tz.GetUtcOffset([datetime]::UtcNow).TotalMinutes
        zmiana_czasu         = $tz.SupportsDaylightSavingTime
        interwal_licznikow_s = 15
        interwal_probek_s    = 300
        cel_opoznienia       = $St.LatencyTarget
        probki               = $St.Ticks
        instancje_sql        = @($St.Instances | Where-Object { $_.Ok } | ForEach-Object { [ordered]@{ alias = $_.Alias; zdalna = [bool]$_.Remote } })
        wolumeny_teraz       = @(Get-Volumes)
    } | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $Data 'manifest.json') -Encoding UTF8
}

function Protect-PerfFile([string]$Path, [string]$HostName, [Text.Encoding]$Encoding = [Text.Encoding]::Default) {
    # logman zapisuje CSV w kodowaniu ANSI i z nazwą komputera w każdym nagłówku: UTF-8 i \\SERWER\ zamiast nazwy
    $t = [IO.File]::ReadAllText($Path, $Encoding)
    $t = [regex]::Replace($t, '\\\\' + [regex]::Escape($HostName) + '\\', '\\SERWER\', 'IgnoreCase')
    [IO.File]::WriteAllText($Path, $t, (New-Object Text.UTF8Encoding $true))
}

function Complete-Audit($St) {
    Invoke-Native logman.exe stop $Name | Out-Null
    Start-Sleep -Seconds 3   # logman zwalnia plik CSV z opóźnieniem
    Invoke-Native logman.exe delete $Name | Out-Null
    $St.Finalized = $true
    Write-Manifest $St
    Add-Log ('Koniec pomiaru, próbek: {0}' -f $St.Ticks)
    foreach ($f in Get-ChildItem $Data -Filter 'perf_*.csv') {
        try { Protect-PerfFile $f.FullName $env:COMPUTERNAME } catch { Add-Log ('BŁĄD Protect-PerfFile {0}: {1}' -f $f.Name, $_.Exception.Message) }
    }
    Add-Type -AssemblyName System.IO.Compression.FileSystem   # .NET 4.5 jest w 2012 R2; Compress-Archive dopiero od PS 5
    $zip = Join-Path $Out ('BestAudit_{0}_{1}.zip' -f (Get-HostId), (Get-Date).ToString('yyyyMMdd_HHmm'))
    [IO.Compression.ZipFile]::CreateFromDirectory($Data, $zip)
    (Get-FileHash $zip -Algorithm SHA256).Hash | Set-Content "$zip.sha256"
    $St.Zip = $zip; Save-State $St
    try { Unregister-ScheduledTask -TaskName $Name -Confirm:$false } catch { }
    $zip
}
#endregion

#region Akcje
function Register-Tick([datetime]$StartUtc, [datetime]$EndUtc) {
    $self = Join-Path $Root 'BestAudit.ps1'
    $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -Action Tick' -f $self)
    $trg = @(
        New-ScheduledTaskTrigger -Once -At $StartUtc.ToLocalTime() -RepetitionInterval (New-TimeSpan -Minutes 5) -RepetitionDuration (($EndUtc - $StartUtc) + (New-TimeSpan -Hours 2))
        New-ScheduledTaskTrigger -AtStartup   # po restarcie: wznowienie liczników albo spakowanie, gdy okres minął
    )
    $pri = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $set = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 4) -MultipleInstances IgnoreNew -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName $Name -Action $act -Trigger $trg -Principal $pri -Settings $set -Force `
        -Description 'BestAudit (Best-IT): pomiar obciążenia serwera. Usuwa się sam po zakończeniu pomiaru.' | Out-Null
}

function Install-Audit {
    Assert-Admin
    $old = Read-State
    if ($old -and -not $old.Finalized) { throw 'Pomiar już trwa. Użyj -Action Status, Stop albo Uninstall.' }
    $startUtc = if ($Start) { ConvertFrom-LocalText $Start } else { [datetime]::UtcNow }
    $endUtc   = if ($End) { ConvertFrom-LocalText $End } else { $startUtc.AddDays($Days) }
    if ($endUtc -lt $startUtc.AddHours(1)) { throw 'Koniec pomiaru musi być co najmniej godzinę po początku.' }
    if ($endUtc -le [datetime]::UtcNow) { throw 'Koniec pomiaru jest w przeszłości.' }
    if ((Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$env:SystemDrive'").FreeSpace -lt 2GB) { throw "Za mało miejsca na $env:SystemDrive (potrzeba 2 GB)." }

    Set-Step 1 "Folder programu $Root (dostęp: Administratorzy i SYSTEM)"
    New-Item -ItemType Directory -Force -Path $Data, $Out | Out-Null
    Set-RootAcl
    Remove-Item (Join-Path $Data '*'), (Join-Path $Root 'proc_prev.json') -Recurse -Force -ErrorAction SilentlyContinue
    $self = Join-Path $Root 'BestAudit.ps1'
    if ($PSCommandPath -ne $self) { Copy-Item $PSCommandPath $self -Force; Unblock-File $self }
    Copy-Launcher

    Set-Step 2 'Szukanie baz danych SQL Server i nadawanie prawa odczytu statystyk'
    $script:SqlInst = @(); $script:SqlInv = @()
    if ($NoSql) { Say '  pominięto (-NoSql)' } else { Initialize-Sql $old; if (-not $script:SqlInst.Count) { Say '  nie znaleziono instancji SQL Server' } }
    $st = [pscustomobject]@{
        Version = $Version; StartUtc = $startUtc.ToString('o'); EndUtc = $endUtc.ToString('o'); LatencyTarget = $LatencyTarget
        Ticks = 0; LastTickUtc = ''; Finalized = $false; Zip = ''; Instances = @($script:SqlInst); Desktop = $Desktop
    }
    Save-State $st   # od tej chwili Uninstall wie, co cofnąć

    Set-Step 3 'Spis sprzętu, systemu i dysków'
    $soft = @(Get-InstalledSoftware)
    Set-Step 4 'Lista zainstalowanych programów i zapis spisu'
    Get-Inventory $script:SqlInv $soft | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $Data 'inventory.json') -Encoding UTF8
    Write-Manifest $st

    Set-Step 5 'Uruchamianie liczników wydajności Windows (co 15 s)'
    New-Collector

    Set-Step 6 "Zadanie '$Name' w Harmonogramie zadań (konto SYSTEM, co 5 min)"
    Register-Tick $startUtc $endUtc
    Start-ScheduledTask -TaskName $Name
    Set-Step 7 'Skrót „BestAudit” na pulpicie'
    try { New-DesktopShortcut } catch { Add-Log ('Skrót na pulpicie: ' + $_.Exception.Message) }
    Add-Log ('Instalacja: {0} -> {1}' -f $st.StartUtc, $st.EndUtc)

    Say ("`nPOMIAR DZIAŁA w tle: {0:yyyy-MM-dd HH:mm} -> {1:yyyy-MM-dd HH:mm} (czas serwera)." -f $startUtc.ToLocalTime(), $endUtc.ToLocalTime()) Green
    Say 'Nic nie musisz robić. Możesz zamknąć okno, wylogować się i restartować serwer - pomiar trwa dalej.' Green
    Say "Po zakończeniu: skrót 'BestAudit' na pulpicie -> 'Wyślij wynik do Best-IT'. Stan w konsoli: -Action Status." Green
}

function Show-Status {
    $st = Read-State
    if (-not $st) { Say 'Pomiar nie jest zainstalowany.'; return }
    $fmt = { param($u) (ConvertTo-Utc $u).ToLocalTime().ToString('yyyy-MM-dd HH:mm') }
    Say ('Okres pomiaru : {0} -> {1}' -f (& $fmt $st.StartUtc), (& $fmt $st.EndUtc))
    if ($st.Finalized) {
        Say 'Stan          : ZAKOŃCZONY' Green
        Say "Wynik         : $($st.Zip)" Green
        Say 'Prześlij plik ZIP do Best-IT, a potem wybierz Odinstaluj.'
        return
    }
    $c = switch (Get-CollectorStatus) { 1 { 'działają' } 0 { 'zatrzymane (wystartują przy najbliższej próbce)' } default { 'BRAK' } }
    Say "Liczniki      : $c"
    Say "Zadanie       : $((Get-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue).State)"
    Say ('Próbki 5-min  : {0} (ostatnia: {1})' -f $st.Ticks, $(if ($st.LastTickUtc) { & $fmt $st.LastTickUtc } else { 'jeszcze nie było' }))
    Say ('SQL           : {0}' -f $(if (@($st.Instances).Count) { (@($st.Instances) | ForEach-Object { '{0}{1} {2}' -f $_.Alias, $(if ($_.Remote) { ' (zdalny)' } else { '' }), $(if ($_.Ok) { 'OK' } else { 'pominięta' }) }) -join ', ' } else { 'brak' }))
    Say ('Dane          : {0:N1} MB' -f ((Get-ChildItem $Data -Recurse -File | Measure-Object Length -Sum).Sum / 1MB))
    $err = @(Select-String -Path (Join-Path $Data 'log.txt') -Pattern 'BŁĄD' -ErrorAction SilentlyContinue).Count
    Say "Błędy w logu  : $err" $(if ($err) { 'Yellow' } else { 'Gray' })
}

function Stop-Audit {
    Assert-Admin
    $st = Read-State
    if (-not $st -or $st.Finalized) { Say 'Brak trwającego pomiaru.'; return }
    Say "Wyniki: $(Complete-Audit $st)" Green
}

function Uninstall-Audit {
    Assert-Admin
    $st = Read-State
    if ($st -and -not $st.Finalized) { Say 'Pomiar trwa - kończę i pakuję zebrane dane...' Yellow; [void](Complete-Audit $st) }
    foreach ($i in @($st.Instances | Where-Object { $_.Created -or $_.Vss -or $_.Vad })) {
        $who = if ($i.Remote) { "(SELECT name FROM sys.server_principals WHERE name = N'{0}')" -f $i.Login.Replace("'", "''") } else { $WhoSystem }
        $login = if ($i.Remote) { $i.Login } else { 'NT AUTHORITY\SYSTEM' }
        $q = $QRevoke.Replace('{WHO}', $who).Replace('{VSS}', [string][int]$i.Vss).Replace('{VAD}', [string][int]$i.Vad).Replace('{CRE}', [string][int]$i.Created)
        try { [void](Invoke-SqlAdmin (Get-SqlServerName $i) $q); Say "  $($i.Name): uprawnienia SQL cofnięte" Green }
        catch { Say "  $($i.Name): nie udało się cofnąć uprawnień ($($_.Exception.Message)). Ręcznie: REVOKE VIEW SERVER STATE / VIEW ANY DEFINITION FROM [$login]$(if ($i.Created) { ' oraz DROP LOGIN' })" Yellow }
    }
    try { Unregister-ScheduledTask -TaskName $Name -Confirm:$false -ErrorAction Stop } catch { }
    Invoke-Native logman.exe delete $Name | Out-Null
    foreach ($d in @($st.Desktop, $Desktop, [Environment]::GetFolderPath('CommonDesktopDirectory')) | Where-Object { $_ }) {   # pulpit z instalacji, bieżący, wspólny (wersja 1.3)
        Remove-Item (Join-Path $d $Shortcut), (Join-Path $d 'BestAudit – pomiar Best-IT.lnk') -Force -ErrorAction SilentlyContinue
    }
    Remove-Item $Data, $StateFile, (Join-Path $Root 'BestAudit.ps1'), (Join-Path $Root 'BestAudit.exe'), (Join-Path $Root 'counters.txt'), (Join-Path $Root 'proc_prev.json') -Recurse -Force -ErrorAction SilentlyContinue
    Say "Odinstalowano. Zostały: $Out (wyniki) i $MapFile (mapa symboli baz - tylko dla Ciebie). Folder $Root możesz usunąć ręcznie." Green
}

$Intro = @"
==================================================================
 BestAudit $Version - pomiar obciążenia serwera (Best-IT Sp. z o.o.)
==================================================================
Co się wydarzy:
 1. Powstanie folder C:\ProgramData\BestAudit (dostęp: Administratorzy i SYSTEM).
 2. Jednorazowa inwentaryzacja: procesor, pamięć, dyski, role Windows,
    lista zainstalowanych programów, wersja i edycja SQL Server,
    lista baz i historia kopii zapasowych z ostatnich 30 dni.
 3. Liczniki wydajności Windows co 15 s: procesor, pamięć, dyski, sieć, sesje RDP.
 4. Zadanie harmonogramu "BestAudit" (konto SYSTEM) co 5 min zbiera statystyki
    SQL Server i procesów. Działa w tle - wylogowanie z pulpitu zdalnego
    ani restart serwera nie przerywają pomiaru.
 5. Konto SYSTEM dostaje w SQL Server wyłącznie prawo odczytu statystyk
    (VIEW SERVER STATE, VIEW ANY DEFINITION). Dla serwera SQL na innym komputerze:
    konto tego komputera (domena) albo login "bestaudit" (grupa robocza) z tymi
    samymi prawami. Opcja "Odinstaluj" wszystko cofa.
 6. Po zakończeniu wyniki trafiają do C:\ProgramData\BestAudit\WYNIK\*.zip,
    a zadanie harmonogramu usuwa się samo.

Czego NIE zbieramy: zawartości baz, dokumentów i plików, nazw użytkowników
ani komputerów. Nazwy baz i instancji SQL są zastępowane symbolami
(DB_01, SQL_01...); mapa symboli zostaje wyłącznie na tym serwerze.

Narzut: poniżej 1% CPU, 50-200 MB na dysku systemowym.
"@

function Show-Menu {
    $st = Read-State
    if ($st -and -not $st.Finalized) {
        Show-Status
        Say "`n [1] Odśwież stan   [2] Zakończ pomiar wcześniej i spakuj wyniki   [3] Odinstaluj   [0] Wyjście (pomiar trwa dalej w tle)"
        switch (Read-Host 'Wybór') { '1' { Show-Menu } '2' { Stop-Audit } '3' { Uninstall-Audit } }
        return
    }
    Say $Intro
    if ($st) { Say "Poprzedni pomiar: $($st.Zip)`n [9] Odinstaluj (cofnij uprawnienia SQL, usuń skrypt)" Yellow }
    Say "Okres pomiaru:`n [1] 1 dzień`n [2] 5 dni (zalecane - pełny tydzień pracy; najlepiej obejmujący 20-25 dzień miesiąca)`n [3] 14 dni`n [4] własny zakres`n [0] Wyjście"
    switch (Read-Host 'Wybór') {
        '1' { $script:Days = 1 }
        '2' { $script:Days = 5 }
        '3' { $script:Days = 14 }
        '4' {
            $script:Start = Read-Host 'Początek (RRRR-MM-DD GG:MM, Enter = od teraz)'
            $script:End = Read-Host 'Koniec   (RRRR-MM-DD GG:MM)'
        }
        '9' { if ($st) { Uninstall-Audit }; return }
        default { return }
    }
    $r = Read-Host 'SQL Server na innym serwerze? Podaj adres (np. SERWERSQL\MSSQL, kilka po przecinku), Enter = brak'
    if ($r) { $script:SqlServer = @($r -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
    if ((Read-Host 'Rozpocząć pomiar? [T/N]') -notmatch '^[tTyY]') { Say 'Anulowano.'; return }
    Install-Audit
}
#endregion

#region Okno (WinForms) - domyślny tryb dla osób nietechnicznych
$Phone = '+48 61 679 16 00'
$Shortcut = 'BestAudit.lnk'   # skrót na pulpicie; do 1.3: 'BestAudit – pomiar Best-IT.lnk'
# Logo Best-IT do okna (assets/bestit-logo-poziom.png) i ikona okna 32 px (assets/bestit-ikona.png), PNG w base64 - skrypt zostaje jednym plikiem
$LogoPng = 'iVBORw0KGgoAAAANSUhEUgAAAhIAAACXCAYAAABA37L9AAAcDElEQVR42u3dfXAb5Z0H8A1N72gw3nVfkhaod53Albm5WKsrL0fmYq0gmOkcRKuh7cxdcLRqCMNBg9bEzVyPxlol6R8HDV4nATKQRisnvZuhFK+c3sw1gdOu6SUDPaqVaWdu6Dle0dISZmgeZWyGTqfn+yNoxhi9rGS9rKTvZ8Z/xFlZ0qO197vP83ueZ9Xi4iIFAAAAUI0r0AQAAACAIAEAAAAIEgAAAIAgAQAAAAgSAAAAAAgSAAAAgCABAAAACBIAAACAIAEAAAAIEgAAAAAIEgAAAIAgAQAAAAgSAAAA0O5WL/2HYRiCaZq+cg8ihDCWZfFoPvdgGIbwPG+VOy4UCiU4jrPRYgAAUAur8tuIh8PhuKZpEpqk/cXj8bAkSRpaAgAAahIkFEVRYrFYFM3ROVKplF8QBAMtAQAAKwoSc3NznNfrTRNCGDRH5+B53kqn0160BAAArMQVlmXxCBGdx7Is3rZtDi0BAAArDhJohs6EIAEAACsOEmgCAAAAQJAAAAAABAkAAABAkAAAAAAECQAAAAAECQAAAECQAAAAAAQJAAAAQJAAAAAABAkAAAAABAkAAABAkAAAAAAECQAAAECQAAAAAECQAAAAAAQJAAAAQJAAAAAABAkAAABAkAAAAACo3OpOeaM0Ted4nrecHEsIYTKZjAenBwAAQIcHiUAgkNQ0TWIYhlTyONu2OUEQjGw2y+I0AQAAKKzthzZUVZUrDREURVEcx9mKoig4RQAAAIpr+x4JjuPsah8rSZIWDofjOE0+rhWGf3w+n9ms5952+x2pdvicb/T0Z/aOjcnNeO55QpjzMzOe89YM/07W5s5nZniKoqgLdpa7kM1y+ePWe/qtrg9vFtaxrL2OY+0NHo+1vn9jZt0Kfv+dsH/237fo337s8U77/WeuueZtaSK+rdXfx/nDz8i//sG/hcodd9u/61v+7DOffq/ccX967/ef+fW28I866VzouvP2/2jrINHMC0m7syyL9/v9rr9YCoJgiKKoh0KhRDU9U9V61TSFdvicFxcXVzXy+WatDH/mxInQjDkt5IND2YtBiePWsazd7xsw+n0Dxm1b70l21fgcWHjvvc/87ys/9XXa7/9n1/fNtsP7+OB371xzaeYXZc+zxT/+8ZOOfl/+8Icr3//p2Y46Hz7Z+0UbszagrRmGIciyrPb09FwMh8NxQgiDVnGXC7bNHd09MnbvZ9ddfPjmW9P6oSOy0xBR9mdns9yZiRPSwR07ta9+7vMXY/d+bfLMxIkQWh2gdlZ32hu2bZtLJBIF/5BEo9EYTon2pWmapOu6GI/Hw6Io6mgRNwSIb42dmzolNuo5z02dEs9NnRJP7jug3Bka0sRd3xzvamBPFQCCRJN5PJ4MwzDENM2qu45s2+aKFVGuJEjkp5fats1hpod7EUKYYDA4qSiKguDYHPOEMCf3H4jqh47ITQsx2Sx3ct8BZXL8sDw0ulcRH/nmOD4ZgOq0zNDG2NjYsGVZvGEYQjqd9tI0nXNTwLFtmzMMQ7BtmwuFQgmcWu6mKIqCQtrGm7Uy/J4tg6lmhoilFnI55ujuETV0/ZfmZtqkrgUAQaKAUCiUkGVZzf+b53lL13XRDa+NpumcYRjC0kI+VVVlj8eTwenlbpqmSUvPK6ivGdMU9mwZTNWq/qHWPRR7ttyVOrp7ZGwedTQA7RUk8gtKLf++IAhGPB4Puy1EUBRFMQxDDMMQECbcb3x8PGIYBu5E6+x0YkLas+Wu1EIu5+qLtH7oiPzwTbemZ60Mj08NoA2ChMfjyRQKEXmSJGmRSKRpY5uapknFlt1mGIZomia5aQgGCsNsjvo6m5wSn7z/gZYZRrqQzXIP33xr+nRiQsKnB1Cea4stWZbNFrrbX05VVZkQwiydiUHTdE6WZVWSJG2lryOdTntVVZWXz/RwUvnP87xlGIbg9XrTnXqCsSyb5eq8KFCeZVl8LpejK31cvgBXVVW5kW1zTW9v9l4ppLn587uOXdlnN2tl+IM7dq4oRGwc2Gx20TRZz3ssiqKoLpohG/h+i6Ioap7kmNnM5d6D81aGfyeb5eZm3qjJQmlP3v9AvIthyKbA1qK/52uvv/5XX/nOP3dc0e5VPT2/x+WzwJ351Vdf+ty3v9VR58OV/X9lUdFoVKEoatFNXzRNk3Q6zS8uLlJOv3w+n0HTNBkbG5MvXrzIFDsulUoJxZ631M+fm5vjIpGISlHUYiQSUSt5bfF4XHJbG1MUtZhKpYRK3ofTdlz6FY1GlWqfo9rXFQgE9GraY25ujqvV69hwxScWy339veA3Gtk2zfj6xy/fnL5r9Z8vVvIV/PTnyBPhHdp/6Umx2ufNGIbwzPCj6oN/fZNV6fPnv4bW32C3++fT6V+//Pbo41Of6lks9/XB7975PNqr+JcreyQMwxAKDRkQQhjbtrlC/5cvvqzX6oUcx9mqqsqyLKvF7rANwxAEQTCWf1+SJM22bS4Wi0WR2etLEARDEATDMAxBkiStkqm4iqIopYbSoDIn9u1XKimsXNPdnQtGdqnBR3apK13bod/nM/p9PoOiLq9XMXnosHw6cUJ6/9Ilxz1W941+R8GnCOCgJ8ZtLygej4eL1R2Ew+G43+9PFRrPZhiGOAkRpS4UTmaClAoRfr8/VWyNCkVRFEwLbWygsCyLr6TgNZlMBlArURvzhDD6oSORSoYvJmbf5IZG9yq1XiBqHcfZDz55UH7xvXeZR489G17b25st95i1vb3ZwdB2DZ8kQIsFiWg0GitW1yDLsqrrukgIYYqFiVIIIcz4+Hik2KqW+aCSTCYDlb5uy7L4YDA4SVEUFYvFosXCiqZpEmZyNE5+9gzLslmn54hbphW3uslDh2WnMzS2DN2XeOLlM0IjVpgcDG3Xnn79NX7b3sdia7q7ixZCP/jk92R8igAtFiQCgUCy2N28pmnS+Ph4ZOmF2+liQslkMhAOh+M9PT0Xy60ZQAhhRFHU8/syOJkWmF8pcWmwKfVYTAttfJioZLgCQxu14bQ3YuPAZnPk+LGGtnkXw5Ch0b3KM6+/xt92z93JQq+pVIElALg0SBT7A24YhlAoNOi6LpYKE4lEItTT03NRFEW90osDIYTRNE3y+/0pv9+fKhYK8r0jtm1zy/8vGAxOFvo+wzCkWGCC+hAEwXA6rGSapg/DGytzOjEhOemNWNPdnYv+6Idis17nOo6zoy++ID567NmPrEczhNoIgNYMEoXqG/J3+6XCx/KLcn57a0mStFpcEPK1D8t7HfI9D5Zl8cVCRrFhGmwY1XiVhDcsULUy55JTjsJBMLLyospaGAxt1/JhYuPAZjNfpAkALRYkioWLcneSsVgsmq9tGB4eHvN6vel6XAh0XRf7+vrmEolEKJlMBoLB4GS58fRiQym4UDUex3F2IBBIOjm2WDgEZ2amX3G0qV7wkV2qW17zYGi79vhLP/GPfP85CZ8gQGVcM/1T+dDy7xdacKpQz0QjxrZL9TIsV2rBKkwDbQ5JkjQnxbQIEisIEaYpOBnW2Diw2XTb9t3oiQBo8SARi8WiHMfZhS7UqqrKlmXxmUzG0wqNGolExkvNPkGPRHMUWuOjWGBEa1XnHTvLObtoD+CiXaFfmdNl/27QX/jCb9f+xQ1vorXa3wc/t276v/mFrlLHXNHddelK3vPzjgkSFEVRw8PDYzzPW8vXkchP4xMEwVhpmKBpOsfzvLX8omIYhmCapm+l7yEQCCSLLbW8fPYJNBbDMIRl2Wy5RapaJbC60YWssyCxweOx0FrO/fGDD64cH/xKqtxxm8LSsX84+tROtFj7e/sh+dgffvHLkn+rPvVl72t95ulbOypI5GdBzM3N9RXaUVPTNEkQBKPS/RRoms5JkqRJkqQVW+wqT9d1Udd1sdRQSjGlNhkrNvsEGovjOLtckECPRPXOO9w1s4uhCVoLoD24rtiy1IJTPM9blS4YFI1GY7Ztc6qqyuVCBEVdnlGhaZo0NzfX57Q4b2kIKTT7ZOmCVQDtbN7l24QDQAcEiXIXXqfj3CzLZtPptFdRFKWa/Tc4jrN1XRfj8XjYyfE+n88stHx2oQWrwN2wYBgAQIsHCYq6PBRQ7bbOHo8nY1kW76QHohxJkrR0Ou2laTpX7eMLLUwF7sW4bDYBAICbrXbziys0fbLcjAePx5MxDEOo5cWA53krX+xZrD4jk8l4CCHM8ucVRVGvZv8OaJ5aBNBdo3tj5Y65ji28AVwnyJjTAqZbAiBI1FWxoYJSazDQNJ0rFyIsy+JN0/QtrbVgGIYIgmAEAoFksd0982HC6/WmC/0/IYRRVVVevhaGKIq6LMtqpQWiUKcLmIMZGcXOgUpEolEFrV3cBYfTRAHA/Vw7tFFoHQbDMIRSPRLFih3zj/X7/Smv15vOr+WQ/9J1XZRlWe3r65sLh8PxYkMRPM9bY2Njw8Wef3x8PLK8FoJhGIIlsd3BsizeSa2K0zoc+Din60OcmzoVmEfdEACCRD0VuviWWr0yEomMF7sADA8Pj5XafGv5c3i93nSx55JlWS1WjFdsG2oECXdwsvopy7LZWgxtdKou2tmQ4kIux5zct19BiwEgSNSFx+PJLO9ZKLVMNk3TuWKbMoXD4XilRZuEECYcDseLXXhK/bxCC07hDrf5yi2zjtBXGxv4fschTD/8VGTW4boTAOBeTamRGBsbGy5111dojLrU+hGyLKuFhjRkWVZXsgdHOByOFxqayNdTFCqitCyLt22bW/oeGIYh6XTaW6pbXdM0qZpFsMCZ/J4t5Y4rttEaOFNpAeWeLYOpx1867d/AY6VLAASJCkJENX+sywWJ5d8zDEOoxXLU4XA4zvO8tTzclNoAKl9zsfR75brLBUEwCCEMZnjUpzfCybkQCoUStSi07HS33XN38typHzs6jxdyOWbPlsHU7u8/F94U2Kqj9QBaT8OHNpzunrlcsX0wAoFAslBvRK2WoyaEMIWGTURR1FmWzVYaenA33HhOFwQrNjwGlbkztL2i3/GFXI7Z99WvT+7ZMpiaMU0BLQiAIFFSNes7lKq2L1aUWctFoBKJRKjQzys2no5Nn9wjHA7HnRTZRiKRcfRG1MamwFZ9bW9vttLHzZjTwp4td6X2bBlMnZs6hZ45AASJ2il1h1+okLHaHoFSChVYFhuuIIQw2Cq8ucoVzC7FsmwWvRG1NXL8Oanax86Y00Ls3q/p93523cWDO3bGESoA3G21219gIpEIFVuEiqbp3PK7yHrVGRQaWik1GyMYDE6qqiqHQqEETrPGMgxDGB4eHrMsi3caVGu9LParNdiSvtGuZdnsdTXqlen3+Qxx18Pj+uGnqq5TWsjlmDMTJ6QzEyekq2ia9PsGDI/PZ9y29e7kOvQeASBILP2j7/f7U9U8tlCPgNOLR6XywytLLzilusIJIUx+6/JixywuLq7CKVib3odMJuOxLIvXNE2q5ByIx+Pheqwbse32O4xWa8ddo3tjtVyR877RvUrGnBbmZt5Y8VDfQi7HnJs6JZ6bOiUe3T2irmNZu983YPT7Boz+gc0mggUAeiSqUuhCXs8hBcuy+OW9EB6PJ4OaiJVbtWrVYqOfMx6Ph6st/oXyuhiGPPHyGeFbd9xp1CJMLHUhm+XyvRUURVEIFgDNc0Urv3g3FMdhp8jWQ9N0bnJyMogQ0bgwsXFgs1nP58kHi4M7dmqhG26ce+imW9L6oSORC9h5FwBBwk1QQNn6AoFA0rIsHitYNj5MbNv7WKxRz3k+M8Mf3T2i5kPFyf0HolhFEwBBoumwB0Nrk2VZ1XVdxDTP5hga3as89bNXvfXunSgUKk7uO6A8fPOt6dD1X5o7uf9AFD0VAAgSFEVdLrJr5PNhGKO1qaoq9/X1zcVisSjBzpNNsYH3WE+8fEZ4/KWf+BsdKCjq8hDIyX0HlNANN84d3LEzjkAB0OFBolB1fj17DQrdyZotOM2vk9m2zSmKovT19c3VY70RcKbf5zOeePmMkPjV//RtGbovsaa7O9fo13Bm4oSUDxTY0hygek2ftcHzvJVKpfy16iGoV5BgWTZbKEhU+9qhuQghTDAYnBRFUY/H42H0NjXHOo6zR44fkyiKos4mp8T81/uXLtGNDBRnk1Pi0OheRXzkm+P4VABaLEgwDENquc02x3F2PaZkFivOwxbhrU3XddG2bS6VSvkbHSau6e3N3iuFNLe0xa0V7txZa5sCW/X8xl2NDhULuRxzdPeIenZqShx94flgF4IlQOsEiXoQRVGvdZBAYKivWvXs2LbN2bbN6bouOj0HLMvi+/r65lKplL+RBbXXcZxdywWg2snSUDFrZfgZc1o4OzUlvjH9Sl2HEi/v93F5a3OECWd+Y74iNOu56T7u/NW9X3wLn0KHBYnlq0O2CnR911etg5qiKEq+HiKRSIScnJfhcDjejJ4JKG0D77E28B4rGNmlzhPCzJjTQj17K85nZniECWfm3/7ttT+86+9SzXr+vz0Q+6ebR4b/BZ9EczW82LIRBW712GujEa/byQZT4BzHcbamaVIqlfLTNF22mM+yLL5W289DfXQxDNkU2KqPHD8mvfjeu8xTP3vVu23vY7G+/o2ZeoQJFGECuLBHYnh4eGzVqlWL9ZrLr6qqXI/9NsbHxyM9PT0X6zXEYRiG4OTOGarr7TAMQxAEwcjlcnS5wKiqqizLsoqWa53eiqHRvco8IczZ5JR4Ljklnjv14xXfTFxef2K/8uCTB2W0NICLgkR+M6tWbCxsNd26eJ63nIaJWCwWFUVRx8JVrddbMRjarg2GtmvzhDBnEiekyUOH5Xffeout9mfqh5+KbAps1fubXIgK4GZY2RI6Kkw4CYOEEAahsfVDRTCyS52YfZNb6eJXB3c8gOEuAAQJgMtkWVY9Hk/Z8fREIhGysephW8gvfvX4Sz/xr+3tzVb6+AvZLHc2OSWiJQEQJAAoinI+RIXi1/YLFE+//hq/Zei+RKWPPZOYwLkAgCABcJkoijrLsmXvTFH82n66GIaMHD8mVRomalG8CYAgAdBGnBT82rbN1WMGEDTfyPFj0m333J2s5DEzpimg5QA+bjWaADqRKIp6LBaLljvOMAwB28e3p93Hj0kPffkWy+msjow5LWD2xkd1XXvN28MfXFqFluhs6JGAjsTzvOVkkSrDMHAX2q4XQYYh941+R3F6/Hkrw6PVABAkAD4SJsodk81mWbRU+9oU2Ko73cJ8Ppdj0GIACBIAFUGNRHvrYhji8Q0YTo5dKLOQGQCCBABAB1rPeywnx53PzCBUAiBIAAB81DqWtdEKAAgSAABV+TyHIAGwEpj+CR0rk8l46vWzT778kr/cMd0MQ/ApNN87dpZzclyttyoHQJAAaGGWZfGEEKZeP/9v6rTdfCs4/eFy0oOh7VorvN4LWWdBogvBDwBBAmpHEARjcXGxZRei0XVddHKck6W04aN+sP+70fzFuRXCxAWHPRKopQAoDDUS0HEIIcz4+HjEybEcx+HiUYHTiQkpHyKevP+B+NHdI2Nuf83npk452kdjHWopABAkACjq8q6eToc1hA4eoqjGD/Z/9yPLjuuHjsh7tgym5us4jLQSZ5NT4oLDhaacrjcBgCAB0MYIIYyTPTbyRFHU0WrOnNi3XylUbzBjTguh6780dzY5JbrtNeuHjzjqmVrT3Z3DPhsACBIAVDgcjjvtjWBZNosNu5yZJ4TRDxW/KC/kcsy+r359Mnbv1yYv2DbnluAzY04LTo7dFNiKQAmAIAGdTpZl1WmRJUU522ocLps8dFh2MkRwbuqU+NBNt6ZP7j8QbWagOJ2YkJYPw5QyGBrCuQBQLEjgjqtzddJnHw6H404LLJcGD5wl5ZXrjVhuIZdjTu47oIRuuHHu4I6d8dkG76p5cv+B6JP3PxB3evza3t4shjUASgQJURR1THHrPIFAIMl0wLx427Y5r9eb1jRNquRx0Wg0xmDdAEfOJE5IC1XujHlm4oT08M23ph+66Za0fuhIpJ69FDOmKTx00y3pk/sOKJU8buT4cxI+ZYDiVlMURamqKgeDwUk0R2egaTqnqqrczu/Rsix+fHw8UmmAyLfPSnsjXjVNX7u05dU0nfvLEr1Xd4aGtNlMhn/pxMlQtc9xPjPDH909oh7dPaKu9/Rbg9u3axsHNpsbHG6oVcwF2+Zmpl/xTR46LFez6dbGgc0meiMAHAQJURT1ycnJoCzLajabZdEs7cvj8WQ0TZNWuj6CbdtcIpEIue39GYYh2LbN2Su4s9V1XVxpb8S22+9om4vPLQMD5r+m/lMo9v9dDENGjh+T1nGsXUndQblQQVEUdRVNkw28x+r3DRjrWNZeupZD/8CASVGXh1bOz8x4KIqiFkiOmc1k+At2lpsxpwWnq1YWsqa7OzfyffRGADgKEvkwIQiCYVkW365v1u/3p5xcaNv1bp1hGFKrugjbtjlFUZR2a6NoNBrD2hHVGRrdq3h8A8b3vrFTe/ett2pyQ7KQyzEz5rTgdHZFLV0OR1iQDMBxkMhfaDr9jyjaoHOFQqFEO4ajRur3+YynX3+NP/iN+7Vzp34caNX38eixZ8OY8gngDKZ/AnwYIqqpp4CP62IYEn3xBXH0heeDa3t7W66Q+9Fjz4ZbZcMxAAQJABcYGxsbRoiovU2BrfrTr7/Gb9v7WGxNd3fO7a93TXd3bvSF54MIEQAIEgCOsCybTaVSfqwXUT9dDEOGRvcqE7Nvcm4OFBsHNpvPvP4aj+EMAAQJgLJoms5Fo9GYZVk86mGaEyjcMuSxtrc3O/rC88EnXj4joLASAEECoCSWZbNjY2PD+RknWHCquYFi9IXng1uG7ks0o5dibW9v9tFjz4YnZt/k0AsBsDKr0QTQznw+nykIgiGKoo7l4N1lU2Crnr+In01OiTOmKWTMaWFu5g1PvcJDv2/ACD6yS13pQlfQHj5Jd+euvPaa35Q7btUnPvEntFaJ9llcXOycN7tqVdk36/P5TMMwBJwapdm2zbmtQJHneSvfy8BxnM2hq7olzRPCnM9k+Iw5LVyws9yFbJabtTL8+5cu0ZWEhnUca2/w9FvrPR7L4xswMHQBgCCBIAEA1KyV4RdyH98K/iqaIehpAGg8DG0AQEtBWABAkKiaZVl8Lpej6/kcuVyONlew4RJN0zmMxQMAQKdoiaENwzCE4eHhsVbZB0QQBGNycjKIWQEAAIAg0WSWZfF+vz9FyMfHRN2M53krlUr5ESYAAKCduX4diWAwONlqISIfgLABFAAAtDtX90hYlsV7vd50qzYuwzDk4sWLPTjNAACgXbm6R0LXdbGVG5cQwmAqKQAAIEgAAAAAtFqQaIdCRRRbAgBAO3N1jYRt21xfX99cqzYuy7JZ27Y5nGYAANCuXN0jwXGc7fP5zFZtXEmSNJxiAADQzly/jgQhhBEEwchkMp5WathAIJBs9WJRAACAclxfbMkwDDEMQwiFQgmapnNuf70sy2aj0WgMIQIAADpBR+3+CQAAALWF6Z8AAACAIAEAAAAIEgAAAIAgAQAAAAgSAAAAAAgSAAAAgCABAAAACBIAAACAIAEAAAAIEgAAAAAIEgAAANBg/w9MO8A/NVC2jQAAAABJRU5ErkJggg=='
$IconPng = 'iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAYAAABzenr0AAAEmklEQVR42sVXTWhTWRT+zn0vL401I00MddEUrSntYsZVBouVilU3vt3sinY1gz+g0F1LqfgkuHMV6oCIy5bZOLjoWhmIu+KmOKBIoRPHTksaq9NnjS/vfrOwL9P0Jz+OjhcO7928c8/57v0+7jkBvvKQUCiETCbTsby8LJFIBOvr6180YZCjra0NmUwmL0ePHv31+fPndrlcJgD5nzZO0zSlt7d3Bj09PQTwVayzs5OmiGgRka/Bv1KKJgBFEiICkg0vNgyjau77fuPC+zeXmJ+KvpmEtYbZxHFBRKC1BgD09/cjkUhARLC8vIzHjx9X/JoC2NvbSwAUkV3FopSqet+/fz9d16Xv+yyXy3z//j3b29u3+e0WL8h18OBBqka41lpjfHwc2WwWWmsUCgWICGzbxuDgIACgWCxCa41sNouxsTForbfppGkKlFLwfR8jIyO4efMmAMCyLLS0tCASiaBQKMDzPITDYdy7dw+u6+LSpUsAgHK5jFu3bkEpVaGtKQoMwyAADg0NkSSHh4d55swZkuT8/DwvXrxY8b1w4QLn5+dJkoODgzx37hxJ8vz581WxdqKgJgAR4dmzZ/nhwwc6jkMATKVSFZ90Os10Ol2ZHz58mADoOA49z6Nt2xSRTwOw2YaHh0mSp06dqpxKsVhkMIrFIoeGhgiAp0+frtp9PRHW1EA8HkcoFEJHRwdev36N2dlZ2LaN6elp3LlzB7dv3wYAXLlyBdPT03j79i1yuRxWV1eRTCZx4MABeJ6HlZWVxjUQPPfs2cO5uTl6nkeSnJycJADm83lOTU1t29XU1BRfvnxJAMxmsyRJz/P49OlTRqPRHXPsSEHwjEajdF2X165d48DAAMPhMOPxOEmyr6+PhmEwFArRsiwqpdjX10eSjMfjtCyLAwMDHB8fp+d5jMViuwIw6123i4uLWFhYQCqVQnd3N0jCNM2qm05rDdM0QRLHjx/HixcvsLCwgK6urro34q4AtNZYXV3F3bt3t31LpVLI5XLYXEQPHToEEcGDBw+qfBcXF2uC2AYgqIiu6+LEiRNIJBKwLKvy+7t37/Ds2bPKZROM+/fvY25uDq2trZWK5/s+lpaW8ObNm6rYTdeCz20NayCogFtPKLCtNT6wrf61rmITgJaPAzvRsVuTstFUyMY7a/lvjb1pTpOkqpWooQ5zA0gT/pV1ZjKZ/Flr/QMABUDqBSMJpRRKpVI4n89HAaCzs/Nvy7JKWmvUay83aU0nEolfoJQCyb0kv6lh+0jGSMZevXqVIBkbHR39qaWlhZFIhJlM5sfN3zZsX52Ye5VSMLXWSkTWmj32sbGxvwKRWpa1JCLFT2mMpR6HjuOI4zjKtu2ra2tr/b7vwzAMrK+vJ588efK9iCCdTs9alvVH8C0ajeZmZmYmHcfRG2W8Fh21EQLA5cuXu4KC0ojFYjFOTEx8BwDXr19X/6UrJgA5duxY4eHDh7+trKx8S1IHgg0AiojmR2lrpZRqb2///ciRI38CEMdxeOPGjd1F2ShZ4XAYjx49ivm+T9d1d1zX2tpKwzDk5MmTxVKp9Hn/RX+pNf8Ag+Bcxqs5LBAAAAAASUVORK5CYII='

function Test-Admin {
    (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Hide-Console {
    try {
        Add-Type -Name W -Namespace BestAudit -MemberDefinition '[DllImport("kernel32.dll")] public static extern IntPtr GetConsoleWindow(); [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int n);'
        [void][BestAudit.W]::ShowWindow([BestAudit.W]::GetConsoleWindow(), 0)
    } catch { }
}

function Show-Message([string]$Text, [string]$Icon = 'Information', [string]$Buttons = 'OK') {
    [Windows.Forms.MessageBox]::Show($Text, 'BestAudit', $Buttons, $Icon)
}

function Show-SqlLoginDialog([string]$Server) {
    $d = New-Object Windows.Forms.Form
    $d.Text = 'BestAudit – logowanie do bazy danych'; $d.Size = New-Object Drawing.Size(560, 360); $d.StartPosition = 'CenterParent'
    $d.Font = New-Object Drawing.Font('Segoe UI', 10); $d.FormBorderStyle = 'FixedDialog'; $d.MaximizeBox = $false; $d.MinimizeBox = $false
    $l = New-Object Windows.Forms.Label; $l.SetBounds(16, 12, 512, 150)
    $l.Text = "Twoje konto Windows nie ma dostępu do bazy danych SQL Server ($Server).`n`n" +
        "Podaj login administratora SQL – zwykle 'sa'. Hasło zna serwisant programów InsERT lub informatyk. " +
        "Hasło jest użyte tylko teraz i nie jest nigdzie zapisywane.`n`n" +
        "Nie znasz hasła? Kliknij 'Pomiń' – pomiar ruszy, ale raport nie pokaże szczegółów bazy danych."
    $lu = New-Object Windows.Forms.Label; $lu.Text = 'Login:'; $lu.SetBounds(16, 172, 80, 24)
    $u = New-Object Windows.Forms.TextBox; $u.Text = 'sa'; $u.SetBounds(100, 170, 250, 26)
    $lp = New-Object Windows.Forms.Label; $lp.Text = 'Hasło:'; $lp.SetBounds(16, 206, 80, 24)
    $p = New-Object Windows.Forms.TextBox; $p.UseSystemPasswordChar = $true; $p.SetBounds(100, 204, 250, 26)
    $ok = New-Object Windows.Forms.Button; $ok.Text = 'Zaloguj'; $ok.SetBounds(300, 260, 110, 34); $ok.DialogResult = 'OK'
    $skip = New-Object Windows.Forms.Button; $skip.Text = 'Pomiń'; $skip.SetBounds(418, 260, 110, 34); $skip.DialogResult = 'Cancel'
    $d.Controls.AddRange(@($l, $lu, $u, $lp, $p, $ok, $skip)); $d.AcceptButton = $ok; $d.CancelButton = $skip
    $d.ActiveControl = $p
    if ($d.ShowDialog() -ne 'OK' -or -not $u.Text) { return $null }
    $sec = New-Object Security.SecureString; foreach ($ch in $p.Text.ToCharArray()) { $sec.AppendChar($ch) }; $sec.MakeReadOnly()
    $p.Text = ''; [pscustomobject]@{ User = $u.Text; Pass = $sec }
}

$UploadUrl = 'https://audyt.b24.best-it.pl/v1/wynik'   # usługa odbioru Best-IT (kod: server/ w repozytorium) - sprawdza zgłoszenie i zapisuje je u Best-IT
$MailTo = 'serwis@best-it.pl'   # gdy wysyłka przez internet się nie uda
$ResultFolder = 'BestAudit - wynik'   # folder na pulpicie z kopią wyniku (do wysłania e-mailem)
$ConsentVersion = '1 (2026-10-22)'   # zmiana treści zgód = nowa wersja
$Consents = [ordered]@{
    raport            = 'Proszę o przesłanie raportu z pomiaru wraz z rekomendacją i ofertą Best-Chmury na podany adres e-mail oraz o kontakt telefoniczny lub e-mailowy w celu jego omówienia.'
    marketing_email   = 'Zgadzam się na otrzymywanie od Best-IT Sp. z o.o. informacji handlowych (oferty, nowości) na podany adres e-mail.'
    marketing_telefon = 'Zgadzam się na kontakt telefoniczny Best-IT Sp. z o.o. w celach marketingowych na podany numer.'
}
$PrivacyNote = 'Administratorem danych jest Best-IT Sp. z o.o., ul. Kasztanowa 2, 62-090 Kiekrz. Dane z formularza przetwarzamy, aby przygotować i przesłać raport z ofertą oraz omówić go z Tobą (art. 6 ust. 1 lit. b RODO), a w zakresie zaznaczonych zgód - w celach marketingowych (art. 6 ust. 1 lit. a RODO). Zgody marketingowe są dobrowolne i możesz je wycofać w każdej chwili. Więcej: best-it.pl/polityka-prywatnosci'

function Test-Nip([string]$Nip) {
    $d = $Nip -replace '[\s-]', ''
    if ($d -notmatch '^\d{10}$') { return $false }
    $w = 6, 5, 7, 2, 3, 4, 5, 6, 7; $s = 0
    for ($i = 0; $i -lt 9; $i++) { $s += $w[$i] * [int][string]$d[$i] }
    ($s % 11) -eq [int][string]$d[9]
}

$ContactFields = [ordered]@{ firma = 'Nazwa firmy'; nip = 'NIP firmy'; osoba = 'Imię i nazwisko'; email = 'E-mail (na niego wyślemy raport)'; telefon = 'Telefon' }

function Get-FieldError([string]$Key, [string]$Value) {   # jedno pole formularza wysyłki - sprawdzane już przy wpisywaniu
    $v = $Value.Trim()
    switch ($Key) {
        'firma'   { if (-not $v) { 'Podaj nazwę firmy.' } }
        'osoba'   { if (-not $v) { 'Podaj imię i nazwisko.' } }
        'nip'     { if (-not $v) { 'Podaj NIP (10 cyfr).' } elseif (-not (Test-Nip $v)) { 'Nieprawidłowy NIP – sprawdź, czy ma 10 cyfr bez pomyłki.' } }
        'email'   { if ($v -notmatch '^[^@\s]+@[^@\s]+\.[^@\s]+$') { 'Nieprawidłowy adres e-mail.' } }
        'telefon' { if (($v -replace '\D', '').Length -lt 9) { 'Podaj numer telefonu (co najmniej 9 cyfr).' } }
    }
}

function Get-ContactError($C) {
    foreach ($key in $ContactFields.Keys) { $e = Get-FieldError $key ([string]$C.$key); if ($e) { return $e } }
    if (-not $C.zgody.raport) { return 'Zaznacz prośbę o przesłanie raportu - bez niej nie możemy go wysłać.' }
}

function New-Submission($C, [string]$Zip) {
    $z = [ordered]@{}; foreach ($k in $Consents.Keys) { $z[$k] = [ordered]@{ zgoda = [bool]$C.zgody[$k]; tresc = $Consents[$k] } }
    [ordered]@{
        data_utc = F ([datetime]::UtcNow); wersja_skryptu = $Version; wersja_zgod = $ConsentVersion
        firma = $C.firma; nip = $C.nip -replace '[\s-]', ''; osoba = $C.osoba; email = $C.email; telefon = $C.telefon
        uzytkownicy_w_chmurze = $C.uzytkownicy; zgody = $z; klauzula = $PrivacyNote
        plik_wyniku = Split-Path $Zip -Leaf; sha256_wyniku = (Get-FileHash $Zip -Algorithm SHA256).Hash.ToLower()
    }
}

function Send-Upload([string]$Zip, [string]$Json) {
    # jedno żądanie multipart/form-data: zgłoszenie (JSON) + wynik (ZIP); odpowiedź JSON {ok, id} albo {blad}
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12   # 2012 R2 nie ma TLS 1.2 domyślnie
    $b = 'BestAudit' + [guid]::NewGuid().ToString('N'); $enc = New-Object Text.UTF8Encoding $false; $ms = New-Object IO.MemoryStream
    $put = { param([byte[]]$x) $ms.Write($x, 0, $x.Length) }
    foreach ($p in @(@('zgloszenie', 'zgloszenie.json', 'application/json', $Json), @('wynik', (Split-Path $Zip -Leaf), 'application/zip', $Zip))) {
        & $put $enc.GetBytes("--$b`r`nContent-Disposition: form-data; name=`"$($p[0])`"; filename=`"$($p[1])`"`r`nContent-Type: $($p[2])`r`n`r`n")
        & $put ([IO.File]::ReadAllBytes($p[3])); & $put $enc.GetBytes("`r`n")
    }
    & $put $enc.GetBytes("--$b--`r`n")
    $wc = New-Object Net.WebClient
    $wc.Headers['Content-Type'] = "multipart/form-data; boundary=$b"; $wc.Headers['User-Agent'] = "BestAudit/$Version"
    if ($wc.Proxy) { $wc.Proxy.Credentials = [Net.CredentialCache]::DefaultCredentials }
    try { ($enc.GetString($wc.UploadData($UploadUrl, 'POST', $ms.ToArray())) | ConvertFrom-Json).id }
    catch {
        # WebClient podaje tylko kod HTTP - powód odmowy usługa zwraca w treści ({"blad": ...}), pokazujemy go użytkownikowi
        $we = $_.Exception; while ($we -and $we -isnot [Net.WebException]) { $we = $we.InnerException }
        if (-not ($we -and $we.Response)) { Add-Log "BŁĄD wysyłki: $($_.Exception.Message)"; throw }
        $why = ''
        try { $why = ((New-Object IO.StreamReader($we.Response.GetResponseStream(), $enc)).ReadToEnd() | ConvertFrom-Json).blad } catch { }
        $msg = 'serwer odpowiedział HTTP {0}{1}' -f [int]$we.Response.StatusCode, $(if ($why) { ': ' + $why })
        Add-Log "BŁĄD wysyłki: $msg"; throw $msg
    } finally { $wc.Dispose(); $ms.Dispose() }
}

function Copy-ToDesktop([string[]]$Files) {
    # WYNIK jest tylko dla Administratorów i SYSTEM, a Eksplorator działa z uprawnieniami zwykłego użytkownika (komunikat Odmowa dostępu) -
    # kopia do folderu na pulpicie osoby, która uruchomiła pomiar, i otwarcie go
    $st = Read-State
    $desk = @($st.Desktop, $Desktop, [Environment]::GetFolderPath('Desktop')) | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
    $dir = Join-Path $desk $ResultFolder
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    foreach ($f in $Files) { Copy-Item $f $dir -Force }
    Start-Process explorer.exe "`"$dir`""
    $dir
}

function Update-SendDialog {
    # stan formularza wysyłki: błąd pod polem (gdy już je wypełniano), 'Wyślij' aktywny dopiero przy komplecie poprawnych danych
    $g = $script:SendDlg; $all = $true
    foreach ($key in $g.tb.Keys) {
        $e = Get-FieldError $key $g.tb[$key].Text; if ($e) { $all = $false }
        $show = $e -and $g.touched[$key]
        $g.err[$key].Text = if ($show) { $e } else { '' }
        $g.tb[$key].BackColor = if ($show) { [Drawing.Color]::FromArgb(255, 235, 238) } else { [Drawing.Color]::White }
    }
    if (-not $g.k.raport.Checked) { $all = $false }
    $g.ok.Enabled = $all; $g.ok.BackColor = if ($all) { [Drawing.Color]::FromArgb(80, 5, 17) } else { [Drawing.Color]::FromArgb(170, 170, 170) }
    $g.req.Text = if ($all) { '* pole wymagane' } else { '* pole wymagane. Wyślij będzie aktywny po uzupełnieniu pól i zaznaczeniu prośby o raport.' }
}

function Show-SendDialog {
    $d = New-Object Windows.Forms.Form
    $d.Text = 'BestAudit – wysyłka wyniku do Best-IT'; $d.Size = New-Object Drawing.Size(640, 720); $d.StartPosition = 'CenterParent'
    $d.Font = New-Object Drawing.Font('Segoe UI', 10); $d.FormBorderStyle = 'FixedDialog'; $d.MaximizeBox = $false; $d.MinimizeBox = $false; $d.BackColor = [Drawing.Color]::White
    $head = New-Object Windows.Forms.Label; $head.SetBounds(16, 10, 595, 44)
    $head.Text = 'Wynik pomiaru zawiera tylko liczby, więc nie wiemy, czyj jest. Podaj dane, na które mamy przesłać raport z rekomendacją i ofertą.'
    $d.Controls.Add($head)
    $red = [Drawing.Color]::FromArgb(176, 0, 32)
    $tb = @{}; $er = @{}; $y = 62
    foreach ($key in $ContactFields.Keys) {   # błąd pod polem od razu po wpisaniu (po wyjściu z pola), nie dopiero po kliknięciu Wyślij
        $l = New-Object Windows.Forms.Label; $l.Text = $ContactFields[$key] + ' *'; $l.SetBounds(16, $y + 3, 250, 24)
        $t = New-Object Windows.Forms.TextBox; $t.SetBounds(270, $y, 340, 26); $t.Tag = $key; $tb[$key] = $t
        $e = New-Object Windows.Forms.Label; $e.ForeColor = $red; $e.Font = New-Object Drawing.Font('Segoe UI', 8.5); $e.SetBounds(270, $y + 27, 340, 18); $er[$key] = $e
        $t.Add_TextChanged({ Update-SendDialog }); $t.Add_Leave({ $script:SendDlg.touched[$this.Tag] = $true; Update-SendDialog })
        $d.Controls.AddRange(@($l, $t, $e)); $y += 48
    }
    $lu = New-Object Windows.Forms.Label; $lu.Text = 'Ile osób ma pracować w chmurze? (0 = nie wiem)'; $lu.SetBounds(16, $y + 3, 330, 24)
    $num = New-Object Windows.Forms.NumericUpDown; $num.Minimum = 0; $num.Maximum = 500; $num.SetBounds(350, $y, 80, 26)
    $d.Controls.AddRange(@($lu, $num)); $y += 44
    $k = @{}
    foreach ($key in $Consents.Keys) {
        $cb = New-Object Windows.Forms.CheckBox; $cb.AutoSize = $false; $cb.CheckAlign = 'TopLeft'; $cb.TextAlign = 'TopLeft'; $cb.SetBounds(16, $y, 595, 46)
        $cb.Text = $Consents[$key] + $(if ($key -eq 'raport') { ' (wymagane)' } else { ' (dobrowolne)' })
        if ($key -eq 'raport') { $cb.Add_CheckedChanged({ Update-SendDialog }) }
        $k[$key] = $cb; $d.Controls.Add($cb); $y += 52
    }
    $pn = New-Object Windows.Forms.Label; $pn.Text = $PrivacyNote; $pn.ForeColor = [Drawing.Color]::FromArgb(102, 102, 102); $pn.Font = New-Object Drawing.Font('Segoe UI', 8.5)
    $pn.SetBounds(16, $y + 4, 595, 92); $d.Controls.Add($pn); $y += 100
    $ok = New-Object Windows.Forms.Button; $ok.Text = 'Wyślij'; $ok.SetBounds(380, $y, 110, 36); $ok.DialogResult = 'OK'
    $ok.FlatStyle = 'Flat'; $ok.ForeColor = [Drawing.Color]::White
    $no = New-Object Windows.Forms.Button; $no.Text = 'Anuluj'; $no.SetBounds(500, $y, 110, 36); $no.DialogResult = 'Cancel'
    $req = New-Object Windows.Forms.Label; $req.ForeColor = [Drawing.Color]::FromArgb(102, 102, 102); $req.SetBounds(16, $y, 355, 40)
    $d.Controls.AddRange(@($ok, $no, $req)); $d.CancelButton = $no; $d.ClientSize = New-Object Drawing.Size(628, ($y + 52))
    $script:SendDlg = @{ tb = $tb; err = $er; k = $k; ok = $ok; req = $req; touched = @{} }
    Update-SendDialog
    while ($d.ShowDialog() -eq 'OK') {   # błąd w danych = komunikat i ten sam formularz z wpisanymi danymi
        $c = [pscustomobject]@{ firma = $tb.firma.Text.Trim(); nip = $tb.nip.Text.Trim(); osoba = $tb.osoba.Text.Trim(); email = $tb.email.Text.Trim()
            telefon = $tb.telefon.Text.Trim(); uzytkownicy = [int]$num.Value; zgody = @{ raport = $k.raport.Checked; marketing_email = $k.marketing_email.Checked; marketing_telefon = $k.marketing_telefon.Checked } }
        $e = Get-ContactError $c
        if (-not $e) { $d.Dispose(); return $c }
        Show-Message $e 'Warning' | Out-Null
    }
    $d.Dispose(); $null
}

function Send-Result($St, $C) {
    $zip = [string]$St.Zip; $leaf = [IO.Path]::GetFileNameWithoutExtension($zip)
    $json = Join-Path (Split-Path $zip) "$leaf.zgloszenie.json"
    New-Submission $C $zip | ConvertTo-Json -Depth 4 | Set-Content $json -Encoding UTF8
    try {
        $id = Send-Upload $zip $json
    } catch {
        $err = $_.Exception.Message; [void](Copy-ToDesktop $zip, $json)
        Show-Message ("Nie udało się wysłać wyniku przez internet ({0}).`n`nWyślij e-mailem na {1} dwa pliki z folderu '{5}' na pulpicie (właśnie się otworzył):`n- {2}`n- {3}`n`nPomoc: {4}" -f $err, $MailTo, (Split-Path $zip -Leaf), (Split-Path $json -Leaf), $Phone, $ResultFolder) 'Warning' | Out-Null
        return
    }
    Remove-Item $json -Force -ErrorAction SilentlyContinue   # dane kontaktowe nie muszą zostawać na serwerze
    $St | Add-Member -NotePropertyName SentUtc -NotePropertyValue (F ([datetime]::UtcNow)) -Force; Save-State $St
    Add-Log "Wynik wysłany do Best-IT, numer zgłoszenia $id"
    Show-Message "Wysłane. Dziękujemy!`n`nNumer zgłoszenia: $id`nRaport z rekomendacją prześlemy na $($C.email). Teraz kliknij 'Odinstaluj'." | Out-Null
}

function Get-StatusText($St) {
    $fmt = { param($u) (ConvertTo-Utc $u).ToLocalTime().ToString('dd.MM.yyyy HH:mm') }
    $end = & $fmt $St.EndUtc
    if ($St.Finalized) {
        if ($St.SentUtc) { return "Wynik wysłany do Best-IT $(& $fmt $St.SentUtc). Dziękujemy!`n`nKliknij 'Odinstaluj' - program usunie się i cofnie wszystkie zmiany." }
        return "Pomiar zakończony. Wynik jest gotowy:`n$($St.Zip)`n`nKrok 1: kliknij 'Wyślij wynik do Best-IT' i podaj, komu mamy przesłać raport.`nKrok 2: po wysłaniu kliknij 'Odinstaluj'."
    }
    $err = @(Select-String -Path (Join-Path $Data 'log.txt') -Pattern 'BŁĄD' -ErrorAction SilentlyContinue).Count
    $sql = @($St.Instances | Where-Object { $_.Ok }).Count
    "Pomiar trwa od $(& $fmt $St.StartUtc) do $end.`n`n" +
    "Nic nie musisz robić. Możesz zamknąć to okno, wylogować się i normalnie pracować – pomiar działa w tle, także po restarcie serwera.`n`n" +
    "Po $end otwórz skrót 'BestAudit' na pulpicie i wyślij wynik.`n`n" +
    "Zebrane próbki: $($St.Ticks)  ·  bazy danych SQL: $sql  ·  błędy: $err" + $(if ($err) { "  (jeśli liczba rośnie, zadzwoń: $Phone)" } else { '' })
}

function New-GuiForm {
    $f = New-Object Windows.Forms.Form
    $f.Text = 'BestAudit'; $f.Size = New-Object Drawing.Size(780, 680)
    $f.Icon = [Drawing.Icon]::FromHandle((New-Object Drawing.Bitmap (New-Object IO.MemoryStream (, [Convert]::FromBase64String($IconPng)))).GetHicon())
    $f.StartPosition = 'CenterScreen'; $f.Font = New-Object Drawing.Font('Segoe UI', 10); $f.FormBorderStyle = 'FixedDialog'; $f.MaximizeBox = $false
    $f.BackColor = [Drawing.Color]::White; $Maroon = [Drawing.Color]::FromArgb(80, 5, 17)
    $c = @{}
    $add = { param($n, $o, $x, $y, $w, $h) $o.SetBounds($x, $y, $w, $h); $c[$n] = $o; $f.Controls.Add($o) }
    $t = New-Object Windows.Forms.Label; $t.Font = New-Object Drawing.Font('Segoe UI', 16, [Drawing.FontStyle]::Bold); $t.ForeColor = $Maroon
    & $add 'title' $t 20 14 560 36
    $logo = New-Object Windows.Forms.PictureBox; $logo.SizeMode = 'Zoom'; $logo.Image = [Drawing.Image]::FromStream((New-Object IO.MemoryStream (, [Convert]::FromBase64String($LogoPng))))
    & $add 'logo' $logo 600 10 140 40
    & $add 'info' (New-Object Windows.Forms.Label) 22 56 720 210
    $lp = New-Object Windows.Forms.Label; $lp.Text = 'Jak długo mierzyć?'; $lp.Font = New-Object Drawing.Font('Segoe UI', 10, [Drawing.FontStyle]::Bold)
    & $add 'lperiod' $lp 22 272 300 24
    $cb = New-Object Windows.Forms.ComboBox; $cb.DropDownStyle = 'DropDownList'
    [void]$cb.Items.AddRange(@('5 dni roboczych (zalecane)', '1 dzień (szybki test)', '14 dni', 'własne daty'))
    $cb.SelectedIndex = 0
    & $add 'period' $cb 22 298 300 28
    $fmt = 'dd.MM.yyyy HH:mm'
    $d1 = New-Object Windows.Forms.DateTimePicker; $d1.Format = 'Custom'; $d1.CustomFormat = $fmt; $d1.Value = (Get-Date); $d1.Visible = $false
    $d2 = New-Object Windows.Forms.DateTimePicker; $d2.Format = 'Custom'; $d2.CustomFormat = $fmt; $d2.Value = (Get-Date).AddDays(7); $d2.Visible = $false
    & $add 'from' $d1 340 298 170 28; & $add 'to' $d2 520 298 170 28
    $cb.Add_SelectedIndexChanged({ $g = $script:Gui; $g.from.Visible = $g.to.Visible = ($g.period.SelectedIndex -eq 3) })   # zdarzenia widzą tylko zakres skryptu
    $chk = New-Object Windows.Forms.CheckBox; $chk.Text = 'Bazy danych (SQL Server) są na innym serwerze – jego nazwa:'
    & $add 'remote' $chk 22 338 470 26
    $rs = New-Object Windows.Forms.TextBox; $rs.Enabled = $false
    & $add 'server' $rs 495 337 245 26
    $chk.Add_CheckedChanged({ $script:Gui.server.Enabled = $script:Gui.remote.Checked })
    $hint = New-Object Windows.Forms.Label; $hint.ForeColor = [Drawing.Color]::FromArgb(102, 102, 102)
    & $add 'hint' $hint 40 366 700 44
    $log = New-Object Windows.Forms.TextBox; $log.Multiline = $true; $log.ReadOnly = $true; $log.ScrollBars = 'Vertical'; $log.BackColor = [Drawing.Color]::FromArgb(244, 244, 244)
    & $add 'log' $log 22 414 720 96
    $step = New-Object Windows.Forms.Label; $step.Visible = $false; $step.AutoEllipsis = $true   # co teraz robi program / postęp pomiaru - zawsze jedna linia
    & $add 'step' $step 22 272 720 24
    $pb = New-Object Windows.Forms.ProgressBar; $pb.Visible = $false
    & $add 'progress' $pb 22 298 720 22
    $ch = New-Object Windows.Forms.Label; $ch.ForeColor = $Maroon; $ch.Font = New-Object Drawing.Font('Segoe UI', 9, [Drawing.FontStyle]::Bold)
    $ch.Text = 'Zamknięcie okna NIE przerywa pomiaru – działa w tle. Wrócisz tu skrótem „BestAudit” na pulpicie.'
    & $add 'closehint' $ch 22 518 720 24
    $ag = New-Object Windows.Forms.LinkLabel; $ag.LinkColor = $Maroon   # po zakończonym pomiarze: kolejny (np. po 1-dniowym teście 5 dni) bez odinstalowania
    & $add 'again' $ag 22 518 720 24
    $mk = { param($n, $text, $x, $w, $primary)
        $b = New-Object Windows.Forms.Button; $b.Text = $text; $b.FlatStyle = 'Flat'; $b.Font = New-Object Drawing.Font('Segoe UI', 10, [Drawing.FontStyle]::Bold)
        if ($primary) { $b.BackColor = $Maroon; $b.ForeColor = [Drawing.Color]::White } else { $b.ForeColor = $Maroon; $b.FlatAppearance.BorderColor = $Maroon }
        & $add $n $b $x 550 $w 42 }
    & $mk 'start' 'Rozpocznij pomiar' 22 240 $true
    & $mk 'send' 'Wyślij wynik do Best-IT' 22 240 $true
    & $mk 'stop' 'Zakończ pomiar wcześniej' 22 240 $false
    & $mk 'show' 'Pokaż plik wyniku' 272 170 $false
    & $mk 'uninstall' 'Odinstaluj' 452 120 $false
    & $mk 'close' 'Zamknij okno' 582 160 $false
    $tip = New-Object Windows.Forms.ToolTip; $tip.AutoPopDelay = 15000
    $tip.SetToolTip($c.stop, 'Kończy zbieranie danych przed czasem i przygotowuje wynik do wysłania. Pełny wynik jest wtedy, gdy pomiar trwa do końca.')
    $tip.SetToolTip($c.uninstall, 'Usuwa program i cofa wszystkie zmiany. Jeśli pomiar trwa – przerywa go.')
    $tip.SetToolTip($c.close, 'Zamyka tylko to okno. Pomiar działa dalej w tle.')
    $c.tip = $tip
    $foot = New-Object Windows.Forms.Label; $foot.ForeColor = [Drawing.Color]::FromArgb(102, 102, 102)
    $foot.Text = "BestAudit $Version · Pomoc: Best-IT Sp. z o.o., tel. $Phone"
    & $add 'foot' $foot 22 604 560 22
    $ll = New-Object Windows.Forms.LinkLabel; $ll.Text = 'Pokaż logi'; $ll.TextAlign = 'TopRight'; $ll.LinkColor = $Maroon
    & $add 'logs' $ll 592 604 150 22
    $tip.SetToolTip($ll, "Dziennik programu ($Data\log.txt) – przyda się, gdy coś nie działa. Nie zawiera danych z baz ani nazw.")
    # Stan pomiaru odświeża się sam: próbki przybywają co 5 minut, a po końcu pomiaru okno przechodzi do wysyłki
    $tm = New-Object Windows.Forms.Timer; $tm.Interval = 30000
    $tm.Add_Tick({ if (-not $script:Busy -and (Read-State)) { Update-Gui } })
    $c.timer = $tm
    $script:Gui = $c
    $c.start.Add_Click({ Invoke-GuiAction 'start' }); $c.send.Add_Click({ Invoke-GuiAction 'send' }); $c.stop.Add_Click({ Invoke-GuiAction 'stop' })
    $c.show.Add_Click({ Invoke-GuiAction 'show' }); $c.uninstall.Add_Click({ Invoke-GuiAction 'uninstall' }); $c.logs.Add_LinkClicked({ Invoke-GuiAction 'logs' })
    $c.again.Add_LinkClicked({ Invoke-GuiAction 'again' })
    $c.close.Add_Click({ $this.FindForm().Close() })
    $f.Add_Shown({ $script:Gui.timer.Start() }); $f.Add_FormClosed({ $script:Gui.timer.Stop() })
    $f.Add_FormClosing({ if ($script:Busy) { $_.Cancel = $true } })   # nie zamykać w połowie instalacji/wysyłki - okno przetwarza kliknięcia, żeby pokazywać postęp
    Update-Gui
    $f
}

function Update-Gui {
    $c = $script:Gui; $st = Read-State
    $again = $st -and $st.Finalized -and $script:NewRun   # wybór czasu kolejnego pomiaru; poprzedni wynik zostaje w WYNIK
    $mode = if (-not $st -or $again) { 'new' } elseif ($st.Finalized) { 'done' } else { 'run' }
    foreach ($n in 'lperiod', 'period', 'remote', 'server', 'hint', 'start') { $c[$n].Visible = ($mode -eq 'new') }
    $c.again.Visible = ($mode -eq 'done' -or $again)
    $c.again.Text = if ($again) { '‹ Wróć do wyniku poprzedniego pomiaru' } else { 'Chcesz zmierzyć jeszcze raz, np. dłużej? Nowy pomiar – bez odinstalowania' }
    $c.from.Visible = $c.to.Visible = ($mode -eq 'new' -and $c.period.SelectedIndex -eq 3)
    $c.progress.Visible = $c.step.Visible = $c.stop.Visible = $c.closehint.Visible = ($mode -eq 'run')
    $c.send.Visible = $c.show.Visible = ($mode -eq 'done'); $c.uninstall.Visible = ($mode -ne 'new')
    $c.logs.Visible = (Test-Path (Join-Path $Data 'log.txt'))
    switch ($mode) {
        'new' {
            $c.title.Text = if ($again) { 'Nowy pomiar obciążenia serwera' } else { 'Pomiar obciążenia serwera' }
            $c.info.Text = "Ten program przez kilka dni mierzy, jak mocno pracuje ten serwer: procesor, pamięć, dyski i bazy danych SQL. " +
                "Na tej podstawie Best-IT dobierze serwer w chmurze – nie za mały i nie za drogi.`n`n" +
                "• Działa w tle i nie przeszkadza w pracy (zużywa poniżej 1% mocy).`n" +
                "• Zbiera wyłącznie liczby. NIE odczytuje dokumentów, danych z baz, nazw użytkowników ani komputerów.`n" +
                "• Niczego sam nie wysyła – na koniec Ty klikasz 'Wyślij' i podajesz, komu przesłać raport.`n" +
                "• Zostawi skrót 'BestAudit' na pulpicie, żeby łatwo tu wrócić.`n`n" +
                "Wybierz czas pomiaru i kliknij 'Rozpocznij pomiar'. Najlepiej, żeby objął dni 20–25 miesiąca, kiedy pracuje się najwięcej."
            if (-not @(Get-SqlInstances).Count) {
                $c.remote.Checked = $true
                $c.hint.Text = 'Na tym serwerze nie ma SQL Server. Jeśli programy (np. InsERT) korzystają z bazy na innym serwerze, wpisz jego nazwę – widać ją w oknie logowania programu. Nie wiesz? Zostaw puste, pomiar i tak ruszy.'
            } else { $c.hint.Text = 'Zaznacz tylko, jeśli bazy danych są na osobnym serwerze. Bazy na tym serwerze zostaną znalezione automatycznie.' }
        }
        'run' {
            $c.title.Text = 'Pomiar trwa'; $c.info.Text = Get-StatusText $st
            $total = ((ConvertTo-Utc $st.EndUtc) - (ConvertTo-Utc $st.StartUtc)).TotalMinutes
            $pct = [int][math]::Max(0, [math]::Min(100, ([datetime]::UtcNow - (ConvertTo-Utc $st.StartUtc)).TotalMinutes / $total * 100))
            $c.progress.Value = $pct
            $last = if ($st.LastTickUtc) { (ConvertTo-Utc $st.LastTickUtc).ToLocalTime().ToString('HH:mm') } else { 'za chwilę' }
            $c.step.Text = "Postęp pomiaru: $pct%  ·  ostatnia próbka: $last  ·  stan z $((Get-Date).ToString('HH:mm:ss')), odświeża się sam"
            $c.stop.Left = 22; $c.uninstall.Left = 272
        }
        'done' { $c.title.Text = 'Pomiar zakończony'; $c.info.Text = Get-StatusText $st; $c.uninstall.Left = 452 }
    }
}

function Invoke-GuiAction([string]$What) {
    $c = $script:Gui; $script:Busy = $true
    try {
        switch ($What) {
            'start' {
                switch ($c.period.SelectedIndex) {
                    0 { $script:Days = 5 } 1 { $script:Days = 1 } 2 { $script:Days = 14 }
                    3 { $script:Start = $c.from.Value.ToString('yyyy-MM-dd HH:mm'); $script:End = $c.to.Value.ToString('yyyy-MM-dd HH:mm') }
                }
                if ($c.remote.Checked -and $c.server.Text.Trim()) { $script:SqlServer = @($c.server.Text -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
                $q = "Rozpocząć pomiar?`n`nProgram założy folder C:\ProgramData\BestAudit, zadanie w Harmonogramie zadań i skrót na pulpicie, a w SQL Server nada sobie wyłącznie prawo odczytu statystyk. Wszystko to cofa przycisk 'Odinstaluj'."
                $prev = Read-State
                if ($prev -and $prev.Finalized) {
                    $q += "`n`nWynik poprzedniego pomiaru zostaje w C:\ProgramData\BestAudit\WYNIK." +
                        $(if (-not $prev.SentUtc) { " Nie został wysłany do Best-IT – po nowym pomiarze 'Wyślij' wyśle nowy wynik." } else { '' })
                }
                if ((Show-Message $q 'Question' 'YesNo') -ne 'Yes') { return }
                $c.start.Enabled = $false; $f = $c.start.FindForm(); $f.Cursor = [Windows.Forms.Cursors]::WaitCursor
                try { Install-Audit; $script:NewRun = $false } finally { $c.start.Enabled = $true; $f.Cursor = [Windows.Forms.Cursors]::Default }
                Show-Message 'Pomiar uruchomiony. Możesz zamknąć to okno i normalnie pracować.' | Out-Null
            }
            'stop' {
                if ((Show-Message "Zakończyć pomiar wcześniej?`n`nProgram przestanie zbierać dane i przygotuje wynik z tego, co już zebrał. Pełniejszy wynik jest wtedy, gdy pomiar trwa do końca.`n`nŻeby tylko zamknąć okno, kliknij 'Nie', a potem 'Zamknij okno' – pomiar będzie trwał dalej." 'Question' 'YesNo') -ne 'Yes') { return }
                Stop-Audit
            }
            'logs' { Start-Process notepad.exe (Join-Path $Data 'log.txt') }
            'again' { $script:NewRun = -not $script:NewRun }   # tylko widok: wybór czasu albo powrót do wyniku; pomiar rusza dopiero 'Rozpocznij pomiar'
            'show' { [void](Copy-ToDesktop (Read-State).Zip) }   # folder WYNIK jest tylko dla administratorów - kopia na pulpit
            'send' {
                $contact = Show-SendDialog; if (-not $contact) { return }
                $f = $c.send.FindForm(); $f.Cursor = [Windows.Forms.Cursors]::WaitCursor
                try { Send-Result (Read-State) $contact } finally { $f.Cursor = [Windows.Forms.Cursors]::Default }
            }
            'uninstall' {
                $st = Read-State
                $q = if ($st -and -not $st.Finalized) { 'Pomiar jeszcze trwa. Przerwać go, spakować to, co zebrano, i odinstalować?' } else { 'Odinstalować BestAudit? Wynik (ZIP) zostanie w C:\ProgramData\BestAudit\WYNIK.' }
                if ((Show-Message $q 'Question' 'YesNo') -ne 'Yes') { return }
                Uninstall-Audit
                Show-Message 'Odinstalowano. Dziękujemy!' | Out-Null
                $script:Busy = $false; $c.close.FindForm().Close(); return
            }
        }
    } catch {
        Add-Log ("BŁĄD okna ({0}): {1} | {2}" -f $What, $_.Exception.Message, ($_.ScriptStackTrace -replace '\r?\n', ' < '))
        Show-Message ("Coś poszło nie tak:`n`n{0}`n`nSzczegóły: 'Pokaż logi' na dole okna. Zadzwoń do Best-IT: {1}" -f $_.Exception.Message, $Phone) 'Error' | Out-Null
    } finally { $script:Busy = $false }
    Update-Gui
}

function Show-Gui {
    if (-not (Test-Admin)) {   # skrót i Uruchom.bat startują bez uprawnień - prosimy o nie oknem Windows (UAC)
        try { Start-Process powershell.exe -Verb RunAs -WindowStyle Hidden -ArgumentList ('-NoProfile -ExecutionPolicy Bypass -File "{0}" -Action Gui -Desktop "{1}"' -f $PSCommandPath, $Desktop) }
        catch { Show-Message "Do pomiaru potrzebne są uprawnienia administratora.`n`nKliknij 'Tak' w oknie Windows albo poproś informatyka. Pomoc: $Phone" 'Warning' | Out-Null }
        return
    }
    Hide-Console
    if (Test-Path $Root) { try { Set-RootAcl } catch { } }   # naprawa po 1.4: pliki z pustą listą uprawnień ('Odmowa dostępu')
    [Windows.Forms.Application]::EnableVisualStyles()
    [void](New-GuiForm).ShowDialog()
}

function Copy-Launcher {
    # BestAudit.exe do folderu programu: skrót prosi wtedy o uprawnienia jako Best-IT, a nie jako PowerShell.
    # Sprawdzany dopiero po skopiowaniu (folder tylko dla administratorów): ten sam podpisujący co skrypt, inaczej usuwany.
    $exe = Join-Path $Root 'BestAudit.exe'
    if (-not $Launcher -or -not (Test-Path $Launcher) -or $Launcher -eq $exe) { return }
    Copy-Item $Launcher $exe -Force; Unblock-File $exe
    $own = Get-AuthenticodeSignature (Join-Path $Root 'BestAudit.ps1'); $sig = Get-AuthenticodeSignature $exe
    if ($own.Status -ne 'Valid' -or $sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -ne $own.SignerCertificate.Subject) {
        Remove-Item $exe -Force; Add-Log "BestAudit.exe bez ważnego podpisu Best-IT ($($sig.Status)) - skrót przez PowerShell"
    }
}

function New-DesktopShortcut {
    $lnk = Join-Path $Desktop $Shortcut
    $s = (New-Object -ComObject WScript.Shell).CreateShortcut($lnk)
    $exe = Join-Path $Root 'BestAudit.exe'
    if (Test-Path $exe) { $s.TargetPath = $exe; $s.IconLocation = "$exe,0" }   # okno uprawnień pokaże wydawcę Best-IT, ikona Best-IT
    else {
        $s.TargetPath = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $s.Arguments = '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}" -Action Gui' -f (Join-Path $Root 'BestAudit.ps1')
        $s.IconLocation = "$env:SystemRoot\System32\shell32.dll,22"
    }
    $s.Description = 'Stan pomiaru BestAudit (Best-IT)'; $s.Save()
    $b = [IO.File]::ReadAllBytes($lnk); $b[0x15] = $b[0x15] -bor 0x20; [IO.File]::WriteAllBytes($lnk, $b)   # 'uruchom jako administrator' - folder skryptu czyta tylko admin
}
#endregion

if ($MyInvocation.InvocationName -eq '.') { return }   # dot-source = tylko funkcje (testy)

try {
    switch ($Action) {
        'Gui'       {
            try { Add-Type -AssemblyName System.Windows.Forms, System.Drawing } catch { Show-Menu; return }   # Server Core: bez okien
            Show-Gui
        }
        'Menu'      { Show-Menu }
        'Install'   { if (-not $Yes -and (Read-Host "$Intro`nRozpocząć pomiar? [T/N]") -notmatch '^[tTyY]') { Say 'Anulowano.' } else { Install-Audit } }
        'Status'    { Show-Status }
        'Stop'      { Stop-Audit }
        'Uninstall' { Uninstall-Audit }
        'Tick'      { Invoke-Tick }
    }
} catch {
    if ($Action -eq 'Tick') { Add-Log ('BŁĄD Tick: ' + $_.Exception.Message) }
    else { Say ('BŁĄD: ' + $_.Exception.Message) Red; Say 'Jeśli instalacja przerwała się w połowie, uruchom: -Action Uninstall' Yellow; exit 1 }
}
