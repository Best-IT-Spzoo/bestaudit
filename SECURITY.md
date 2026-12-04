# Bezpieczeństwo – co BestAudit robi na serwerze

Dokument dla informatyka, który ma zgodzić się na uruchomienie BestAudit. Każde zdanie da się sprawdzić w kodzie: [`src/BestAudit/BestAudit.ps1`](src/BestAudit/BestAudit.ps1) (jeden plik, ok. 1000 linii PowerShell, bez zewnętrznych modułów). Jedyny plik binarny to program uruchamiający `BestAudit-<wersja>.exe`, budowany w CI z [`src/Launcher/BestAudit.cs`](src/Launcher/BestAudit.cs) – opis niżej.

## Dlaczego SYSTEM

Pomiar trwa dni, a ludzie się wylogowują i serwery się restartują. Dlatego co 5 minut uruchamia go zadanie Harmonogramu zadań na koncie SYSTEM, a liczniki wydajności Windows zbiera wbudowana usługa (`logman`, co 15 s). Okno programu działa jako administrator, który je uruchomił.

## Co program zmienia

| Zmiana | Po co | Jak jest cofana |
|---|---|---|
| Folder `C:\ProgramData\BestAudit` z uprawnieniami tylko dla SYSTEM i Administratorów (`icacls /inheritance:r` na folderze, zawartość dziedziczy) | dane i kopia skryptu (oraz `BestAudit.exe` dla skrótu); zwykły użytkownik nie może podmienić skryptu, który uruchamia SYSTEM | **Odinstaluj** (zostają `WYNIK\` i `mapa_baz.csv` – Twoje) |
| Zadanie Harmonogramu `BestAudit` (SYSTEM, co 5 min + przy starcie systemu) | próbki SQL i procesów, wznowienie po restarcie | usuwa się samo po zakończeniu pomiaru; **Odinstaluj** |
| Zestaw liczników `BestAudit` (`logman`) | procesor, pamięć, dyski, sieć co 15 s | usuwany po zakończeniu pomiaru |
| Folder `BestAudit - wynik` na pulpicie tej samej osoby – tylko po kliknięciu **Pokaż plik wyniku** albo gdy wysyłka przez internet się nie uda | kopia wyniku (i zgłoszenia) do wysłania e-mailem; folder `WYNIK` jest dostępny tylko dla administratorów | zostaje – to Twoje pliki, usuń po wysłaniu |
| Skrót `BestAudit` na pulpicie użytkownika, który uruchomił pomiar | powrót do okna po kilku dniach | **Odinstaluj** |
| SQL Server (lokalny): login `NT AUTHORITY\SYSTEM`, jeśli go nie było, + `VIEW SERVER STATE`, `VIEW ANY DEFINITION` – nadawane tylko te, których brakowało | odczyt statystyk wydajności i listy baz | **Odinstaluj** (SYSTEM nie może cofnąć własnych praw, więc nie dzieje się to samo) |
| SQL Server na innym serwerze, domena: login konta komputera (`DOMENA\SERWER$`) + te same dwa prawa | jak wyżej, bez przechowywania haseł | **Odinstaluj** (usuwa login, jeśli go założył) |
| SQL Server na innym serwerze, grupa robocza: login SQL `bestaudit` z losowym hasłem (ok. 32 znaki) + te same dwa prawa | jak wyżej | **Odinstaluj**. Hasło jest w `stan.json`, zaszyfrowane DPAPI kluczem maszyny (folder dostępny tylko dla SYSTEM i Administratorów) |

**Nie** dostaje roli `sysadmin`, prawa zapisu do baz ani dostępu do danych w tabelach. `VIEW SERVER STATE` pozwala czytać statystyki serwera (DMV); `VIEW ANY DEFINITION` – metadane (nazwy i rozmiary baz).

Hasło administratora SQL, jeśli trzeba je podać przy instalacji, jest używane tylko w pamięci okna i nigdzie nie jest zapisywane.

## Sieć

Program **niczego nie wysyła sam**. Połączenia sieciowe, które nawiązuje:

- co 5 minut 3 próby połączenia TCP (bez wysyłania danych) do `google.com:443` i `chmura.b24.best-it.pl:443` – pomiar opóźnienia łącza; cele zmienia `-LatencyTarget`, wyłącza `-LatencyTarget ''`,
- połączenia do wskazanego serwera SQL, jeśli bazy są na innym serwerze,
- **tylko po kliknięciu Wyślij** i wypełnieniu formularza: jedno żądanie HTTPS POST z dwoma plikami na `https://audyt.b24.best-it.pl/v1/wynik` – usługę odbioru Best-IT. Jej kod jest w tym repozytorium ([`server/main.go`](server/main.go), opis: [docs/wdrozenie-odbioru.md](docs/wdrozenie-odbioru.md)): sprawdza zgłoszenie i limity, potem zapisuje oba pliki na serwerze Best-IT. Program nie zawiera haseł ani adresu, pod którym Best-IT przechowuje pliki. Gdy połączenie się nie uda albo usługa odmówi, program pokazuje powód i prosi o wysłanie plików e-mailem.

## Co trafia do Best-IT

Dwa pliki:

1. `BestAudit_<id>_<data>.zip` – wynik pomiaru. Zawartość, plik po pliku: [docs/format-danych.md](docs/format-danych.md). W skrócie:

- liczby z liczników wydajności, statystyk SQL i listy procesów (nazwy procesów, np. `sqlservr`, `Subiekt`),
- lista zainstalowanych programów i parametry sprzętu,
- nazwy programów połączonych z SQL Server (pole `program_name`, zwykle nazwa aplikacji, np. „Core Microsoft SqlClient Data Provider”),
- nazwy baz i instancji SQL zastąpione symbolami (`DB_01`, `SQL_01`, `SQLHOST_01`); mapa symboli (`mapa_baz.csv`) zostaje na serwerze i nie jest pakowana,
- nazwa komputera usunięta z plików (`\\SERWER\`), identyfikator serwera to skrót SHA-256 jego nazwy.

2. `…zgloszenie.json` – dane wpisane w formularzu wysyłki: firma, NIP, imię i nazwisko, e-mail, telefon, planowana liczba użytkowników, zaznaczone zgody z ich treścią i wersją, data oraz skrót SHA-256 pliku wyniku. Dane z formularza są potrzebne, bo wynik jest zanonimizowany i bez nich nie wiemy, komu przesłać raport. Po udanej wysyłce plik jest usuwany z serwera klienta. Usługa odbioru dopisuje do niego numer zgłoszenia, czas odbioru, adres IP wysyłającego i wersję programu.

## Program uruchamiający (`BestAudit-<wersja>.exe`)

Kilkadziesiąt linii C# ([`src/Launcher/BestAudit.cs`](src/Launcher/BestAudit.cs)), kompilowanych w CI wbudowanym w Windows kompilatorem .NET Framework 4. W środku jest podpisany `BestAudit.ps1`. Po uruchomieniu exe:

1. prosi o uprawnienia administratora (okno Windows pokazuje wydawcę Best-IT) i przekazuje pulpit osoby, która kliknęła – na skrót,
2. zapisuje skrypt do `%TEMP%\BestAudit-<wersja>\BestAudit.ps1` (folder tymczasowy konta z uprawnieniami),
3. uruchamia `powershell.exe -NoProfile -ExecutionPolicy Bypass -File <ten plik> -Action Gui -Launcher <ścieżka exe>` – jak `Uruchom.bat`; parametry podane przy exe (np. `-Action Install -Days 5 -Yes`) przekazuje skryptowi zamiast `-Action Gui`,
4. przy rozpoczęciu pomiaru skrypt kopiuje się i exe do `C:\ProgramData\BestAudit`. Kopia exe zostaje tylko wtedy, gdy ma ważny podpis tego samego wydawcy co skrypt; skrót na pulpicie uruchamia ją, więc i przy powrocie Windows pokazuje Best-IT.

Exe nie łączy się z siecią i nie zmienia niczego poza tym, co robi skrypt.

## Jak sprawdzić, że paczka to ten kod

1. Paczki budują automatycznie GitHub Actions z tego repozytorium (`.github/workflows/ci.yml`). Przy każdym wydaniu powstają pliki `.sha256`.
2. `Get-FileHash .\BestAudit-<wersja>.exe -Algorithm SHA256` (albo `.zip`) musi dać ten sam skrót.
3. `BestAudit-<wersja>.exe` i `BestAudit.ps1` mają podpis Authenticode Best-IT (certyfikat z Azure Artifact Signing, ze znacznikiem czasu):
   `Get-AuthenticodeSignature .\BestAudit-<wersja>.exe | Format-List Status, SignerCertificate` – `Status` musi być `Valid`, a wystawca certyfikatu to Best-IT Sp. z o.o. To samo dla `BestAudit.ps1` z ZIP albo z `%TEMP%\BestAudit-<wersja>\`.
   Podpis skryptu działa też przy polityce `AllSigned`. Każda zmiana w pliku, nawet jednego znaku, unieważnia podpis.
4. Poza blokiem podpisu na końcu (`# SIG # Begin signature block`) `BestAudit.ps1` jest identyczny z plikiem w repozytorium dla danego tagu.

## Planowane (przed udostępnieniem publicznym)

- publiczne repozytorium i poświadczenie pochodzenia paczki (artifact attestation),
- niezależny przegląd kodu przez firmę zewnętrzną, z raportem w repozytorium.

## Zgłaszanie problemów

Best-IT Sp. z o.o., tel. +48 61 679 16 00.
