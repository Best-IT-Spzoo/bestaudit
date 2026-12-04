<p align="center"><img src="assets/bestit-logo-pion.png" alt="Best-IT" width="200"></p>

# BestAudit

Pomiar obciążenia serwera.

Narzędzie [Best-IT](https://best-it.pl) do sprawdzenia, jak naprawdę pracuje serwer firmy lub biura rachunkowego, zanim przeniesiemy go do chmury (Best-Chmura). Przez kilka dni mierzy procesor, pamięć, dyski i bazy danych SQL Server. Na tej podstawie dobieramy serwer w chmurze: nie za mały i nie za drogi.

- Działa w tle, poniżej 1% obciążenia serwera.
- Zbiera **wyłącznie liczby**. Nie odczytuje dokumentów, danych z baz, nazw użytkowników ani komputerów.
- **Niczego nie wysyła sam.** Wynik wysyła do Best-IT osoba, która uruchomiła pomiar: klika **Wyślij** i podaje, komu przesłać raport.
- Cały kod jest w tym repozytorium: [`src/BestAudit/BestAudit.ps1`](src/BestAudit/BestAudit.ps1) (PowerShell, bez dodatkowych programów).

Pomoc: 
Umów uruchomienie przez formularz: [FORMULARZ](https://best-it.pl/analiza-serwera/)

Best-IT Sp. z o.o., tel. **+48 61 679 16 00**

---

## Dla osoby wykonującej pomiar

Nie trzeba znać się na komputerach. Całość odbywa się w okienku, bez wpisywania poleceń.

| Krok | Co robisz | Ile trwa |
|---|---|---|
| 1 | Pobierz plik `BestAudit-<wersja>.exe` z linku od Best-IT | 1 min |
| 2 | Kliknij go dwukrotnie, w oknie Windows kliknij **Tak** (wydawca: Best-IT) | 1 min |
| 3 | Kliknij **Rozpocznij pomiar** i zamknij okno | 1 min |
| … | Pracuj normalnie przez 5 dni roboczych. Możesz się wylogować i restartować serwer | – |
| 4 | Kliknij skrót **BestAudit** na pulpicie → **Wyślij wynik do Best-IT**, wpisz dane firmy i kliknij **Wyślij** | 3 min |
| 5 | W tym samym oknie kliknij **Odinstaluj** | 1 min |

Program jest podpisany cyfrowo przez Best-IT. Przy pierwszych pobraniach nowej wersji Windows może jeszcze pokazać „System Windows ochronił ten komputer” – kliknij **Więcej informacji**, sprawdź, że wydawcą jest Best-IT, i **Uruchom mimo to**.

Wersja dla informatyków: `BestAudit-<wersja>.zip` (kod + `Uruchom.bat`), instrukcja w [`src/BestAudit/INSTRUKCJA.txt`](src/BestAudit/INSTRUKCJA.txt).

## Dla informatyka klienta

Program działa z uprawnieniami **SYSTEM**, więc masz prawo dokładnie wiedzieć, co wpuszczasz.

- **[SECURITY.md](SECURITY.md)** – co dokładnie program zmienia, jakie uprawnienia nadaje w SQL Server, jakie połączenia sieciowe nawiązuje i jak wszystko cofnąć.
- **[docs/format-danych.md](docs/format-danych.md)** – co jest w wysyłanym pliku ZIP, plik po pliku. Przed wysłaniem możesz go otworzyć i sprawdzić.
- **Weryfikacja paczki:** porównaj skrót SHA256 pobranego pliku z plikiem `.sha256` z wydania: `Get-FileHash .\BestAudit-<wersja>.exe`.
- **Podpis cyfrowy:** `BestAudit-<wersja>.exe` i `BestAudit.ps1` są podpisane certyfikatem Best-IT: `Get-AuthenticodeSignature .\BestAudit-<wersja>.exe` musi zwrócić `Valid`. `BestAudit.exe` to tylko program uruchamiający skrypt – z tego samego kodu ([`src/Launcher`](src/Launcher)). Szczegóły: [SECURITY.md](SECURITY.md).
- **Dziennik programu:** `C:\ProgramData\BestAudit\dane\log.txt` (w oknie: **Pokaż logi**) – kroki instalacji, próbki i błędy, bez nazw baz i komputerów. Stan w konsoli: `BestAudit.exe -Action Status`.
- **Testy i analiza kodu** uruchamiają się automatycznie przy każdej zmianie (GitHub Actions: PSScriptAnalyzer, testy w Windows PowerShell 5.1 i PowerShell 7).

### Wymagania

Windows Server 2012 R2 lub nowszy (także Windows 10/11), PowerShell 4.0+, konto administratora, ok. 200 MB na dysku C:. Serwer w wersji Core (bez okien) – tryb konsolowy: `Uruchom.bat` sam przełączy się na menu tekstowe.

### Uruchamianie bez okna (dla administratorów)

```powershell
# 5 dni od teraz, bez pytań
powershell -ExecutionPolicy Bypass -File .\BestAudit.ps1 -Action Install -Days 5 -Yes
# własne daty (czas serwera)
... -Action Install -Start '2026-11-20 06:00' -End '2026-11-26 20:00' -Yes
# bazy SQL na osobnym serwerze (uruchom na serwerze z programami)
... -Action Install -Days 5 -SqlServer 'SERWERSQL\MSSQL'
# administrator Windows nie jest administratorem SQL
... -Action Install -Days 5 -SqlUser sa        # hasło pytane, nigdy zapisywane
# menu tekstowe zamiast okna, stan, zakończenie, odinstalowanie
... -Action Menu | Status | Stop | Uninstall
```

Opcje: `-Days 1..60`, `-NoSql` (bez SQL), `-LatencyTarget 'host:port,host:port'` (domyślnie `google.com:443` – jakość łącza i `chmura.b24.best-it.pl:443` – droga do serwerowni Best-IT).

## Układy z SQL Server

| Układ | Co robi BestAudit |
|---|---|
| Kilka instancji na jednym serwerze (`SERWER\INSERTGT`, `SERWER\INSERTNEXO`, `SERWER\PLATNIK`) | wykrywa wszystkie automatycznie, każda w raporcie osobno |
| Programy i SQL na dwóch serwerach | uruchamiasz na serwerze z programami i podajesz nazwę serwera SQL. Procesor i pamięć serwera SQL odczytujemy z SQL Server, dysk – z czasów odpowiedzi plików baz |

## Struktura repozytorium

| Ścieżka | Zawartość |
|---|---|
| `src/BestAudit/` | to, co trafia do klienta: `BestAudit.ps1`, `Uruchom.bat`, `INSTRUKCJA.txt` |
| `server/` | usługa odbioru wyników (`audyt.b24.best-it.pl`, Go, kontener) – przyjmuje wysyłkę z programu |
| `tests/` | testy logiki, test wysyłki od początku do końca (`tests/e2e/`), ustawienia PSScriptAnalyzer |
| `docs/` | format danych, przegląd ścieżki użytkownika, wdrożenie usługi odbioru |
| `.github/workflows/ci.yml` | testy, analiza kodu, budowa paczki ZIP + SHA256, wydania |

Raport dla klienta generuje osobne narzędzie wewnętrzne Best-IT (nie jest częścią tego repozytorium).

Historia zmian: [CHANGELOG.md](CHANGELOG.md).
