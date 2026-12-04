# Format danych – co jest w pliku ZIP

Plik `C:\ProgramData\BestAudit\WYNIK\BestAudit_<id>_<data>.zip` to wynik pomiaru, który trafia do Best-IT. Obok niego program wysyła `…zgloszenie.json` z danymi z formularza wysyłki (firma, NIP, kontakt, zgody) – opis w [SECURITY.md](../SECURITY.md#co-trafia-do-best-it). Można go otworzyć w Eksploratorze Windows i obejrzeć każdy plik (CSV otwiera się w Excelu lub Notatniku).


Wszystkie CSV: UTF-8 z BOM, separator `,`, liczby z kropką, `ts_utc` w ISO 8601 UTC.

| Plik | Interwał | Kolumny / uwagi |
|---|---|---|
| `manifest.json` | – | okres, strefa Windows (`strefa`), `offset_min_teraz`, liczba próbek, instancje, wolumeny na koniec |
| `inventory.json` | start | OS, CPU (model, rdzenie, wątki, MHz), RAM, wolumeny (lista), dyski fizyczne (SSD/HDD, magistrala), karty sieciowe (opis, stan, Mb/s), role, liczba udziałów SMB, programy, SQL: wersja/edycja/max memory, `zdalna`, bazy (model odtwarzania, zgodność), backupy z 30 dni, `host` (rdzenie, RAM, wolumeny baz) |
| `perf_000001.csv` (+ kolejne po restarcie) | 15 s | format PDH, **UTF-8** (od 1.1; w 1.0 ANSI cp1250), nazwa komputera zastąpiona `\\SERWER\`. Nagłówki w **języku systemu** → mapowanie w `counters_map.csv` (`En`,`Local`). Czas **lokalny** (`MM/dd/yyyy HH:mm:ss.fff`). Sieć: `Network Interface` i `Network Adapter` – sumować instancje |
| `counters_map.csv` | – | angielska ↔ lokalna nazwa licznika |
| `proc.csv` | 5 min | `nazwa`, `typ` (`usl` sesja 0 / `uzt` sesje użytkowników), `n` procesów, `cpu_s` w interwale `dt_s`, `ram_mb` prywatna. Top 25 CPU ∪ top 25 RAM. Wiersz `__SESJE_UZYTKOWNIKOW__` = liczba sesji i suma ich CPU/RAM → **koszt sesji RDS** |
| `latency.csv` | 5 min | na każdy cel (`cel`): 3 połączenia TCP: `ok`, `bledy`, `min_ms`, `sr_ms` |
| `sql_host.csv` | 5 min | per instancja: `cpu` (rdzenie hosta SQL), `ram_mb`, `wolne_mb`, `cpu_sys` / `cpu_sys_max` / `cpu_sql` (% z ostatnich 5 min, bufor SCHEDULER_MONITOR) |
| `sql_io.csv` | 5 min | per plik bazy: odczyty/zapisy, bajty, stall ms – **liczniki narastające** |
| `sql_perf.csv` | 5 min | `licznik`, `wartosc`. **Narastające**: Batch Requests/sec, SQL Compilations/sec, Logins/sec, Page reads/writes/sec. **Chwilowe**: User Connections, Page life expectancy, Memory Grants Pending, Target/Total Server Memory (KB) |
| `sql_waits.csv` | 5 min | top 20 oczekiwań, **narastające** |
| `sql_sessions.csv` | 5 min | `program`, `sesje`, `hosty` (liczba unikalnych stacji), `aktywne` |
| `sql_dbsize.csv` | 1 h | `db`, `typ` (ROWS/LOG), `mb` przydziału |
| `sql_logspace.csv` | 1 h | `db`, `log_mb`, `uzycie_pct` |
| `sql_buffer.csv` | 30 min | `db`, `mb` w buforze = aktywny zbiór danych (pomijane przy RAM > 64 GB, chyba że Express) |
| `log.txt` | – | zdarzenia i błędy (nazwy baz już zamienione na symbole) |

**Zasada dla narastających:** delta między kolejnymi próbkami / `dt`; delta ujemna = restart SQL → odrzucić tę próbkę.

