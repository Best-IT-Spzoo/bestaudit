# Ścieżka użytkownika – przegląd odporności na błędy

Cel: osoba nietechniczna (właściciel biura, księgowa) wykonuje pomiar poprawnie bez pomocy. Przegląd wersji 1.2 (konsola) wykazał 12 miejsc, w których mogła utknąć. Wersja 1.3 zamyka 9 z nich; 3 wymagają decyzji lub działań poza kodem.

## Etapy

| # | Etap | Co mogło pójść źle (1.2) | Jak jest teraz (1.3) | Stan |
|---|---|---|---|---|
| 1 | Pobranie | ZIP z plikiem `.bat` w załączniku e-mail bywa blokowany przez Gmail/Outlook | paczkę wysyłamy linkiem (Nextcloud / wydanie GitHub), nie załącznikiem | ✅ procedura |
| 2 | Wypakowanie | dwuklik w ZIP i uruchomienie `Uruchom.bat` z podglądu archiwum – skrypt nie istnieje, czerwony błąd | `Uruchom.bat` wykrywa uruchomienie z ZIP i mówi, jak wypakować | ✅ (1.5: exe nie wymaga wypakowania) |
| 3 | Ostrzeżenia Windows | „Windows ochronił ten komputer”, „Wydawca nieznany” – użytkownik przerywa | instrukcja opisuje każde ostrzeżenie słowo w słowo i co kliknąć | ✅ 1.5: podpisany `BestAudit-<wersja>.exe` – „Wydawca: nieznany” znika (wydawca: Best-IT). ⚠️ SmartScreen („Windows ochronił…”) może się jeszcze pojawiać przy pierwszych pobraniach nowej wersji, dopóki plik nie zbuduje reputacji |
| 4 | Uprawnienia | trzeba było wiedzieć o „Uruchom jako administrator”; zwykły dwuklik kończył się komunikatem o PowerShellu | program sam prosi o uprawnienia (okno „Tak/Nie” Windows). Odmowa → jasny komunikat i numer telefonu | ✅ |
| 5 | Konsola | czarne okno, menu z cyframi, „T/N” | okno z opisem po polsku, listą czasu pomiaru i jednym przyciskiem „Rozpocznij pomiar”. Konsola tylko dla administratorów (`-Action Menu`) i serwerów bez okien | ✅ |
| 6 | Hasło SQL | pytanie o „login SQL z rolą sysadmin” w konsoli | okno z wyjaśnieniem: kto zna hasło (serwisant InsERT, informatyk), że nie jest zapisywane, i przycisk „Pomiń” – pomiar rusza bez szczegółów bazy | ⚠️ bez hasła raport jest uboższy; serwisant powinien być pod telefonem |
| 7 | SQL na innym serwerze | użytkownik nie wie, czy tak jest | gdy na serwerze nie ma SQL, okno samo zaznacza opcję i podpowiada, gdzie znaleźć nazwę (okno logowania programu InsERT). Puste pole = pomiar i tak rusza | ✅ |
| 8 | Wybór czasu | trzeba było rozumieć, czemu 5 dni i dni 20–25 | domyślnie „5 dni roboczych (zalecane)” z jednym zdaniem wyjaśnienia | ✅ |
| 9 | Czekanie | niepewność, czy wylogowanie/restart coś psuje; skąd wiadomo, że już koniec | komunikat: „nic nie musisz robić, możesz się wylogować”, data końca na ekranie, pasek postępu | ✅ |
| 10 | Powrót po kilku dniach | trzeba było pamiętać, gdzie jest `Uruchom.bat` (często usunięty z Pobranych) | skrót „BestAudit” na pulpicie osoby, która uruchomiła pomiar, sam prosi o uprawnienia | ✅ |
| 11 | Wysłanie wyniku | trzeba było znaleźć `C:\ProgramData\BestAudit\WYNIK` (folder ukryty) i nie wysłać `mapa_baz.csv` | przycisk „Wyślij wynik do Best-IT” → formularz (firma, NIP, kontakt, liczba użytkowników, zgody) → program sam przesyła tylko ZIP i zgłoszenie do usługi odbioru Best-IT, a po wysyłce pokazuje numer zgłoszenia. Błędy w danych (NIP, e-mail) wyłapuje formularz. Bez internetu: komunikat, które 2 pliki wysłać e-mailem | ✅ (do sprawdzenia: wysyłka przez serwer proxy w firmie klienta) |
| 12 | Sprzątanie | uprawnienia w SQL zostają, jeśli nikt nie uruchomi „Odinstaluj” | przycisk „Odinstaluj” obok „Wyślij” w tym samym oknie; okno prowadzi: krok 1 wyślij, krok 2 odinstaluj | ✅ (zadanie harmonogramu i liczniki i tak znikają same) |

Na każdym ekranie i przy każdym błędzie widać numer pomocy Best-IT.

## Do zrobienia poza kodem

1. **Treść zgód i klauzuli** (`$Consents`, `$PrivacyNote` w `BestAudit.ps1`) – do przejrzenia przez prawnika razem z polityką prywatności best-it.pl.
2. ~~**Podpis kodu** (faza 2)~~ – 1.5: podpisany `BestAudit-<wersja>.exe` i `BestAudit.ps1` (Azure Artifact Signing).
3. ~~**Test na żywo** z osobą nietechniczną~~ – wykonany na wersji 1.3 (26.10.2026): przeszła cały proces bez uwag.

## Czego nie da się zabezpieczyć w kodzie

- Użytkownik bez hasła administratora Windows – potrzebny informatyk.
- Polityka `AllSigned` w domenie – blokuje niepodpisany skrypt (rozwiązuje podpis kodu).
- Antywirus kwarantannujący skrypt PowerShell – zgłoszenie fałszywego alarmu po podpisie kodu.
