# Historia zmian

## 1.7 – 2026-12-04
- Pierwsze publiczne wydanie kodu. Program działa tak samo jak 1.6.1; zmienia się numer wersji i podpis plików.
- Usługa odbioru: `/healthz` sprawdza Nextclouda (logowanie konta technicznego, folder na wyniki, wolne miejsce – próg `MIN_FREE_MB`) zamiast samego działania procesu. Wynik zapamiętany na minutę; przy błędzie `503` z krótkim powodem, bez adresu Nextclouda.
- Dokumentacja usługi odbioru: ogólna instrukcja uruchomienia zamiast opisu infrastruktury Best-IT; przykładowe adresy w `server/.env.example` i `compose.yaml`.

## 1.6.1 – 2026-11-04 (do testu)
- **Adres usługi odbioru: `https://audyt.b24.best-it.pl/v1/wynik`.** 1.6 wysyłała na `audyt.best-it.pl`, który prowadzi przez Cloudflare na serwer strony www (odpowiedź 404), a nie do usługi odbioru – wysyłka z 1.6 nie dociera do Best-IT. Paczek 1.6 nie używać.
- Exe: wersja pliku z trzech części (`1.6.1` → `1.6.1.0`); wcześniej budowa dopisywała `.0.0` i przy trzech częściach kompilator odrzuciłby wersję.
- Test sprawdza adres usługi odbioru w programie.

## 1.6 – 2026-11-03 (do testu)
- **Wysyłka przez usługę odbioru Best-IT** (`https://audyt.best-it.pl/v1/wynik`) zamiast publicznego linku Nextcloud: jedno żądanie z wynikiem i zgłoszeniem. Usługa sprawdza limity (adres IP, NIP, dzienny), rozmiar, poprawność zgłoszenia, zgodność skrótu SHA-256 i to, że ZIP jest wynikiem BestAudit; dopiero wtedy zapisuje pliki u Best-IT. Program nie zawiera już adresu Nextclouda ani tokenu udostępnienia.
- Po wysyłce okno pokazuje **numer zgłoszenia** (też w dzienniku) – do podania przy kontakcie z Best-IT. Odmowa usługi pokazuje powód i propozycję wysyłki e-mailem.
- Nowe w repozytorium: `server/` – kod usługi (Go, tylko biblioteka standardowa) z testami i kontenerem; `docs/wdrozenie-odbioru.md` – wdrożenie na Proxmoxie. CI testuje usługę i całą drogę wysyłki w Windows PowerShell 5.1.

## 1.5 – 2026-11-02 (do testu)
- **Poprawka: „Odmowa dostępu do ścieżki …\mapa_baz.csv” (i `dane\log.txt`) przy ponownym uruchomieniu pomiaru** na serwerze, na którym był już wynik. `icacls … /inheritance:r /grant:r … /T` zostawiał plikom z poprzedniego pomiaru (mapa_baz.csv, log.txt, WYNIK, BestAudit.ps1/.exe) pustą listę uprawnień – nie mógł ich otworzyć nawet administrator. Teraz uprawnienia są ustawiane na folderze, a zawartość je dziedziczy (`icacls <folder>\* /reset /T`). Okno naprawia uprawnienia przy każdym otwarciu, więc pomaga też tam, gdzie wcześniejsza wersja już je zepsuła.
- Okno: po zakończonym pomiarze link **„Nowy pomiar – bez odinstalowania”** (np. 5 dni po 1-dniowym teście). Pokazuje wybór czasu; poprzedni wynik zostaje w `WYNIK`, a jeśli nie był wysłany, okno o tym uprzedza. „Wróć do wyniku” cofa widok bez zmian.
- Błąd zapisu dziennika nie przerywa już programu (wcześniej w oknie kończył się oknem wyjątku .NET), a nieudany odczyt `mapa_baz.csv` nie zostawia pustej mapy, która mogłaby nadpisać plik i zacząć numerację DB_xx od nowa.
- Skrót na pulpicie także wtedy, gdy uprawnienia administratora wpisał w oknie Windows ktoś inny (parametr `-Desktop` przekazywany przez UAC). Odinstalowanie usuwa skrót z tego pulpitu.
- Wysyłka: jeden adres (Nextcloud 29+), więc przy zablokowanym internecie okno czeka raz, nie dwa razy.
- CI: przebiegi na tej samej gałęzi idą po kolei – bez podwójnych szkiców wydania.
- **`BestAudit-<wersja>.exe`** – jeden plik do pobrania i dwukliku zamiast ZIP + `Uruchom.bat`: bez wypakowywania, Windows pokazuje wydawcę Best-IT. W środku podpisany `BestAudit.ps1`; parametry przekazuje skryptowi. ZIP zostaje dla informatyków.
- Nazwa programu: „BestAudit” (okno, okno uprawnień Windows, skrót na pulpicie; stary skrót „BestAudit – pomiar Best-IT” usuwa Odinstaluj). Logo i ikona Best-IT w oknie, w exe i na skrócie.
- Okno: instalacja pokazuje pasek postępu i w jednej linii, co właśnie robi (7 kroków; przy SQL – która instancja). Stan pomiaru odświeża się sam co 30 s (postęp, ostatnia próbka), bez przycisku „Odśwież”.
- Okno: przyciski mówią, co robią – „Zakończ pomiar wcześniej”, „Zamknij okno” – z dymkami i napisem, że zamknięcie okna nie przerywa pomiaru. Link „Pokaż logi” otwiera dziennik; błędy okna trafiają do dziennika ze śladem wywołań.
- Wysyłka: pola wymagane oznaczone *, błąd pod polem od razu po wpisaniu, „Wyślij” aktywny dopiero przy komplecie poprawnych danych.
- Wysyłka na Nextcloud z podpisem wysyłającego (`X-NC-Nickname`: NIP) – wymagany przez „prośbę o pliki” w Nextcloud 31+ (wcześniej HTTP 400). Przy błędzie komunikat i dziennik podają powód z odpowiedzi serwera.
- Wynik do wysłania e-mailem i „Pokaż plik wyniku”: kopia w folderze „BestAudit - wynik” na pulpicie (folder WYNIK jest tylko dla administratorów i Eksplorator zgłaszał „Odmowa dostępu”).
- Komunikat po instalacji: „POMIAR DZIAŁA w tle…” zamiast niejasnego „Stan: uruchom skrypt ponownie”.
- O uprawnienia administratora prosi exe, więc okno Windows pokazuje wydawcę Best-IT, a nie Windows PowerShell. Exe trafia do `C:\ProgramData\BestAudit` (tylko z ważnym podpisem Best-IT) i skrót na pulpicie uruchamia właśnie jego.
- `BestAudit.ps1` i exe podpisane cyfrowo (Authenticode, certyfikat Best-IT z Azure Artifact Signing, znacznik czasu). CI sprawdza podpisy w Windows PowerShell 5.1 i uruchamia exe przed wydaniem.
- CI: odświeżony szkic wydania wskazuje ostatni commit z main (wcześniej tag po „Publish” trafiał na commit, przy którym powstał szkic).

## 1.4 – 2026-10-22 (test wewnętrzny, bez wydania na GitHub)
- Skrót na pulpicie tylko osoby, która uruchomiła pomiar (było: wszyscy użytkownicy).
- Wysyłka wyniku z okna: formularz (firma, NIP, kontakt, liczba użytkowników), prośba o raport (wymagana) i osobne, dobrowolne zgody marketingowe e-mail i telefon. Program przesyła ZIP i `zgloszenie.json` na Nextcloud Best-IT; bez internetu – instrukcja wysłania e-mailem.

## 1.3 – 2026-10-22
- **Okno zamiast konsoli** (WinForms): opis, wybór czasu pomiaru, opcja SQL na innym serwerze, stan z paskiem postępu, przyciski Zakończ / Wyślij / Odinstaluj. Konsola: `-Action Menu`.
- Program sam prosi o uprawnienia administratora (UAC).
- `Uruchom.bat` wykrywa uruchomienie bez wypakowania ZIP.
- Skrót „BestAudit – pomiar Best-IT” na pulpicie do powrotu po zakończeniu pomiaru.
- Okno logowania do SQL z wyjaśnieniem i przyciskiem „Pomiń”.
- Gdy na serwerze nie ma SQL Server – podpowiedź o serwerze bazy danych.

## 1.2 – 2026-10-22
- SQL Server na osobnym serwerze (`-SqlServer`): konto komputera w domenie albo login `bestaudit` w grupie roboczej; `sql_host.csv`.
- Test opóźnienia do kilku celów: `google.com:443` i `chmura.b24.best-it.pl:443`.

## 1.1 – 2026-10-22
- Nazwa komputera usuwana z `perf_*.csv`, plik w UTF-8.
- Liczniki `Network Adapter(*)` i lista kart sieciowych.
- `wolumeny` zawsze jako lista; instrukcja: wysyłamy tylko ZIP.

## 1.0 – 2026-10-21
- Pierwsza wersja: liczniki Windows co 15 s, SQL i procesy co 5 min, pseudonimizacja baz, praca jako SYSTEM.
