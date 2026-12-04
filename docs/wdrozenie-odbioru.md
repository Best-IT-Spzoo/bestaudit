# Usługa odbioru wyników – jak działa i jak ją uruchomić

Usługa (`server/`, Go, tylko biblioteka standardowa) przyjmuje wyniki z programu BestAudit pod adresem
`https://audyt.b24.best-it.pl/v1/wynik`, sprawdza je i zapisuje do Nextclouda Best-IT kontem technicznym.
Program klienta nie zna adresu Nextclouda ani żadnego hasła.

```
BestAudit (u klienta) ──HTTPS──> reverse proxy (TLS) ──HTTP──> kontener odbior:8080 ──WebDAV──> Nextcloud
```

## Co sprawdza usługa, zanim cokolwiek zapisze

| Kontrola | Domyślnie | Odpowiedź |
|---|---|---|
| wysyłek z jednego adresu IP (także odrzuconych) | 6 na godzinę | 429 + `Retry-After` |
| rozmiar żądania | 50 MB | 413 |
| równoległych wysyłek | 4 | 503 |
| zgłoszenie: firma, osoba, NIP (suma kontrolna), e-mail, telefon, prośba o raport | – | 400 z powodem |
| skrót SHA-256 ze zgłoszenia = przesłany ZIP | – | 400 |
| ZIP zawiera `manifest.json` BestAudit (`wersja_skryptu`, `host_id`) | – | 400 |
| poprawnych wysyłek dla jednego NIP-u | 5 na dobę | 429 |
| poprawnych wysyłek razem (miejsce w Nextcloudzie) | 200 na dobę | 429 |

Powód odmowy wraca w odpowiedzi (`{"blad": "..."}`) i program pokazuje go w oknie. Każda odmowa i błąd zapisu
kończy się w programie propozycją wysyłki e-mailem, więc awaria usługi nie blokuje klienta.

Przyjęte zgłoszenie trafia do `NC_DIR/<data>_<NIP>_<id>/`: ZIP bez zmian i `zgloszenie.json` uzupełniony o
`odbior` (numer, czas, adres IP, wersja programu). Numer zgłoszenia program pokazuje klientowi.

## Uruchomienie

### 1. Nextcloud: konto techniczne

1. Osobny użytkownik tylko dla usługi (bez grup), **z limitem miejsca** – nadużycie nie zapełni serwera.
2. Hasło aplikacji tego użytkownika (Ustawienia osobiste → Bezpieczeństwo). Trafia do `.env`, nigdzie indziej.
3. Folder na wyniki (`NC_DIR`) udostępniony osobom, które obsługują zgłoszenia. Nie synchronizuj go na komputery –
   trafiają tam pliki od osób z zewnątrz. Zalecany skaner antywirusowy plików w Nextcloudzie.

### 2. Kontener

Dowolny host z Dockerem w sieci, z której widać Nextcloud (wystarczy 1 vCPU i 512 MB RAM):

```bash
git clone https://github.com/Best-IT-Spzoo/bestaudit.git && cd bestaudit/server
cp .env.example .env && chmod 600 .env && nano .env    # NC_URL, NC_USER, NC_PASSWORD, TRUSTED_PROXY
docker compose up -d --build
docker compose logs                  # "BestAudit odbiór: :8080 -> …"
curl -s http://127.0.0.1:8080/healthz   # ok
```

Przy starcie usługa sprawdza dostęp do Nextclouda (zakłada `NC_DIR`, jeśli go nie ma). Złe hasło albo brak
połączenia = kontener kończy pracę z opisem błędu w logu. Gdy `NC_URL` to publiczna nazwa, a z sieci kontenera
nie działa NAT zwrotny, odkomentuj w `compose.yaml` sekcję `extra_hosts`.

Obraz to sam plik wykonywalny (bez powłoki i systemu), działa jako zwykły użytkownik, z systemem plików tylko do odczytu
i bez uprawnień jądra (`cap_drop: ALL`).

### 3. Publiczny adres i TLS

Reverse proxy z certyfikatem TLS przekazuje **tylko** `/v1/wynik` i `/healthz` na `<adres-kontenera>:8080`
i dopisuje nagłówek `X-Forwarded-For`:

- limit treści żądania co najmniej 50 MB, czas oczekiwania na treść co najmniej 15 minut (wolne łącza klientów);
  np. w nginx: `client_max_body_size 60m; proxy_read_timeout 900s; proxy_send_timeout 900s;`,
- adres proxy **widziany z kontenera** wpisz w `.env` jako `TRUSTED_PROXY` – inaczej wszystkie wysyłki będą liczone
  jako jeden adres IP i limit „6 na godzinę” obejmie wszystkich klientów razem. Dopóki `TRUSTED_PROXY` jest pusty,
  log przy każdej wysyłce pokazuje właśnie ten adres (`przyjęte … z <adres>`),
- port 8080 kontenera dostępny tylko z reverse proxy (i z monitoringu).

## Sprawdzenie i monitoring

```bash
curl -s https://audyt.b24.best-it.pl/healthz            # ok
curl -s https://audyt.b24.best-it.pl/v1/wynik           # {"ok":false,"blad":"tylko POST"}
```

Pełną wysyłkę sprawdza BestAudit: krótki pomiar (1 dzień albo „Zakończ pomiar wcześniej”) → *Wyślij wynik do Best-IT*.
W `NC_DIR` pojawia się folder `<data>_<NIP>_<numer>`, a w oknie programu ten sam numer.
Logi: `docker compose logs -f` (bez danych osobowych poza adresem IP i NIP-em).

`/healthz` sprawdza to, czego potrzebuje zapis: logowanie konta technicznego, folder `NC_DIR` i wolne miejsce
(próg `MIN_FREE_MB`, domyślnie 500). Wynik jest zapamiętywany na minutę, więc Nextcloud dostaje najwyżej jedno
sprawdzenie na minutę, niezależnie od liczby zapytań. Odpowiedź: `200 ok` albo `503 błąd: <powód>`:

| Odpowiedź | Co zrobić |
|---|---|
| `Nextcloud odrzuca konto techniczne (HTTP 401)` | hasło aplikacji usunięte lub zmienione – nowe hasło do `.env`, `docker compose up -d` |
| `brak folderu docelowego w Nextcloudzie` | folder `NC_DIR` usunięty lub przeniesiony – restart kontenera go założy |
| `mało miejsca w Nextcloudzie: … MB wolne` | przenieś przejrzane zgłoszenia z `NC_DIR` albo zwiększ limit konta |
| `Nextcloud niedostępny`, `Nextcloud: HTTP 5xx` | awaria lub aktualizacja Nextclouda; szczegóły w `docker compose logs` |

Do monitoringu (np. Uptime Kuma) wystarczy słowo kluczowe `ok` na `/healthz`. Ścieżkę wysyłki sprawdzaj żądaniem
**GET** `/v1/wynik` (oczekiwane 405) – każde żądanie POST liczy się do limitu adresu IP.

## Aktualizacja

```bash
cd bestaudit && git pull && cd server && docker compose up -d --build
```

Limity są w pamięci usługi: restart je zeruje. Wystarcza to dla jednej instancji.
