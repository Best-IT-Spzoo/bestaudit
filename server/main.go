// BestAudit – usługa odbioru wyników (audyt.b24.best-it.pl).
//
// Program BestAudit wysyła tu jednym żądaniem POST /v1/wynik dwa pliki: wynik pomiaru (ZIP) i zgłoszenie
// z danymi kontaktowymi i zgodami (JSON). Usługa odsiewa nadużycia (limity, rozmiar, format) i dopiero
// poprawne zgłoszenia zapisuje do Nextclouda przez WebDAV kontem technicznym. Program klienta nie zna
// adresu Nextclouda ani żadnego hasła.
//
// Tylko biblioteka standardowa Go – do przejrzenia w jednym pliku.
package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

type config struct {
	Listen       string
	NCURL        string // np. https://nextcloud.example.pl
	NCUser       string
	NCPassword   string // hasło aplikacji konta technicznego
	NCDir        string // folder docelowy na koncie technicznym, np. BestAudit-wyniki
	MaxBytes     int64
	PerIPHour    int
	PerNIPDay    int
	TotalDay     int
	Parallel     int
	MinFree      int64        // /healthz zgłasza błąd, gdy na koncie technicznym zostaje mniej (bajty)
	TrustedProxy []*net.IPNet // tylko od nich przyjmujemy X-Forwarded-For
}

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func envInt(k string, def int) int {
	n, err := strconv.Atoi(env(k, strconv.Itoa(def)))
	if err != nil || n <= 0 {
		log.Fatalf("%s: oczekiwana liczba dodatnia", k)
	}
	return n
}

func loadConfig() config {
	c := config{
		Listen: env("LISTEN", ":8080"), NCURL: strings.TrimRight(env("NC_URL", ""), "/"),
		NCUser: env("NC_USER", ""), NCPassword: env("NC_PASSWORD", ""), NCDir: strings.Trim(env("NC_DIR", "BestAudit-wyniki"), "/"),
		MaxBytes: int64(envInt("MAX_MB", 50)) << 20, PerIPHour: envInt("LIMIT_IP_GODZINA", 6),
		PerNIPDay: envInt("LIMIT_NIP_DZIEN", 5), TotalDay: envInt("LIMIT_DZIEN", 200), Parallel: envInt("ROWNOLEGLE", 4),
		MinFree: int64(envInt("MIN_FREE_MB", 500)) << 20,
	}
	if c.NCURL == "" || c.NCUser == "" || c.NCPassword == "" {
		log.Fatal("brak NC_URL, NC_USER lub NC_PASSWORD")
	}
	for _, s := range strings.Split(env("TRUSTED_PROXY", ""), ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		if !strings.Contains(s, "/") {
			s += "/32"
		}
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			log.Fatalf("TRUSTED_PROXY: %v", err)
		}
		c.TrustedProxy = append(c.TrustedProxy, n)
	}
	return c
}

// limiter: stałe okno czasowe na klucz (IP, NIP, całość). Wystarcza na pojedynczą instancję usługi.
type limiter struct {
	mu   sync.Mutex
	win  time.Duration
	max  int
	hits map[string]*window
}

type window struct {
	start time.Time
	n     int
}

func newLimiter(win time.Duration, max int) *limiter {
	return &limiter{win: win, max: max, hits: map[string]*window{}}
}

// allow zwraca 0, gdy wolno, albo czas do końca okna.
func (l *limiter) allow(key string, now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	w := l.hits[key]
	if w == nil || now.Sub(w.start) >= l.win {
		if len(l.hits) > 100000 { // ochrona pamięci przy zalewie z wielu adresów
			for k, v := range l.hits {
				if now.Sub(v.start) >= l.win {
					delete(l.hits, k)
				}
			}
		}
		w = &window{start: now}
		l.hits[key] = w
	}
	if w.n >= l.max {
		return l.win - now.Sub(w.start)
	}
	w.n++
	return 0
}

type server struct {
	cfg              config
	byIP, byNIP, all *limiter
	slots            chan struct{}
	client           *http.Client
	now              func() time.Time

	hmu  sync.Mutex // stan Nextclouda dla /healthz: ostatnie sprawdzenie i jego wynik
	hAt  time.Time
	hErr error
}

func newServer(c config) *server {
	return &server{
		cfg: c, byIP: newLimiter(time.Hour, c.PerIPHour), byNIP: newLimiter(24*time.Hour, c.PerNIPDay),
		all: newLimiter(24*time.Hour, c.TotalDay), slots: make(chan struct{}, c.Parallel),
		client: &http.Client{Timeout: 5 * time.Minute}, now: time.Now,
	}
}

func (s *server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	trusted := func(a string) bool {
		ip := net.ParseIP(strings.TrimSpace(a))
		for _, n := range s.cfg.TrustedProxy {
			if ip != nil && n.Contains(ip) {
				return true
			}
		}
		return false
	}
	if !trusted(host) {
		return host
	}
	// od prawej: pierwszy adres, który nie jest naszym proxy – tego nie da się podrobić nagłówkiem
	hops := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		if h := strings.TrimSpace(hops[i]); h != "" && !trusted(h) {
			return h
		}
	}
	return host
}

type reply struct {
	OK   bool   `json:"ok"`
	ID   string `json:"id,omitempty"`
	Blad string `json:"blad,omitempty"`
}

func send(w http.ResponseWriter, code int, r reply) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(r)
}

func tooMany(w http.ResponseWriter, wait time.Duration, msg string) {
	w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
	send(w, http.StatusTooManyRequests, reply{Blad: msg})
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		send(w, http.StatusMethodNotAllowed, reply{Blad: "tylko POST"})
		return
	}
	ip, now := s.clientIP(r), s.now()
	if wait := s.byIP.allow(ip, now); wait > 0 {
		log.Printf("limit IP %s", ip)
		tooMany(w, wait, "Za dużo wysyłek z tego adresu. Spróbuj później albo wyślij wynik e-mailem.")
		return
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		w.Header().Set("Retry-After", "60")
		send(w, http.StatusServiceUnavailable, reply{Blad: "Usługa jest zajęta. Spróbuj za minutę."})
		return
	}
	if r.ContentLength > s.cfg.MaxBytes {
		send(w, http.StatusRequestEntityTooLarge, reply{Blad: "Plik jest za duży."})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxBytes)
	sub, zipData, err := readUpload(r)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			send(w, http.StatusRequestEntityTooLarge, reply{Blad: "Plik jest za duży."})
			return
		}
		log.Printf("odrzucone %s: %v", ip, err)
		send(w, http.StatusBadRequest, reply{Blad: err.Error()})
		return
	}
	if err := validate(sub, zipData); err != nil {
		log.Printf("odrzucone %s: %v", ip, err)
		send(w, http.StatusBadRequest, reply{Blad: err.Error()})
		return
	}
	nip := sub["nip"].(string)
	if wait := s.byNIP.allow(nip, now); wait > 0 {
		log.Printf("limit NIP %s z %s", nip, ip)
		tooMany(w, wait, "Wynik dla tego NIP-u był już dziś wysyłany kilka razy. Zadzwoń do Best-IT.")
		return
	}
	if wait := s.all.allow("*", now); wait > 0 { // liczone tylko poprawne zgłoszenia: chroni miejsce w Nextcloudzie
		log.Printf("limit dzienny usługi")
		tooMany(w, wait, "Usługa jest chwilowo przeciążona. Wyślij wynik e-mailem.")
		return
	}
	id := newID()
	sub["odbior"] = map[string]any{"id": id, "odebrano_utc": now.UTC().Format(time.RFC3339), "ip": ip, "klient_http": r.UserAgent()}
	if err := s.store(id, nip, now, sub, zipData); err != nil {
		log.Printf("BŁĄD zapisu %s: %v", id, err)
		send(w, http.StatusBadGateway, reply{Blad: "Nie udało się zapisać wyniku po stronie Best-IT. Wyślij go e-mailem."})
		return
	}
	log.Printf("przyjęte %s NIP %s z %s (%d B)", id, nip, ip, len(zipData))
	send(w, http.StatusCreated, reply{OK: true, ID: id})
}

// readUpload czyta multipart z częściami "zgloszenie" (JSON) i "wynik" (ZIP).
func readUpload(r *http.Request) (map[string]any, []byte, error) {
	mt, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "multipart/form-data" || params["boundary"] == "" {
		return nil, nil, errors.New("oczekiwany multipart/form-data")
	}
	mr := multipart.NewReader(r.Body, params["boundary"])
	var sub map[string]any
	var zipData []byte
	for {
		p, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, fmt.Errorf("uszkodzone żądanie: %w", err)
		}
		switch p.FormName() {
		case "zgloszenie":
			if sub != nil {
				return nil, nil, errors.New("podwójne zgłoszenie")
			}
			b, err := io.ReadAll(io.LimitReader(p, 64<<10+1))
			if err != nil {
				return nil, nil, err
			}
			if len(b) > 64<<10 {
				return nil, nil, errors.New("zgłoszenie za duże")
			}
			if err := json.Unmarshal(bytes.TrimPrefix(b, []byte("\xef\xbb\xbf")), &sub); err != nil || sub == nil {
				return nil, nil, errors.New("zgłoszenie nie jest poprawnym JSON")
			}
		case "wynik":
			if zipData != nil {
				return nil, nil, errors.New("podwójny wynik")
			}
			if zipData, err = io.ReadAll(p); err != nil {
				return nil, nil, err
			}
		default:
			return nil, nil, fmt.Errorf("nieznana część %q", p.FormName())
		}
	}
	if sub == nil || len(zipData) == 0 {
		return nil, nil, errors.New("brak zgłoszenia albo wyniku")
	}
	return sub, zipData, nil
}

var (
	reEmail    = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)
	reNonDigit = regexp.MustCompile(`\D`)
)

func validNIP(n string) bool {
	if len(n) != 10 || reNonDigit.MatchString(n) {
		return false
	}
	w, s := []int{6, 5, 7, 2, 3, 4, 5, 6, 7}, 0
	for i := 0; i < 9; i++ {
		s += w[i] * int(n[i]-'0')
	}
	return s%11 == int(n[9]-'0')
}

func str(m map[string]any, k string) string {
	v, _ := m[k].(string)
	return strings.TrimSpace(v)
}

// validate: te same zasady co formularz w programie + spójność z plikiem wyniku.
func validate(sub map[string]any, zipData []byte) error {
	for _, k := range []string{"firma", "osoba", "wersja_skryptu"} {
		if str(sub, k) == "" || len(str(sub, k)) > 300 {
			return fmt.Errorf("brak pola %s", k)
		}
	}
	nip := reNonDigit.ReplaceAllString(str(sub, "nip"), "")
	if !validNIP(nip) {
		return errors.New("nieprawidłowy NIP")
	}
	sub["nip"] = nip
	if e := str(sub, "email"); len(e) > 254 || !reEmail.MatchString(e) {
		return errors.New("nieprawidłowy e-mail")
	}
	if len(reNonDigit.ReplaceAllString(str(sub, "telefon"), "")) < 9 {
		return errors.New("nieprawidłowy telefon")
	}
	zg, _ := sub["zgody"].(map[string]any)
	raport, _ := zg["raport"].(map[string]any)
	if ok, _ := raport["zgoda"].(bool); !ok {
		return errors.New("brak prośby o raport")
	}
	sum := sha256.Sum256(zipData)
	if !strings.EqualFold(str(sub, "sha256_wyniku"), hex.EncodeToString(sum[:])) {
		return errors.New("skrót wyniku nie zgadza się ze zgłoszeniem")
	}
	return validateZip(zipData)
}

// validateZip: czy to wynik BestAudit (manifest.json z wersją i host_id), bez rozpakowywania całości.
func validateZip(b []byte) error {
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return errors.New("wynik nie jest plikiem ZIP")
	}
	if len(zr.File) > 2000 {
		return errors.New("za dużo plików w wyniku")
	}
	for _, f := range zr.File {
		if f.Name != "manifest.json" {
			continue
		}
		if f.UncompressedSize64 > 1<<20 {
			return errors.New("manifest za duży")
		}
		rc, err := f.Open()
		if err != nil {
			return errors.New("uszkodzony manifest")
		}
		defer rc.Close()
		mb, err := io.ReadAll(io.LimitReader(rc, 1<<20))
		if err != nil {
			return errors.New("uszkodzony manifest")
		}
		var m map[string]any
		if json.Unmarshal(bytes.TrimPrefix(mb, []byte("\xef\xbb\xbf")), &m) != nil || str(m, "wersja_skryptu") == "" || str(m, "host_id") == "" {
			return errors.New("to nie jest wynik BestAudit")
		}
		return nil
	}
	return errors.New("to nie jest wynik BestAudit (brak manifest.json)")
}

func newID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

var reSafe = regexp.MustCompile(`[^A-Za-z0-9._-]`)

// store zapisuje do Nextclouda: <NC_DIR>/<data>_<NIP>_<id>/{wynik.zip, zgloszenie.json}.
func (s *server) store(id, nip string, now time.Time, sub map[string]any, zipData []byte) error {
	base := s.cfg.NCURL + "/remote.php/dav/files/" + url.PathEscape(s.cfg.NCUser) + "/"
	dir := s.cfg.NCDir + "/" + now.UTC().Format("2006-01-02") + "_" + nip + "_" + id
	zipName := reSafe.ReplaceAllString(str(sub, "plik_wyniku"), "_")
	if zipName == "" || !strings.HasSuffix(strings.ToLower(zipName), ".zip") {
		zipName = "wynik.zip"
	}
	js, _ := json.MarshalIndent(sub, "", "  ")
	if err := s.dav("MKCOL", base+escPath(dir), nil, http.StatusCreated); err != nil {
		return err
	}
	if err := s.dav("PUT", base+escPath(dir+"/"+zipName), zipData, http.StatusCreated, http.StatusNoContent); err != nil {
		return err
	}
	return s.dav("PUT", base+escPath(dir+"/zgloszenie.json"), js, http.StatusCreated, http.StatusNoContent)
}

func escPath(p string) string {
	parts := strings.Split(p, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	return strings.Join(parts, "/")
}

func (s *server) dav(method, u string, body []byte, ok ...int) error {
	req, err := http.NewRequest(method, u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.SetBasicAuth(s.cfg.NCUser, s.cfg.NCPassword)
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	for _, c := range ok {
		if resp.StatusCode == c {
			return nil
		}
	}
	return fmt.Errorf("%s %s: HTTP %d", method, u[strings.Index(u, "/remote.php"):], resp.StatusCode)
}

// checkStorage przy starcie: konto techniczne i folder docelowy istnieją (MKCOL 405 = już jest).
func (s *server) checkStorage() error {
	base := s.cfg.NCURL + "/remote.php/dav/files/" + url.PathEscape(s.cfg.NCUser) + "/"
	return s.dav("MKCOL", base+escPath(s.cfg.NCDir), nil, http.StatusCreated, http.StatusMethodNotAllowed)
}

// healthTTL: jak długo /healthz podaje zapamiętany wynik. Adres jest publiczny, więc niezależnie od liczby
// zapytań Nextcloud dostaje od usługi najwyżej jedno sprawdzenie na minutę.
const healthTTL = time.Minute

// healthz: 200 "ok", gdy zapis do Nextclouda ma szansę się udać (logowanie konta technicznego, folder docelowy,
// wolne miejsce); inaczej 503 z krótkim powodem. Adres Nextclouda i ścieżki trafiają tylko do logu.
// Treść błędu nie zawiera "ok", więc monitor ze słowem kluczowym "ok" go nie przepuści.
func (s *server) healthz(w http.ResponseWriter, _ *http.Request) {
	err := s.health()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		fmt.Fprintf(w, "błąd: %v\n", err)
		return
	}
	_, _ = w.Write([]byte("ok\n"))
}

func (s *server) health() error {
	s.hmu.Lock()
	defer s.hmu.Unlock()
	now := s.now()
	if !s.hAt.IsZero() && now.Sub(s.hAt) < healthTTL {
		return s.hErr
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	detail, err := s.checkNC(ctx)
	switch { // do logu tylko zmiana stanu – nie co minutę
	case err != nil && (s.hErr == nil || s.hErr.Error() != err.Error()):
		log.Printf("healthz: %v (%s)", err, detail)
	case err == nil && s.hErr != nil:
		log.Printf("healthz: Nextcloud znowu przyjmuje zapis")
	}
	s.hAt, s.hErr = now, err
	return err
}

const propfindQuota = `<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:prop><d:quota-available-bytes/></d:prop></d:propfind>`

// checkNC: PROPFIND folderu docelowego kontem technicznym. Zwraca szczegóły do logu i błąd do pokazania publicznie.
func (s *server) checkNC(ctx context.Context) (string, error) {
	u := s.cfg.NCURL + "/remote.php/dav/files/" + url.PathEscape(s.cfg.NCUser) + "/" + escPath(s.cfg.NCDir)
	req, err := http.NewRequestWithContext(ctx, "PROPFIND", u, strings.NewReader(propfindQuota))
	if err != nil {
		return err.Error(), errors.New("zła konfiguracja usługi (NC_URL)")
	}
	req.Header.Set("Depth", "0")
	req.Header.Set("Content-Type", "application/xml; charset=utf-8")
	req.SetBasicAuth(s.cfg.NCUser, s.cfg.NCPassword)
	resp, err := s.client.Do(req)
	if err != nil {
		return err.Error(), errors.New("Nextcloud niedostępny")
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	where := fmt.Sprintf("PROPFIND %s: HTTP %d", "/remote.php/dav/files/"+s.cfg.NCUser+"/"+s.cfg.NCDir, resp.StatusCode)
	switch resp.StatusCode {
	case http.StatusMultiStatus:
	case http.StatusUnauthorized, http.StatusForbidden:
		return where, fmt.Errorf("Nextcloud odrzuca konto techniczne (HTTP %d)", resp.StatusCode)
	case http.StatusNotFound:
		return where, errors.New("brak folderu docelowego w Nextcloudzie")
	default:
		return where, fmt.Errorf("Nextcloud: HTTP %d", resp.StatusCode)
	}
	var ms struct {
		Free []string `xml:"response>propstat>prop>quota-available-bytes"`
	}
	if err := xml.Unmarshal(body, &ms); err != nil {
		return where + ": " + err.Error(), errors.New("Nextcloud: nieczytelna odpowiedź")
	}
	for _, f := range ms.Free { // ujemna wartość = bez limitu albo nieznana
		if n, err := strconv.ParseInt(strings.TrimSpace(f), 10, 64); err == nil && n >= 0 && n < s.cfg.MinFree {
			return fmt.Sprintf("wolne %d B, próg MIN_FREE_MB %d", n, s.cfg.MinFree>>20),
				fmt.Errorf("mało miejsca w Nextcloudzie: %d MB wolne", n>>20)
		}
	}
	return "", nil
}

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	cfg := loadConfig()
	s := newServer(cfg)
	if err := s.checkStorage(); err != nil {
		log.Fatalf("Nextcloud niedostępny lub złe dane konta: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/wynik", s.handle)
	mux.HandleFunc("/healthz", s.healthz)
	srv := &http.Server{
		Addr: cfg.Listen, Handler: mux, MaxHeaderBytes: 16 << 10,
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 15 * time.Minute, // wolne łącza klientów: 50 MB przy 1 Mb/s ≈ 7 min
		WriteTimeout: 16 * time.Minute, IdleTimeout: 60 * time.Second,
	}
	log.Printf("BestAudit odbiór: %s -> %s/%s (limity: IP %d/h, NIP %d/dzień, razem %d/dzień, max %d MB; healthz: min. %d MB wolne)",
		cfg.Listen, cfg.NCURL, cfg.NCDir, cfg.PerIPHour, cfg.PerNIPDay, cfg.TotalDay, cfg.MaxBytes>>20, cfg.MinFree>>20)
	log.Fatal(srv.ListenAndServe())
}
