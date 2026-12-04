package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeNC udaje WebDAV Nextclouda i zapamiętuje, co dostał.
type fakeNC struct {
	mu    sync.Mutex
	calls []string
	files map[string][]byte
	fail  bool
	quota string // quota-available-bytes w odpowiedzi na PROPFIND
}

func (f *fakeNC) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if u, p, _ := r.BasicAuth(); u != "tech" || p != "haslo" {
		w.WriteHeader(401)
		return
	}
	if f.fail {
		w.WriteHeader(500)
		return
	}
	f.calls = append(f.calls, r.Method+" "+r.URL.Path)
	if r.Method == "PROPFIND" {
		w.WriteHeader(207)
		fmt.Fprintf(w, `<?xml version="1.0"?><d:multistatus xmlns:d="DAV:"><d:response><d:href>%s</d:href><d:propstat><d:prop>`+
			`<d:quota-available-bytes>%s</d:quota-available-bytes></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>`,
			r.URL.Path, f.quota)
		return
	}
	if r.Method == "PUT" {
		b := new(bytes.Buffer)
		b.ReadFrom(r.Body)
		f.files[r.URL.Path] = b.Bytes()
	}
	w.WriteHeader(201)
}

func testServer(t *testing.T) (*server, *fakeNC) {
	nc := &fakeNC{files: map[string][]byte{}, quota: strconv.FormatInt(4<<30, 10)}
	ts := httptest.NewServer(nc)
	t.Cleanup(ts.Close)
	s := newServer(config{NCURL: ts.URL, NCUser: "tech", NCPassword: "haslo", NCDir: "BestAudit-wyniki",
		MaxBytes: 1 << 20, PerIPHour: 3, PerNIPDay: 2, TotalDay: 100, Parallel: 2, MinFree: 500 << 20})
	return s, nc
}

func bestAuditZip(t *testing.T, manifest string) []byte {
	b := new(bytes.Buffer)
	zw := zip.NewWriter(b)
	if manifest != "" {
		w, _ := zw.Create("manifest.json")
		w.Write([]byte(manifest))
	}
	w, _ := zw.Create("perf_000001.csv")
	w.Write([]byte("a,b\n1,2\n"))
	zw.Close()
	return b.Bytes()
}

const goodManifest = "\xef\xbb\xbf{\"wersja_skryptu\":\"1.6\",\"host_id\":\"abcdef123456\"}" // BOM jak z Set-Content -Encoding UTF8

func submission(zipData []byte, mod func(map[string]any)) []byte {
	sum := sha256.Sum256(zipData)
	m := map[string]any{"firma": "Biuro", "nip": "526-025-09-95", "osoba": "Jan", "email": "jan@biuro.pl", "telefon": "+48 600 100 200",
		"wersja_skryptu": "1.6", "plik_wyniku": "BestAudit_abc_20261103.zip", "sha256_wyniku": hex.EncodeToString(sum[:]),
		"zgody": map[string]any{"raport": map[string]any{"zgoda": true, "tresc": "x"}}}
	if mod != nil {
		mod(m)
	}
	b, _ := json.Marshal(m)
	return append([]byte("\xef\xbb\xbf"), b...)
}

func post(s *server, ip string, sub, zipData []byte, hdr map[string]string) *httptest.ResponseRecorder {
	body := new(bytes.Buffer)
	mw := multipart.NewWriter(body)
	if sub != nil {
		w, _ := mw.CreateFormFile("zgloszenie", "zgloszenie.json")
		w.Write(sub)
	}
	if zipData != nil {
		w, _ := mw.CreateFormFile("wynik", "wynik.zip")
		w.Write(zipData)
	}
	mw.Close()
	r := httptest.NewRequest("POST", "/v1/wynik", body)
	r.Header.Set("Content-Type", mw.FormDataContentType())
	r.RemoteAddr = ip + ":5555"
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	s.handle(w, r)
	return w
}

func TestAccepted(t *testing.T) {
	s, nc := testServer(t)
	z := bestAuditZip(t, goodManifest)
	w := post(s, "203.0.113.5", submission(z, nil), z, nil)
	if w.Code != 201 || !strings.Contains(w.Body.String(), `"ok":true`) {
		t.Fatalf("kod %d: %s", w.Code, w.Body)
	}
	if len(nc.calls) != 3 || !strings.HasPrefix(nc.calls[0], "MKCOL /remote.php/dav/files/tech/BestAudit-wyniki/") || !strings.Contains(nc.calls[0], "_5260250995_") {
		t.Fatalf("zapis do Nextclouda: %v", nc.calls)
	}
	var zg, zf []byte
	for p, b := range nc.files {
		if strings.HasSuffix(p, "/zgloszenie.json") {
			zg = b
		}
		if strings.HasSuffix(p, "/BestAudit_abc_20261103.zip") {
			zf = b
		}
	}
	if !bytes.Equal(zf, z) {
		t.Fatal("ZIP zapisany niezmieniony")
	}
	var got map[string]any
	json.Unmarshal(zg, &got)
	if got["nip"] != "5260250995" || got["odbior"].(map[string]any)["ip"] != "203.0.113.5" {
		t.Fatalf("zgłoszenie: %s", zg)
	}
}

func TestRejected(t *testing.T) {
	z := bestAuditZip(t, goodManifest)
	cases := map[string]struct {
		sub, zip []byte
		want     string
	}{
		"zły NIP":            {submission(z, func(m map[string]any) { m["nip"] = "5260250994" }), z, "NIP"},
		"bez prośby":         {submission(z, func(m map[string]any) { m["zgody"] = map[string]any{} }), z, "prośby"},
		"zły e-mail":         {submission(z, func(m map[string]any) { m["email"] = "jan@biuro" }), z, "e-mail"},
		"inny plik":          {submission(z, nil), bestAuditZip(t, goodManifest+" "), "skrót"},
		"nie ZIP":            {submission([]byte("abc"), nil), []byte("abc"), "ZIP"},
		"bez manifestu":      {submission(bestAuditZip(t, ""), nil), bestAuditZip(t, ""), "manifest"},
		"obcy manifest":      {submission(bestAuditZip(t, `{"a":1}`), nil), bestAuditZip(t, `{"a":1}`), "BestAudit"},
		"brak wyniku":        {submission(z, nil), nil, "brak"},
		"zgłoszenie nieJSON": {[]byte("<x>"), z, "JSON"},
	}
	for name, c := range cases {
		s, nc := testServer(t)
		w := post(s, "203.0.113.9", c.sub, c.zip, nil)
		if w.Code != 400 || !strings.Contains(w.Body.String(), c.want) || len(nc.calls) != 0 {
			t.Errorf("%s: kod %d, %s, zapisy %v", name, w.Code, w.Body, nc.calls)
		}
	}
}

func TestLimits(t *testing.T) {
	s, _ := testServer(t)
	z := bestAuditZip(t, goodManifest)
	codes := []int{}
	for i := 0; i < 4; i++ {
		codes = append(codes, post(s, "198.51.100.1", submission(z, nil), z, nil).Code)
	}
	// NIP: 2/dzień, IP: 3/h -> 201, 201, 429 (NIP), 429 (IP)
	if codes[0] != 201 || codes[1] != 201 || codes[2] != 429 || codes[3] != 429 {
		t.Fatalf("kody %v", codes)
	}
	w := post(s, "198.51.100.1", submission(z, nil), z, nil)
	if w.Header().Get("Retry-After") == "" {
		t.Fatal("brak Retry-After")
	}
	other := submission(z, func(m map[string]any) { m["nip"] = "1132191233" })
	if c := post(s, "198.51.100.2", other, z, nil).Code; c != 201 {
		t.Fatalf("inny adres i NIP: %d", c)
	}
}

func TestTooLarge(t *testing.T) {
	s, nc := testServer(t)
	big := bytes.Repeat([]byte("x"), 2<<20)
	if c := post(s, "203.0.113.7", submission(big, nil), big, nil).Code; c != 413 || len(nc.calls) != 0 {
		t.Fatalf("kod %d", c)
	}
}

func TestStorageDown(t *testing.T) {
	s, nc := testServer(t)
	nc.fail = true
	z := bestAuditZip(t, goodManifest)
	if c := post(s, "203.0.113.8", submission(z, nil), z, nil).Code; c != 502 {
		t.Fatalf("kod %d", c)
	}
}

func TestMethod(t *testing.T) {
	s, _ := testServer(t)
	w := httptest.NewRecorder()
	s.handle(w, httptest.NewRequest("GET", "/v1/wynik", nil))
	if w.Code != 405 {
		t.Fatalf("kod %d", w.Code)
	}
}

func healthGet(s *server) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	s.healthz(w, httptest.NewRequest("GET", "/healthz", nil))
	return w
}

func TestHealth(t *testing.T) {
	cases := map[string]struct {
		mod  func(*server, *fakeNC)
		code int
		want string
	}{
		"działa":          {func(*server, *fakeNC) {}, 200, "ok\n"},
		"bez limitu":      {func(_ *server, nc *fakeNC) { nc.quota = "-3" }, 200, "ok\n"},
		"bez kwoty":       {func(_ *server, nc *fakeNC) { nc.quota = "" }, 200, "ok\n"},
		"mało miejsca":    {func(_ *server, nc *fakeNC) { nc.quota = strconv.Itoa(100 << 20) }, 503, "mało miejsca w Nextcloudzie: 100 MB"},
		"złe hasło":       {func(s *server, _ *fakeNC) { s.cfg.NCPassword = "zle" }, 503, "odrzuca konto techniczne (HTTP 401)"},
		"błąd Nextclouda": {func(_ *server, nc *fakeNC) { nc.fail = true }, 503, "Nextcloud: HTTP 500"},
		"niedostępny":     {func(s *server, _ *fakeNC) { s.cfg.NCURL = "http://127.0.0.1:1" }, 503, "Nextcloud niedostępny"},
	}
	for name, c := range cases {
		s, nc := testServer(t)
		c.mod(s, nc)
		w := healthGet(s)
		body := w.Body.String()
		// monitor szuka słowa "ok" – nie może go znaleźć w opisie błędu; adres Nextclouda nie wychodzi na zewnątrz
		if w.Code != c.code || !strings.Contains(body, c.want) || (c.code != 200 && strings.Contains(body, "ok")) ||
			strings.Contains(body, "127.0.0.1") || strings.Contains(body, "remote.php") {
			t.Errorf("%s: kod %d, %q", name, w.Code, body)
		}
	}
}

func TestHealthCache(t *testing.T) {
	s, nc := testServer(t)
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	for i := 0; i < 5; i++ {
		healthGet(s)
	}
	if len(nc.calls) != 1 || nc.calls[0] != "PROPFIND /remote.php/dav/files/tech/BestAudit-wyniki" {
		t.Fatalf("w ciągu minuty jedno sprawdzenie Nextclouda: %v", nc.calls)
	}
	nc.fail = true
	if w := healthGet(s); w.Code != 200 {
		t.Fatalf("w ciągu minuty zapamiętany wynik: %d", w.Code)
	}
	now = now.Add(healthTTL)
	if w := healthGet(s); w.Code != 503 {
		t.Fatalf("po minucie nowe sprawdzenie: %d", w.Code)
	}
	nc.fail = false
	now = now.Add(healthTTL)
	if w := healthGet(s); w.Code != 200 {
		t.Fatalf("Nextcloud wrócił: %d", w.Code)
	}
}

func TestClientIP(t *testing.T) {
	s, _ := testServer(t)
	_, n, _ := net.ParseCIDR("192.0.2.1/32")
	s.cfg.TrustedProxy = []*net.IPNet{n}
	ip := func(remote, xff string) string {
		r := httptest.NewRequest("POST", "/", nil)
		r.RemoteAddr = remote + ":1"
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		return s.clientIP(r)
	}
	if got := ip("203.0.113.1", "1.2.3.4"); got != "203.0.113.1" {
		t.Errorf("nagłówek od obcego nie liczy się: %s", got)
	}
	if got := ip("192.0.2.1", "1.2.3.4, 203.0.113.2"); got != "203.0.113.2" {
		t.Errorf("od proxy: ostatni obcy adres, %s", got)
	}
	if got := ip("192.0.2.1", ""); got != "192.0.2.1" {
		t.Errorf("proxy bez nagłówka: %s", got)
	}
}

func TestNIP(t *testing.T) {
	if !validNIP("5260250995") || validNIP("5260250994") || validNIP("123") || validNIP("526025099a") {
		t.Fatal("suma kontrolna NIP")
	}
}
