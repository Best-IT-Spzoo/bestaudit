# Atrapa WebDAV Nextclouda do testu wysyłki (CI): przyjmuje MKCOL i PUT konta tech/haslo i zapisuje pliki w podanym folderze.
import base64, os, sys
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
ROOT = sys.argv[1]
class H(BaseHTTPRequestHandler):
    def auth(self):
        ok = self.headers.get('Authorization') == 'Basic ' + base64.b64encode(b'tech:haslo').decode()
        if not ok: self.send_response(401); self.end_headers()
        return ok
    def path_fs(self):
        from urllib.parse import unquote
        return os.path.join(ROOT, unquote(self.path.split('/remote.php/dav/files/tech/', 1)[1]))
    def do_MKCOL(self):
        if not self.auth(): return
        p = self.path_fs()
        if os.path.isdir(p): self.send_response(405)
        else: os.makedirs(p); self.send_response(201)
        self.end_headers()
    def do_PROPFIND(self):   # /healthz uslugi: logowanie, folder i wolne miejsce (-3 = bez limitu)
        if not self.auth(): return
        x = b'<?xml version="1.0"?><d:multistatus xmlns:d="DAV:"><d:response><d:propstat><d:prop><d:quota-available-bytes>-3</d:quota-available-bytes></d:prop></d:propstat></d:response></d:multistatus>'
        self.send_response(207 if os.path.isdir(self.path_fs()) else 404); self.send_header('Content-Length', str(len(x))); self.end_headers(); self.wfile.write(x)
    def do_PUT(self):
        if not self.auth(): return
        n = int(self.headers['Content-Length']); open(self.path_fs(), 'wb').write(self.rfile.read(n))
        self.send_response(201); self.end_headers()
ThreadingHTTPServer(('0.0.0.0', 18080), H).serve_forever()
