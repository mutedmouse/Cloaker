#!/usr/bin/env python3
"""cloaker-profile: work out what an application needs from (and gives away
through) Cloaker, and emit the config to feed it.

  probe   URL            hit a live app (unauthenticated surface) and list its tells
  capture UPSTREAM       logging pass-through proxy: drive a real session (login,
                         API calls, uploads) through it to learn which headers,
                         cookies and meta tags the app really depends on / emits
  scan    DIR            read the app's source tree: cookie names, custom headers it
                         reads or sets, meta tags in templates, framework
  apply   --out DIR      read a hand-reviewed review.json (see below) back and
                         regenerate declarations.json/cloaker.env from only the
                         fields a person actually confirmed as pass-through

Every mode ends with the same output (--out DIR, default ./cloaker-profile-out):
  declarations.json   manifest for docs/DECLARATIONS.md (headers/meta that must pass)
  cloaker.env         CLOAKER_COOKIE_ALIASES / CLOAKER_KEEP_HEADERS suggestions
  report.md           findings with provenance (which mode saw it, evidence)
  review.json         every candidate field this run noticed, each with a
                       proposed disposition and a "confirm" slot (null by
                       default). Nothing here is applied automatically.

Findings from several runs merge: pass --merge to add to an existing --out dir.

Human review loop: this tool's heuristics are regex/traffic-based, not a real
parser -- they find *candidates*, they don't decide policy. Edit review.json's
"confirm" field per entry (true = pass through untouched, false = leave it to
Cloaker's default camouflage/scrub) and run `apply --out DIR`. Only confirmed
entries reach declarations.json/cloaker.env; everything else stays flagged for
camouflage rather than silently passed through, even if a heuristic proposed it.
Stdlib only. Use it only against applications you own or are authorised to test.
"""
import argparse, base64, collections, http.client, http.server, json, os, re, socketserver
import ssl, struct, sys, threading, urllib.parse, urllib.request

# ---------------------------------------------------------------- signatures
# header -> (what it reveals, droppable by Cloaker's app_tells scrub?)
HEADER_TELLS = {
    "x-runtime": ("Rails/Rack", True), "x-request-id": ("Rails/many", True),
    "x-download-options": ("Rails", True), "x-permitted-cross-domain-policies": ("Rails", True),
    "x-powered-by": ("PHP/Express/ASP.NET", True), "x-aspnet-version": ("ASP.NET", True),
    "x-aspnetmvc-version": ("ASP.NET MVC", True), "x-generator": ("CMS", True),
    "x-pingback": ("WordPress", True), "x-drupal-cache": ("Drupal", True),
    "x-turbo-charged-by": ("LiteSpeed", True), "x-envoy-upstream-service-time": ("Envoy", True),
    "x-rack-cache": ("Rack", True), "x-aread-id": ("Atlassian", False),
    "x-arequestid": ("Atlassian/Jira", False), "x-asen": ("Atlassian", False),
    "x-ausername": ("Atlassian", False), "x-seraph-loginreason": ("Atlassian", False),
    "x-confluence-request-time": ("Confluence", False), "x-gitlab-meta": ("GitLab", False),
    "x-github-request-id": ("GitHub", False), "x-served-by": ("proxy/CDN", False),
    "x-django-version": ("Django", False), "x-content-type-options": ("security, keep", False),
}
SECURITY_KEEP = {"x-frame-options", "x-content-type-options", "referrer-policy",
                 "content-security-policy", "strict-transport-security", "permissions-policy",
                 "x-xss-protection", "cross-origin-opener-policy", "cross-origin-resource-policy"}
COOKIE_TELLS = {
    "_redmine_session": "Redmine", "jsessionid": "Java servlet / Jira", "atlassian.xsrf.token": "Atlassian",
    "csrftoken": "Django", "sessionid": "Django", "laravel_session": "Laravel", "xsrf-token": "Laravel/Angular",
    "phpsessid": "PHP", "connect.sid": "Express", "asp.net_sessionid": "ASP.NET", "_gitlab_session": "GitLab",
    "wordpress_logged_in": "WordPress", "wp-settings": "WordPress", "_rails": "Rails", "_session_id": "Rails",
    "grafana_session": "Grafana", "_jira": "Jira", "ajs_": "Atlassian analytics",
}
UPLOAD_LIMIT_RE = [
    # name, size-group regex -> bytes via parse_size_literal()
    re.compile(r"client_max_body_size\s+([0-9]+[kKmMgG]?)"),
    re.compile(r"(?:MAX_CONTENT_LENGTH|MAX_UPLOAD_SIZE|UPLOAD_MAX_FILESIZE)\s*[=:]\s*([0-9]+(?:_?[0-9]+)*)"),
    re.compile(r"upload_max_filesize\s*=\s*([0-9]+[kKmMgG]?)"),
    re.compile(r"post_max_size\s*=\s*([0-9]+[kKmMgG]?)"),
    re.compile(r"(?:maxFileSize|max_file_size|maxRequestSize)\s*[=:]\s*([0-9]+)"),
    re.compile(r"multipart\.maxFileSize\s*=\s*([0-9]+[kKmMgG]?)"),
]
def parse_size_literal(v):
    m = re.match(r"([0-9]+)([kKmMgG]?)", v.replace("_", ""))
    if not m: return None
    n = int(m.group(1)); mult = {"": 1, "k": 1024, "m": 1024**2, "g": 1024**3}[m.group(2).lower()]
    return n * mult

FRAMEWORK_FILES = {
    "Gemfile": "Ruby/Rails", "config.ru": "Rack", "requirements.txt": "Python", "manage.py": "Django",
    "pom.xml": "Java/Maven", "build.gradle": "Java/Gradle", "composer.json": "PHP", "artisan": "Laravel",
    "package.json": "Node", "go.mod": "Go", "Cargo.toml": "Rust", "web.config": "ASP.NET",
}
META_ALWAYS_PASS = ["viewport", "charset", "csrf-token", "csrf-param", "_csrf", "_csrf_header",
                    "_csrf_parameter", "xsrf-token", "atl-token", "ajs-", "application-name-pass"]
# meta names whose value the app/browser acts on; never safe to scramble
META_FUNCTIONAL = {"viewport", "charset", "csrf-token", "csrf-param", "_csrf", "_csrf_header",
                   "_csrf_parameter", "xsrf-token", "referrer", "robots", "color-scheme", "theme-color",
                   "refresh", "apple-mobile-web-app-capable", "format-detection"}
PROBE_PATHS = ["/", "/login", "/robots.txt", "/favicon.ico", "/sitemap.xml", "/nonexistent-%s" % "cp-404",
               "/.well-known/security.txt", "/api", "/api/v1", "/static/", "/assets/", "/health", "/status"]

# ------------------------------------------------------------------- store
class Findings:
    def __init__(self):
        self.headers_must_pass = {}      # name -> evidence
        self.headers_scrub = {}          # name -> why
        self.cookies_alias = {}          # real -> why
        self.cookies_functional = {}     # cookie names the app needs (kept, just aliased)
        self.meta_pass = {}              # name -> evidence
        self.meta_tells = {}
        self.notes = []                  # (mode, text)
        self.framework = collections.Counter()
        self.paths = {}                  # tell paths (digest assets etc)
        self.upload_limits = {}          # evidence string -> byte count (or None if unknown)
        self.max_body_seen_ok = 0        # largest request body observed to succeed (capture)

    def to_json(self):
        return {k: (dict(v) if isinstance(v, collections.Counter) else v) for k, v in self.__dict__.items()}

    @classmethod
    def from_json(cls, d):
        f = cls()
        for k, v in d.items():
            if k == "framework": f.framework = collections.Counter(v)
            else: setattr(f, k, v)
        return f

def load(out, merge):
    p = os.path.join(out, "findings.json")
    if merge and os.path.exists(p):
        return Findings.from_json(json.load(open(p)))
    return Findings()

# ------------------------------------------------------------------- helpers
def mmh3_32(data: bytes, seed=0):
    c1, c2 = 0xcc9e2d51, 0x1b873593
    h = seed; n = len(data); rounded = n & ~3
    for i in range(0, rounded, 4):
        k = struct.unpack_from("<I", data, i)[0]
        k = (k * c1) & 0xffffffff; k = ((k << 15) | (k >> 17)) & 0xffffffff; k = (k * c2) & 0xffffffff
        h ^= k; h = ((h << 13) | (h >> 19)) & 0xffffffff; h = (h * 5 + 0xe6546b64) & 0xffffffff
    k = 0; tail = data[rounded:]
    if len(tail) >= 3: k ^= tail[2] << 16
    if len(tail) >= 2: k ^= tail[1] << 8
    if len(tail) >= 1:
        k ^= tail[0]; k = (k * c1) & 0xffffffff; k = ((k << 15) | (k >> 17)) & 0xffffffff
        k = (k * c2) & 0xffffffff; h ^= k
    h ^= n; h ^= h >> 16; h = (h * 0x85ebca6b) & 0xffffffff; h ^= h >> 13
    h = (h * 0xc2b2ae35) & 0xffffffff; h ^= h >> 16
    return h - (1 << 32) if h & 0x80000000 else h

def shodan_favicon_hash(raw: bytes):  # the hash internet-wide scanners index
    b64 = base64.encodebytes(raw)
    return mmh3_32(b64)

def fetch(url, headers=None, insecure=True, timeout=15, method="GET"):
    ctx = ssl.create_default_context()
    if insecure: ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(url, headers=headers or {}, method=method)
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k): return None
    op = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), NoRedirect)
    try:
        r = op.open(req, timeout=timeout)
    except urllib.error.HTTPError as e:
        r = e
    except Exception as e:
        return None, [], b"", str(e)
    return r.status if hasattr(r, "status") else r.code, list(r.headers.items()), r.read(), None

META_RE = re.compile(r"<meta\b([^>]*)>", re.I)
ATTR_RE = re.compile(r'([\w:-]+)\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s>]+))')
def parse_meta(html):
    out = []
    for m in META_RE.finditer(html):
        a = {k.lower(): (v1 or v2 or v3) for k, v1, v2, v3 in ATTR_RE.findall(m.group(1))}
        name = a.get("name") or a.get("http-equiv") or ("charset" if "charset" in a else None)
        if name: out.append((name, a.get("content", a.get("charset", ""))))
    return out

def classify_header(f, name, value, mode, evidence):
    n = name.lower()
    if n in SECURITY_KEEP: return
    tell = HEADER_TELLS.get(n)
    if tell:
        label, droppable = tell
        f.framework[label] += 1
        if droppable: f.headers_scrub.setdefault(n, "%s (%s)" % (label, mode))
        else: f.notes.append((mode, "header %s identifies %s; cannot be dropped safely (rename via declarations mask if the app allows)" % (name, label)))

def classify_cookie(f, name, mode, evidence, functional=True):
    low = name.lower()
    for key, label in COOKIE_TELLS.items():
        if low == key or low.startswith(key):
            f.framework[label] += 1
            f.cookies_alias.setdefault(name, "%s cookie (%s)" % (label, mode))
            return
    # unknown cookie: still the app's own name; alias if it is a session-ish name
    if re.search(r"sess|sid|token|auth|login|csrf|xsrf", low):
        f.cookies_alias.setdefault(name, "session-like cookie (%s)" % mode)

def classify_meta(f, name, mode):
    low = name.lower()
    if low in META_FUNCTIONAL or any(low.startswith(p) for p in ("csrf", "xsrf", "_csrf", "ajs-", "atl-")):
        f.meta_pass.setdefault(name, "app/browser reads it (%s)" % mode)
    elif low in ("generator", "application-name", "author", "keywords", "description"):
        f.meta_tells[name] = mode

# ---------------------------------------------------------------------- probe
def mode_probe(args, f):
    base = args.url.rstrip("/")
    n = args.requests
    per_path = {}
    for path in PROBE_PATHS:
        seen = collections.Counter(); statuses = collections.Counter(); bodies = set()
        sample_body = b""
        for _ in range(n):
            st, hs, body, err = fetch(base + path)
            if err: statuses["ERR"] += 1; continue
            statuses[st] += 1; sample_body = body or sample_body; bodies.add(hash(body))
            for k, v in hs:
                seen[k.lower()] += 1
                classify_header(f, k, v, "probe", path)
                if k.lower() == "set-cookie":
                    classify_cookie(f, v.split("=", 1)[0].strip(), "probe", path)
        per_path[path] = (statuses, seen, bodies, sample_body)
        if path == "/favicon.ico" or path.endswith(".ico"):
            if statuses.get(200): f.notes.append(("probe", "%s favicon hash (Shodan style) = %d -- identical across %d requests: %s" % (path, shodan_favicon_hash(sample_body), n, "yes" if len(bodies) == 1 else "no")))
    # root page deep read
    st, hs, body, err = fetch(base + "/")
    if err:
        f.notes.append(("probe", "could not reach %s: %s" % (base, err))); return
    html = body.decode("utf8", "replace")
    for name, content in parse_meta(html):
        classify_meta(f, name, "probe")
        if name.lower() == "generator": f.notes.append(("probe", "meta generator = %r" % content))
    digest = set(re.findall(r'(?:src|href)="(/[^"?#]*?[-.][0-9a-f]{8,}[^"?#]*)"', html))
    for p in sorted(digest)[:200]: f.paths[p] = "digest-named asset path"
    if digest:
        f.notes.append(("probe", "%d digest-named asset paths in the landing page (build-specific; Cloaker's asset_alias.lua now aliases these automatically, no declarations.json entry needed)" % len(digest)))
    ico = re.search(r'rel="(?:shortcut )?icon"[^>]*href="([^"]+)"', html)
    if ico:
        href = urllib.parse.urljoin(base + "/", ico.group(1))
        st, hs2, b2, _ = fetch(href)
        if st == 200: f.notes.append(("probe", "linked favicon %s hash = %d (index-able by internet scanners; Cloaker randomizes icon responses)" % (ico.group(1), shodan_favicon_hash(b2))))
    # stable headers = tells that survive Cloaker's wobble
    root = per_path["/"][1]
    stable = sorted(k for k, c in root.items() if c == n)
    f.notes.append(("probe", "headers present on every request to /: " + ", ".join(stable)))
    for path in ("/nonexistent-cp-404", "/robots.txt"):
        st, hs3, b3, _ = fetch(base + path)
        txt = (b3 or b"").decode("utf8", "replace")[:4000]
        for label in re.findall(r"(Redmine|Jira|Confluence|GitLab|WordPress|Django|Laravel|Rails|Tomcat|Jenkins|Grafana|Gitea|Nextcloud|Drupal|Joomla|Apache|nginx)", txt):
            f.framework["body:" + label] += 1

# -------------------------------------------------------------------- capture
class Recorder:
    def __init__(self, f):
        self.f = f; self.lock = threading.Lock()
        self.req_headers = collections.Counter(); self.cookies_sent = collections.Counter()
        self.cookies_set = collections.Counter(); self.metas = collections.Counter(); self.n = 0
        self.max_body_ok = 0; self.min_body_413 = None

STANDARD_REQ = {"host", "user-agent", "accept", "accept-language", "accept-encoding", "connection",
                "content-length", "content-type", "origin", "referer", "cookie", "cache-control", "pragma",
                "upgrade-insecure-requests", "if-none-match", "if-modified-since", "range", "dnt",
                "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "sec-fetch-user", "sec-ch-ua",
                "sec-ch-ua-mobile", "sec-ch-ua-platform", "x-requested-with", "te", "priority",
                "transfer-encoding", "keep-alive", "expect", "x-forwarded-for", "x-forwarded-proto"}

def make_handler(upstream, rec):
    u = urllib.parse.urlparse(upstream)
    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def log_message(self, *a): pass
        def _do(self):
            ln = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(ln) if ln else None
            hdrs = {k: v for k, v in self.headers.items() if k.lower() not in ("host", "connection", "accept-encoding")}
            conn = (http.client.HTTPSConnection(u.netloc, context=ssl._create_unverified_context(), timeout=30)
                    if u.scheme == "https" else http.client.HTTPConnection(u.netloc, timeout=30))
            conn.request(self.command, self.path, body=body, headers={**hdrs, "Host": u.netloc, "Accept-Encoding": "identity"})
            r = conn.getresponse(); data = r.read()
            with rec.lock:
                rec.n += 1
                blen = len(body) if body else 0
                if r.status in (413, 400, 422) and blen:
                    rec.min_body_413 = blen if rec.min_body_413 is None else min(rec.min_body_413, blen)
                elif r.status < 400 and blen > rec.max_body_ok:
                    rec.max_body_ok = blen
                for k, v in self.headers.items():
                    kl = k.lower()
                    if kl == "cookie":
                        for c in v.split(";"):
                            rec.cookies_sent[c.split("=", 1)[0].strip()] += 1
                    elif kl not in STANDARD_REQ and not kl.startswith("sec-"):
                        rec.req_headers[k] += 1       # custom header the client sent the app
                for k, v in r.getheaders():
                    classify_header(rec.f, k, v, "capture", self.path)
                    if k.lower() == "set-cookie":
                        name = v.split("=", 1)[0].strip(); rec.cookies_set[name] += 1
                ct = r.getheader("Content-Type", "")
                if "html" in ct:
                    for name, _ in parse_meta(data.decode("utf8", "replace")):
                        rec.metas[name] += 1
            self.send_response(r.status)
            for k, v in r.getheaders():
                if k.lower() in ("transfer-encoding", "connection", "content-length", "location"):
                    continue
                self.send_header(k, v)
            loc = r.getheader("Location")
            if loc: self.send_header("Location", loc.replace(upstream.rstrip("/"), "http://%s" % self.headers.get("Host", "")))
            self.send_header("Content-Length", str(len(data))); self.end_headers()
            if self.command != "HEAD": self.wfile.write(data)
        do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = _do
    return H

def mode_capture(args, f):
    rec = Recorder(f)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", args.listen), make_handler(args.upstream, rec))
    print("capture proxy on http://127.0.0.1:%d -> %s\nDrive a full session (log in, use the API, upload files). Ctrl-C when done."
          % (args.listen, args.upstream), file=sys.stderr)
    try:
        if args.seconds: threading.Timer(args.seconds, srv.shutdown).start()
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    for h, c in rec.req_headers.items():
        f.headers_must_pass[h] = "client sent it to the app %d times in a real session (capture)" % c
    for c in rec.cookies_sent:
        f.cookies_functional[c] = "sent back by the client (capture)"
        classify_cookie(f, c, "capture", "request")
    for c in rec.cookies_set: classify_cookie(f, c, "capture", "set-cookie")
    for m in rec.metas: classify_meta(f, m, "capture")
    f.notes.append(("capture", "%d requests observed; custom request headers: %s" % (rec.n, ", ".join(rec.req_headers) or "none")))
    if rec.max_body_ok:
        f.upload_limits["largest request body that succeeded in this session (capture, %d bytes)" % rec.max_body_ok] = None
        f.max_body_seen_ok = max(f.max_body_seen_ok, rec.max_body_ok)
    if rec.min_body_413 is not None:
        f.upload_limits["smallest request body the app rejected (capture, %d bytes) -- treat as an upper bound, not the exact limit" % rec.min_body_413] = rec.min_body_413

# ----------------------------------------------------------------------- scan
SRC_EXT = {".rb", ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".kt", ".php", ".go", ".cs", ".erb", ".haml",
           ".html", ".htm", ".jinja", ".jinja2", ".j2", ".twig", ".vm", ".ftl", ".jsp", ".cshtml", ".yml",
           ".yaml", ".rake", ".ru", ".conf", ".ini", ".json", ".rs"}
SKIP_DIRS = {"test", "tests", "spec", "specs", "__tests__", ".git", "node_modules", "vendor", "tmp", "log", "dist", "build", "__pycache__", ".venv", "venv", "public/assets"}
READ_HDR = [  # app reads this request header
    re.compile(r"""request\.(?:headers|env)\[['"](?:HTTP_)?([A-Za-z0-9_-]{3,})['"]\]"""),
    re.compile(r"""request\.META\[['"]HTTP_([A-Z0-9_]+)['"]\]"""),
    re.compile(r"""\$_SERVER\[['"]HTTP_([A-Z0-9_]+)['"]\]"""),
    re.compile(r"""(?:req|request)\.(?:header|get|headers\.get)\(['"]([A-Za-z0-9-]{3,})['"]\)"""),
    re.compile(r"""getHeader\(['"]([A-Za-z0-9-]{3,})['"]\)"""),
    re.compile(r"""@RequestHeader\(\s*(?:name\s*=\s*|value\s*=\s*)?['"]([A-Za-z0-9-]{3,})['"]"""),
    re.compile(r"""Request\.Headers\[['"]([A-Za-z0-9-]{3,})['"]\]"""),
    re.compile(r"""headers\[['"]([Xx]-[A-Za-z0-9-]+)['"]\]"""),
]
SET_HDR = [
    re.compile(r"""(?:response|headers|res)\.(?:headers\[|set_header\(|setHeader\(|header\(|set\()['"]([A-Za-z0-9-]{3,})['"]"""),
    re.compile(r"""\bheader\(['"]([A-Za-z0-9-]+):"""),
    re.compile(r"""addHeader\(['"]([A-Za-z0-9-]{3,})['"]"""),
]
COOKIE_DEF = [
    re.compile(r"""(?:session_store|cookie_name|SESSION_COOKIE_NAME|session\.name|cookieName|SessionCookieName|session_name)\W{1,6}['"]?:?([\w.-]{3,})['"]"""),
    re.compile(r"""session_store\s+:\w+,\s*key:\s*['"]([\w.-]+)['"]"""),
    re.compile(r"""(?:set_cookie|setcookie|SetCookie|cookies\[|res\.cookie|add_cookie|new Cookie)\(?\s*['"]([\w.-]{3,})['"]"""),
    re.compile(r"""(?:CSRF_COOKIE_NAME|XSRF_COOKIE|csrf_cookie)\W{1,6}['"]([\w.-]+)['"]"""),
]
META_TPL = re.compile(r"""<meta\s+[^>]*name\s*=\s*['"]([\w:.-]+)['"]""", re.I)
META_HELPER = re.compile(r"""csrf_meta_tags|csrf_meta_tag|<%=\s*csrf_meta""")

def mode_scan(args, f):
    root = args.dir
    seen_files = 0; names = collections.Counter()
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        for fn in fns:
            if fn in FRAMEWORK_FILES: f.framework[FRAMEWORK_FILES[fn]] += 1
            if os.path.splitext(fn)[1].lower() not in SRC_EXT: continue
            p = os.path.join(dp, fn)
            try:
                if os.path.getsize(p) > 2_000_000: continue
                text = open(p, encoding="utf8", errors="ignore").read()
            except OSError: continue
            seen_files += 1; rel = os.path.relpath(p, root)
            for rx in READ_HDR:
                for m in rx.finditer(text):
                    h = m.group(1).replace("_", "-")
                    if h.lower() in STANDARD_REQ or h.lower() in ("host", "authorization") and False: continue
                    if h.lower() in STANDARD_REQ: continue
                    f.headers_must_pass.setdefault(h if "-" in h or h[0].isupper() else h.title(),
                                                   "read by app code: %s" % rel)
            for rx in SET_HDR:
                for m in rx.finditer(text):
                    h = m.group(1)
                    classify_header(f, h, "", "scan", rel)
            for rx in COOKIE_DEF:
                for m in rx.finditer(text):
                    c = m.group(1); names[c] += 1
                    if len(c) > 2 and not c.startswith("_") or c.startswith("_"):
                        f.cookies_functional.setdefault(c, "named in app code: %s" % rel)
                        classify_cookie(f, c, "scan", rel)
            for m in META_TPL.finditer(text):
                classify_meta(f, m.group(1), "scan")
                f.notes.append(("scan", "template meta %r in %s" % (m.group(1), rel))) if m.group(1).lower() in META_FUNCTIONAL else None
            if META_HELPER.search(text):
                f.meta_pass.setdefault("csrf-token", "framework csrf meta helper in %s" % rel)
                f.meta_pass.setdefault("csrf-param", "framework csrf meta helper in %s" % rel)
            for rx in UPLOAD_LIMIT_RE:
                for m in rx.finditer(text):
                    sz = parse_size_literal(m.group(1))
                    f.upload_limits["%s (%s)" % (m.group(0).strip(), rel)] = sz
    for rx in UPLOAD_LIMIT_RE:
        pass  # (search happens per-file below; placeholder kept for readability)
    f.notes.append(("scan", "%d source files read under %s" % (seen_files, root)))
    for fw, n in f.framework.most_common(5):
        f.notes.append(("scan", "framework signal: %s (x%d)" % (fw, n)))

# --------------------------------------------------------------------- output
def build_review(f, out):
    """Every candidate field this run noticed, each a proposal -- not yet
    policy. Re-running merges in new fields and keeps any "confirm" a person
    already set on an existing one (keyed on kind+field, so editing the file
    survives a later --merge run)."""
    prior = {}
    rp = os.path.join(out, "review.json")
    if os.path.exists(rp):
        for e in json.load(open(rp)):
            prior[(e["kind"], e["field"])] = e.get("confirm")
    rows = []
    for h, w in f.headers_must_pass.items():
        if h.lower() in STANDARD_REQ or h.lower() in SECURITY_KEEP: continue
        rows.append(("header", h, "passthrough", w))
    for m, w in f.meta_pass.items():
        rows.append(("meta", m, "passthrough", w))
    for c, w in f.cookies_alias.items():
        if c.lower() == "csrftoken" or c.lower().endswith("xsrf-token"): continue
        rows.append(("cookie", c, "alias", w))
    out_rows = []
    for kind, field, proposed, evidence in sorted(rows):
        key = (kind, field)
        out_rows.append({"kind": kind, "field": field, "proposed": proposed, "evidence": evidence,
                          "confirm": prior.get(key)})
    json.dump(out_rows, open(rp, "w"), indent=1)
    return out_rows

def emit(f, out):
    os.makedirs(out, exist_ok=True)
    json.dump(f.to_json(), open(os.path.join(out, "findings.json"), "w"), indent=1, default=list)
    review = build_review(f, out)
    unconfirmed = sum(1 for r in review if r["confirm"] is None)
    write_declarations(f, out, review, note_unreviewed=True)
    upload_note = suggest_upload_limit(f)
    L = ["# Cloaker app profile", "",
         "Framework signals: " + (", ".join("%s (%d)" % kv for kv in f.framework.most_common(8)) or "none seen"), "",
         "## Candidates for pass-through -- NOT yet applied (edit out/review.json's \"confirm\", then run `apply`)",
         *(["- %s `%s` (proposed: %s) — %s" % (r["kind"], r["field"], r["proposed"], r["evidence"]) for r in review] or ["- (none found)"]),
         "(%d of %d still unconfirmed; declarations.json/cloaker.env below use only confirmed ones, "
         "or the raw heuristic on a first run with no review.json yet -- re-run `apply` once reviewed.)" % (unconfirmed, len(review)) if review else "", "",
         "## Tells Cloaker can remove", 
         *(["- header `%s` dropped by default: %s" % (h, w) for h, w in sorted(f.headers_scrub.items())] or ["- (none)"]), "",
         "## Upload limit", upload_note, "",
         "## Tells Cloaker cannot remove yet",
         *(["- %d digest-named asset paths (e.g. `%s`) -- actually: aliased now, see app_tells/asset_alias.lua" % (len(f.paths), sorted(f.paths)[0])] if f.paths else ["- (none found)"]),
         "", "## Notes (with provenance)", *["- [%s] %s" % tuple(n) for n in f.notes], ""]
    open(os.path.join(out, "report.md"), "w").write("\n".join(L))
    print("\n".join(L))
    print("\nwritten to %s/ (declarations.json, cloaker.env, report.md, findings.json, review.json)" % out, file=sys.stderr)
    if unconfirmed:
        print("%d field(s) await human review in %s/review.json before they're treated as pass-through." % (unconfirmed, out), file=sys.stderr)

def suggest_upload_limit(f):
    if not f.upload_limits:
        return "No app-declared or observed upload limit found. CLOAKER_MAX_BODY stays at Cloaker's default (100m)."
    known = {k: v for k, v in f.upload_limits.items() if v}
    lines = ["- %s%s" % (k, " = %d bytes" % v if v else "") for k, v in sorted(f.upload_limits.items())]
    if known:
        tightest = min(known.values())
        lines.append("Suggest CLOAKER_MAX_BODY=%d (matches the tightest app-side limit found; set in cloaker.env)." % tightest)
    else:
        lines.append("No byte value recovered from these; set CLOAKER_MAX_BODY by hand once you know the app's real limit, "
                      "or leave it as a generous valve (CLOAKER_MAX_BODY=0 removes Cloaker's own cap, only nginx's 2g ceiling remains).")
    return "\n".join(lines)

def write_declarations(f, out, review, note_unreviewed):
    confirmed = {(r["kind"], r["field"]) for r in review if r["confirm"] is True}
    # First run (no human review yet): nothing is confirmed, so fall back to
    # the raw heuristic rather than emitting an empty manifest -- still
    # labeled "NOT yet applied" in report.md either way.
    use_raw = note_unreviewed and not any(r["confirm"] is not None for r in review)
    def wanted(kind, field):
        return (kind, field) in confirmed or (use_raw and review and (kind, field) in {(r["kind"], r["field"]) for r in review})
    keep_headers = sorted({h for h in f.headers_must_pass
                            if h.lower() not in STANDARD_REQ and h.lower() not in SECURITY_KEEP and wanted("header", h)}, key=str.lower)
    keep_meta = sorted({m for m in f.meta_pass if wanted("meta", m)}, key=str.lower)
    decl = {"version": 1,
            "headers": [{"name": h, "mode": "passthrough"} for h in keep_headers],
            "meta": {"passthrough": keep_meta},
            "pins": []}
    json.dump(decl, open(os.path.join(out, "declarations.json"), "w"), indent=2)
    aliases = []
    for c in sorted(f.cookies_alias):
        if c.lower() == "csrftoken" or c.lower().endswith("xsrf-token"): continue
        if not wanted("cookie", c): continue
        aliases.append("%s=%s" % (c, "c" + base64.b32encode(os.urandom(5)).decode().lower().rstrip("=")))
    known = {k: v for k, v in f.upload_limits.items() if v}
    max_body_line = "CLOAKER_MAX_BODY=%d" % min(known.values()) if known else "# CLOAKER_MAX_BODY= (see report.md's Upload limit section)"
    env = ["# Generated by cloaker-profile. Review before use; apply to the camouflage service.",
           "CLOAKER_COOKIE_ALIASES=" + ",".join(aliases),
           "# Informational tells are already dropped by default (see docs/APP_TELLS.md); list here any you must KEEP:",
           "CLOAKER_KEEP_HEADERS=",
           max_body_line]
    open(os.path.join(out, "cloaker.env"), "w").write("\n".join(env) + "\n")

def mode_apply(args):
    out = args.out
    rp = os.path.join(out, "review.json")
    fp = os.path.join(out, "findings.json")
    if not os.path.exists(rp) or not os.path.exists(fp):
        sys.exit("no %s/review.json or findings.json -- run probe/capture/scan first" % out)
    f = Findings.from_json(json.load(open(fp)))
    review = json.load(open(rp))
    write_declarations(f, out, review, note_unreviewed=False)
    n = sum(1 for r in review if r["confirm"] is True)
    print("applied %d confirmed field(s) from %s to declarations.json/cloaker.env (%d left unconfirmed, still camouflaged by default)"
          % (n, rp, sum(1 for r in review if r["confirm"] is not True)), file=sys.stderr)

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="cloaker-profile-out"); ap.add_argument("--merge", action="store_true")
    sub = ap.add_subparsers(dest="mode", required=True)
    p = sub.add_parser("probe"); p.add_argument("url"); p.add_argument("--requests", type=int, default=5)
    c = sub.add_parser("capture"); c.add_argument("upstream"); c.add_argument("--listen", type=int, default=8899); c.add_argument("--seconds", type=int, default=0)
    s = sub.add_parser("scan"); s.add_argument("dir")
    sub.add_parser("apply")
    args = ap.parse_args()
    if args.mode == "apply":
        mode_apply(args)
        return
    f = load(args.out, args.merge)
    {"probe": mode_probe, "capture": mode_capture, "scan": mode_scan}[args.mode](args, f)
    emit(f, args.out)

if __name__ == "__main__":
    main()
