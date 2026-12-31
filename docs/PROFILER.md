# cloaker-profile: what does this app need, and what does it give away?

`tools/cloaker_profile.py` (stdlib only, run only against apps you own or are authorised to test).

| Mode | Use |
|---|---|
| `probe URL` | Hit the live unauthenticated surface N times: stable headers, framework/cookie/meta tells, digest-named asset paths, Shodan-style favicon hash. |
| `capture UPSTREAM` | Pass-through logging proxy (`--listen 8899`). Drive a real session through it (login, API calls with custom headers, uploads) and it records the custom request headers, cookies and meta the app really depends on, with provenance. |
| `scan DIR` | Read the app's source: framework, cookie names, custom headers it reads, meta tags/CSRF helpers in templates. |

Findings merge across runs (`--merge`). Each run writes to `--out` (default `cloaker-profile-out/`):

- `review.json`: every candidate field this run noticed (header/cookie/meta), each with a proposed
  disposition and a `confirm` slot (`null` by default). **Nothing here is applied automatically** --
  the heuristics are regex/traffic-based, not a real parser, so they find candidates, not policy.
  Edit `confirm` to `true` (pass through untouched) or `false` (leave it flagged for Cloaker's own
  camouflage/scrub -- the safe default) per field, then run:
  ```
  tools/cloaker_profile.py --out OUT apply
  ```
  to regenerate `declarations.json`/`cloaker.env` from only what was actually confirmed. Before the
  first `apply`, `declarations.json` is built straight from the raw heuristic instead, so there is
  still something to start from -- `report.md` says plainly that it is unreviewed.
- `declarations.json`: feed to the declaration layer (docs/DECLARATIONS.md): headers/meta that must pass untouched.
- `cloaker.env`: `CLOAKER_COOKIE_ALIASES` (fresh random aliases), `CLOAKER_KEEP_HEADERS`, and a
  `CLOAKER_MAX_BODY` suggestion from any upload limit the app itself declares (`client_max_body_size`,
  `MAX_CONTENT_LENGTH`, `upload_max_filesize`, ...) or that `capture` observed (a request the app
  accepted, or the smallest one it rejected -- a bound, not the exact limit).
- `report.md`: every finding with which mode saw it, the tells Cloaker cannot yet remove (now
  limited to the Rails ETag/cookie-value *shape*; the asset *path* digest is aliased automatically).

```
tools/cloaker_profile.py probe  https://app.internal
tools/cloaker_profile.py --merge scan ./app-source
tools/cloaker_profile.py --merge capture http://app.internal --seconds 120   # then use the app via :8899
```

Authenticated pages: Andrew's rule is that once a user is fully authenticated the surface no longer matters, so `probe` only covers what a stranger sees; `capture` covers the rest for dependencies only (what must pass), not for masking.
The generated scan is heuristic (regex, not a parser): review the output; it errs towards "pass through" (never breaks the app) over "mask".
