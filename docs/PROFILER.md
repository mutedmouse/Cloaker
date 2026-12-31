# cloaker-profile: what does this app need, and what does it give away?

`tools/cloaker_profile.py` (stdlib only, run only against apps you own or are authorised to test).

| Mode | Use |
|---|---|
| `probe URL` | Hit the live unauthenticated surface N times: stable headers, framework/cookie/meta tells, digest-named asset paths, Shodan-style favicon hash. |
| `capture UPSTREAM` | Pass-through logging proxy (`--listen 8899`). Drive a real session through it (login, API calls with custom headers, uploads) and it records the custom request headers, cookies and meta the app really depends on, with provenance. |
| `scan DIR` | Read the app's source: framework, cookie names, custom headers it reads, meta tags/CSRF helpers in templates. |

Findings merge across runs (`--merge`). Each run writes to `--out` (default `cloaker-profile-out/`):

- `declarations.json`: feed to the declaration layer (docs/DECLARATIONS.md): headers/meta that must pass untouched.
- `cloaker.env`: `CLOAKER_COOKIE_ALIASES` (fresh random aliases) and `CLOAKER_KEEP_HEADERS`.
- `report.md`: every finding with which mode saw it, plus the tells Cloaker cannot yet remove.

```
tools/cloaker_profile.py probe  https://app.internal
tools/cloaker_profile.py --merge scan ./app-source
tools/cloaker_profile.py --merge capture http://app.internal --seconds 120   # then use the app via :8899
```

Authenticated pages: Andrew's rule is that once a user is fully authenticated the surface no longer matters, so `probe` only covers what a stranger sees; `capture` covers the rest for dependencies only (what must pass), not for masking.
The generated scan is heuristic (regex, not a parser): review the output; it errs towards "pass through" (never breaks the app) over "mask".
