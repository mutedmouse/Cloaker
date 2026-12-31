# Cloaker vs a real app: Redmine audit (2026-12-31)

App: Redmine 6 (Rails/Puma, SQLite), the closest FOSS Jira equivalent. Strong, well-known signature: `_redmine_session` cookie, Rails security-header set, `x-request-id`/`x-runtime`, hashed `/assets/*` paths, a famous favicon, `/projects.atom`, `/issues.json`, etc.
Method: Redmine directly (plain HTTP) vs the same Redmine behind the Cloaker stack from main @1d31d17 (stream-router + 3 TLS profiles + camouflage, h2-patched OpenResty). 12 paths x 40 requests, scripted functional run (login, password change, project, issue with attachment, REST with X-Redmine-API-Key, feeds, CSV, 3MB upload), and a real Chromium run. No camouflage code was changed. ja4t-mangler/egress not exercised (ja4t image doesn't build in this sandbox).

## Masked well
- Server header: random pool (nginx/Apache/cloudflare/...), Redmine/Puma none anyway.
- Header order: a different order on nearly every response; header count 12-40 with unicode chaff.
- Body size/hash: 7.5KB direct vs 7.4-30KB, every response unique. Title: random, never "Redmine" / "Redmine 404 error".
- `<meta>` chaff reordered with random names; Redmine's meta description/keywords values replaced.
- Error body for 404/500 is camouflaged, the Redmine 404 page text is gone.
- JSON, feeds, CSV, attachments, Range, HEAD, conditional GET all still correct.

## Still identifies the app (not intentionally advertised)
1. **Rails security-header set passes through untouched, 100% of responses**: x-frame-options, x-xss-protection, x-content-type-options, x-download-options, x-permitted-cross-domain-policies, referrer-policy, etag, cache-control, vary, `x-request-id` (Rails UUID), `x-runtime`. That combination is a framework fingerprint (Rails) and `x-runtime` is a Rails/Rack giveaway.
2. **`_redmine_session` cookie** name and Rails encrypted-cookie shape (base64 payload + `--` + 40 hex) pass through.
3. **Static assets are byte-identical**: `/assets/application-e25617b4.css`, `/assets/favicon-0e291875.ico` (7886 bytes, same hash as stock Redmine = the well-known Shodan favicon hash) and 24/24 asset files matched direct bit-for-bit. Digest-named paths identify the exact Redmine build.
4. **Body structure survives chaff**: every `/assets/...` link (36 refs), CSS class names, "Redmine" text in footer/links, the importmap and Stimulus controller names, login form markup.
5. **URL space and routes**: `/robots.txt` identical, `/projects.atom`, `/issues.json`, `/users/current.json` (403 vs 404 pattern), `/login`, `/help/...` behave like Redmine, and `/search`, `/news` etc.
6. **Unmasked behaviour**: Redmine's 403/401/302 status patterns and 0-byte `users/current.json` 403 pass through (statuses are not camouflaged).
7. Cloaker's own `X-Cloaker-Profile` / `X-Cloaker-TLS-Profile` headers appear on every response (assumed intentional, listed because they are a constant signature).

## Cloaker breaks or impairs the app (the standing "never impair" constraint)
1. **Default meta handling destroys Redmine's CSRF meta tags.** With `CLOAKER_META_TRACKED` unset, `csrf-token`, `csrf-param`, `viewport` and `charset` get garbage values. Real Chromium result: Preview AJAX returned 422 and creating an issue from the UI returned 422 (InvalidAuthenticityToken). Mobile layout fell to a 980px desktop viewport. Fixed completely by the new declaration layer (manifest with `meta.passthrough: [viewport, charset, csrf-param, csrf-token]`): same Chromium run then logs in, previews, and creates the issue with zero 4xx. Form POSTs made without the meta (hidden `authenticity_token` fields) worked even by default, so the breakage only shows in JS/XHR/browsers. Recommendation: for apps with no manifest, default to never touching `csrf-*`, `viewport`, `charset`, since these are universal.
2. **Redirects lose scheme and port.** Redmine builds absolute `Location` URLs from Host and `X-Forwarded-Proto`. The profile confs send `Host $host` (drops the port) and no `X-Forwarded-Proto/For`, so a login redirect is `http://127.0.0.1/my/page` from an https:8443 site: a scheme downgrade and a dead link on any non-443 port. In my Chromium test it landed on `chrome-error`. Not visible to the curl flows because they follow the path only.
3. **1MB upload cap.** The camouflage layer allows 10m but the TLS profiles use nginx's default 1m, so a 3MB attachment gets 413 (Redmine's own default limit is 5MB). Same upload passes when sent straight to camouflage.
4. **Real Chromium can barely connect over TLS.** 1/24 navigations to :8443 succeeded; per profile directly 3/6, 1/6, 0/6 (`ERR_SSL_VERSION_OR_CIPHER_MISMATCH`/`ERR_TOO_MANY_RETRIES`). curl and openssl connect fine. Contributing cause found: the cert pool mixes P-256/384/521 and RSA, and with Chromium-like signature algorithms 16/60 handshakes failed (P-521 certs are not accepted by Chromium; profile-a's ECDSA-only cipher list also can't serve its RSA pool certs on TLS1.2). Not fully root-caused for the other failures, and I did not test Firefox/Safari. This is the highest-impact finding, since a real user's Chrome mostly cannot reach the app.
5. **`/favicon.ico` behaviour changes**: Redmine returns 404, Cloaker returns a 200 random ICO (extra signal: a stock Redmine has no root favicon).
6. **App security headers get overwritten**: `Referrer-Policy` flips between Redmine's `strict-origin-when-cross-origin` and `no-referrer-when-downgrade` (50/50) because Cloaker's own "legit" header pool is merged over the app's. A weaker policy than the app chose is a (small) privacy regression and a visible inconsistency. Same risk exists for X-Frame-Options and similar if the pool values ever differ from the app's.
7. **Meta chaff can change real browser behaviour**: chaff uses real names (`referrer`, `robots`, `theme-color`, `application-name`). A valid random `referrer` or `robots` value would silently alter the app (observed Chromium console error for an invalid one). Names with behavioural effect should not be chaff.
8. HTML-comment chaff is injected into AJAX HTML fragments (issue preview) too; harmless here but it changes non-page responses.

## Raw errors that still leak the real stack
- **nginx 413 error page is stock and shows the exact OpenResty version**: `Server: openresty/1.31.9.1` plus `<center>openresty/1.31.9.1</center>`. `error_page` lists omit 413 (and 401, 403 from nginx, 408, 429, 501, 505 if raised by nginx itself).
- `/favicon.ico` on the camouflage path also returned `Server: openresty/1.31.9.1`.

## Suggested fixes (not applied; you asked for findings first)
1. Add 413/408/501/505 (and any other nginx-generated code) to the error_page lists; fix the favicon location's Server header.
2. Make csrf-token/csrf-param/viewport/charset always-untouched; stop using behavioural meta names as chaff.
3. Don't override headers the app already set (security headers), or make the pool opt-in only for absent ones.
4. Restrict the cert pool to key types/sigalgs mainstream browsers accept (drop P-521; keep RSA/ECDSA consistent with each profile's cipher list), and re-test with Chromium and Firefox.
5. Pass `X-Forwarded-Proto/Port/For` and `Host $http_host` in the profile confs; set `client_max_body_size` on the profiles.
6. Offer an opt-in "strip framework tells" mode: strip/randomize x-runtime, x-request-id format, rename/rotate the app cookie via the declaration layer's mask mode (cookie names aren't covered by `headers` today), and optionally randomize asset digests.

Reproduce: `probe.py` (header/body stats), `func.py` (functional run), `br.js` (Chromium), `redmine-declarations.json` + `override2.yml` (the manifest and compose override). Files in this folder.
