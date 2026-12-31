# Application-declared camouflage policy

An application behind Cloaker can state, per facet, what Cloaker may and
may not do to it. Declarations are **merged with** the operator config
(`CLOAKER_TRACKED_HEADERS`, `CLOAKER_META_TRACKED`,
`profiles.header_translations`) and drive the same mechanisms
(`header_chaff.lua`, `header_translate.lua`, `meta_chaff.lua`); on a
conflict the operator entry wins.

## Manifest (JSON, version 1)

See `examples/declarations.json`.

| Field | Meaning |
|---|---|
| `headers[].mode: "passthrough"` | Name and value arrive byte-identical, end to end. Position among other headers may change (order carries no meaning, RFC 7230 §3.2.2). Never used as chaff. |
| `headers[].mode: "mask"` | The **name** may be swapped for any of `wire_names` on the wire and is always restored to the declared name before the application sees it. The **value** arrives intact. If `wire_names` is omitted Cloaker generates a pool of 8 on install. |
| `headers[].mask_value: true` | Also swap the value for an opaque token on the wire, restored on the way back (see `header_translate.lua`). |
| `meta.passthrough` | `<meta>` names whose content is never replaced. |
| `pins` | Built-in facets left un-randomized: `server`, `user_agent`, `title`. |

Example: an application that must receive `Tomato: <api key>` declares
`{"name":"Tomato","mode":"mask"}`. On the wire the header may appear
under another name and in any position; the application still receives
`Tomato` with the value it expects, and responses it sends under that
name are masked the same way on the way out.

## Application is never impaired

* The whole manifest is validated, then installed atomically. An invalid
  manifest is rejected and the previous policy stays active.
* Connection-framing headers (`Host`, `Content-Length`,
  `Transfer-Encoding`, `Connection`, ...) cannot be masked.
* A wire name may not equal a declared header, nor be shared by two
  headers, so restoring a wire name can never rewrite something the
  application really sent.
* Chaff never reuses a declared name or any wire name.
* Without a manifest nothing changes.

## Internal side only

Nothing read from an external request is ever consulted for policy.

* **File**: `CLOAKER_DECLARATIONS_FILE`, loaded at startup (nginx) /
  re-read on change (egress gateway, Go; same format).
* **Admin API** (nginx only): separate `server` block on port **8081**.
  No TLS profile proxies to it, compose does not publish it, source is
  limited to loopback/private ranges, and every call needs
  `Authorization: Bearer $CLOAKER_ADMIN_TOKEN` (API disabled when unset).
  The public listener returns 404 for `/__cloaker_admin*`.

```
curl -X PUT -H "Authorization: Bearer $CLOAKER_ADMIN_TOKEN" \
     --data-binary @declarations.json http://camouflage:8081/__cloaker_admin/declarations
curl -H "Authorization: Bearer $CLOAKER_ADMIN_TOKEN" http://camouflage:8081/__cloaker_admin/declarations
```

## Limits worth knowing

* Policy lives in shared memory and is not persisted: after an nginx
  restart re-PUT it or use the file.
* Auto-generated wire-name pools differ between nginx and the egress
  gateway; give explicit `wire_names` if both ends must agree.
* Under the file path, worker 0 installs the file at start, so the first
  requests during startup may see no declarations.
* Verified live against stock OpenResty (not the h2-patched image): file
  load via init_worker, passthrough byte-identical, masked name restored
  across workers, runtime PUT replacing policy across workers, invalid
  PUT rejected with the old policy kept, admin 401 without/with a wrong
  token, 403 from a non-private source, 404 on the public listener,
  8081 not published. Unit tests: `tests/unit/declarations_test.py`;
  Go: `egress` tests.
