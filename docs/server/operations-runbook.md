# Operations runbook

Every admin task runs through the admin CLI inside the server pod. The CLI talks to the running
server over its Unix socket (`/run/atlas-duck/admin.sock`, mode 0600, accepted only from the
server's own UID). The server stays the only process that opens the stores (ADR 0003).

```sh
A="kubectl --context team-dux@gip -n team-dux exec deploy/atlas-duck -- /app/atlas-duck-server admin"
$A --help
```

Exit codes: `0` done, `1` the operation failed (a JSON `admin_error` line with the code on
stderr), `2` usage, `3` server unreachable (pod not running or socket missing). Output is JSON,
one line per item. It never contains a key, password, PAT, API key or payload.

Admin commands run one at a time, and the scheduler's jobs take the same lock.

## Commands

| Command | What it does |
|---|---|
| `instances list` | Admin-defined instances (alias, product, base URL, proxy, CA ref, default) |
| `instances add --alias A --product jira\|confluence --url U [--default] [--ca-org] [--proxy P]` | Adds an instance for everyone (SM-4.1). `--ca-org`: verify it against the organisation CA bundle |
| `instances remove --alias A` | Removes it. Every user's PAT for it is deleted, each with a `CREDENTIAL_CHANGED` record in that user's chain. Admin rules for the alias stay (listed as unknown instance, removable by id); adding an instance with the same alias again revives them |
| `instances default --alias A` | Makes A the default of its product (the previous default loses the flag). No PAT is touched; already the default is a no-op. Recorded as `INSTANCE_DEFAULT_SET` (alias, previous default) in the anchor chain. Web: `POST /api/admin/instances/{alias}/default` (admin, CSRF) answers 200 with the instance |
| `rules list` | The admin rules (id, rule, whether the instance exists). Only the rules set here: never a user's rules, never which requests a rule decided |
| `rules add --instance A --target jira_project:KEY\|confluence_space:KEY --applies read\|write\|read_write --effect deny\|always_ask` | Adds a rule that binds every user and agent and that no user can override (`allow` is refused: admin rules only deny or always ask). The instance must exist. Anchored as `RULE_ADDED {rule_id, instance, target, applies, effect}`; every open runtime applies it at once (each records `RULES_LOADED` in its own chain), a closed one gets it when it opens |
| `rules remove --id ID` | Removes the rule with this id (from `rules list`), anchored as `RULE_REMOVED` with the same body. The web admin page does the same (`/api/admin/rules`) |
| `users list` | Username, display name, roles, last login, state (`active`, `deactivated`, `deleted`) |
| `users deactivate <username>` | Offboarding ([offboarding.md](offboarding.md)): sessions end, API keys and OAuth grants are revoked, PATs are deleted, each recorded in the user's chain, then `USER_DEACTIVATED` is anchored. Final and idempotent; a retry finishes what a failed run left |
| `maintenance on\|off` | Maintenance: `/readyz` 503 and every request except the probes and `/metrics` answers 503 `server/maintenance` |
| `backup <dir>` | A consistent snapshot of every store ([backup-restore.md](backup-restore.md)) |
| `restore <bundle-dir>` | Restore a bundle; requires maintenance mode. The live data is first kept as the bundle `backups/pre-restore-<stamp>` |
| `backup --stdout` / `restore --stdin` | The same, as a tar stream through `kubectl exec` (`> bundle.tar` / `-i ... < bundle.tar`); the streamed backup is not kept on the volume |
| `backups list` / `backups remove <name>` / `backups export <name> --stdout` | Bundles kept in `<data>/backups`: list with size and completeness, remove (anchored `BACKUP_REMOVED`), stream off the cluster |
| `master-key status` | Loaded key ids and how many users each wraps; `rows_not_primary` must be 0 before a key Secret swap |
| `restore --resume` | Finish a restore that a crash interrupted (`/readyz` reason `restore_interrupted`) |
| `rotate-master-key --new-key-file <path>` | Re-wrap every data key ([master-key-rotation.md](master-key-rotation.md)) |
| `retention run [--dry-run]` | Delete the chains of users deactivated more than `ATLAS_DUCK_RETENTION_DAYS` ago (default 365), with their OAuth grants, tokens and export jobs |
| `anchor verify` | Recompute the server anchor chain and check every user's anchored head against that user's own chain. Findings name the user and the sequence number. Exit 1 on any finding |
| `anchor head` | `{seq, hash}` of the anchor chain's last row: a pin for `verify-export --anchor-chain-head` ([auditing.md](auditing.md)) |
| `sandbox probe` | The script sandbox state (`met`, `not_met`, `probing`, `disabled`) and the probe's evidence ([scripts.md](scripts.md)) |

## Admin rules

Admin rules (`rules list|add|remove`, or the admin page) deny a Jira project or Confluence space, or force a person to decide for it (`always_ask`), for every user and agent; users' allow rules cannot override them. Precedence: admin deny, user deny, admin always-ask, user allow, ask. Keys are case-insensitive and stored upper-case; a rule covers a whole project or space, for read, write or both.

- **Audit.** Each add or remove is anchored (`RULE_ADDED` / `RULE_REMOVED`) and never written to users' chains. Every open runtime applies the change at once and records `RULES_LOADED` in its own chain; a user's automatic decision records the deciding rule (`by_rule`) and the rule-set hash. `anchor verify` covers these anchor rows like any other.
- **Visibility.** You see only the rules set here, never users' rules or which requests a rule decided, and there are no per-rule counters.
- **When it applies.** To new requests; items already waiting in a queue are not re-decided. A denied request is refused before anything is fetched when it names the project or space, otherwise the fetched result is stripped.
- **Instances.** Removing an instance keeps its admin rules (shown as unknown instance, removable by id); adding an instance with the same alias revives them.
- **Errors.** `rules/invalid` (bad key, `allow`, unknown instance), `rules/duplicate`, `rules/not_found`. `rules/uncertain` means the change is saved but some running sessions could not confirm it; they apply it at their next start, and the list is read again. See the [error reference](../user-guide/en/error-reference.md).

## Unmasked allow rules

A user may mark one of their allow rules as unmasked: the reads it releases skip the PII detector (ADR 0008). The flag and the time it was turned on are kept in the server store (`user_rules.unmasked`, `unmasked_since`) with the rest of the user's rules.

- **The switch.** `ATLAS_DUCK_UNMASKED_RULES` (chart `rules.unmaskedAllowed`, default `true` / `enabled`) turns the feature off for the whole server. While it is `disabled`, the flag stays in each user's rules but their reads are masked like any allow rule's, the Rules page says the server does not allow unmasked rules, and a save that newly sets the flag is refused (`rules/invalid`, reason `unmasked_disabled`). Switching back on restores the rules without asking the users again. Changing the switch needs a restart (an env change), nothing else.
- **Who is using it.** `rules unmasked` in the admin CLI lists every unmasked allow rule of users who are not deactivated: user, instance, project or space, applies, since. The admin page ("Unmasked allow rules") and the auditor page show the same list. They never show what a rule released; that is in the user's own chain (`READ_RELEASED` with `pii` = `{"skipped":"unmasked_rule"}`).
- **Every listing is recorded.** In the viewer's chain as `UNMASKED_RULES_LISTED` and in the anchor chain as the operational kind `unmasked_rules_listed` ([auditing.md](auditing.md)). If recording fails the request fails with 503 `audit/read_not_recorded` and returns nothing. The CLI has no user identity, so its listing writes only the anchor row, with the body `{viewer: "cli", role: "admin"}` (the web routes write `{viewer_user_id, role}`).
- **Stopping a rule.** You cannot change a user's rule. Set an admin deny or always-ask rule on the project or space (`rules add`), or switch the feature off.
- **Errors.** `rules/unmasked_unacknowledged` (400): a save turned the flag on without the user's acknowledgement for that rule. See the [error reference](../user-guide/en/error-reference.md).

## PII detector

A read a user's allow rule releases is masked for personal data first (ADR 0006): the server sends the result's text to the PII detector at `ATLAS_DUCK_PII_URL` (chart value `pii.url`, default `https://duck-detective.dux.intern.gipmbh.de`) and masks every text it reports. The detector is reached over HTTPS (egress 443, already open in the network policy) and trusted through the OS roots plus the org CA bundle.

- **Down or slow.** Nothing breaks and nothing leaks: reads under allow rules wait in the users' queues until the detector answers again. The log shows `pii_detect_failed` (reason `unavailable`, `timeout`, `rejected`, `malformed` or `deadline`); `pii_detector_unavailable` at start means the client could not be built (CA bundle unreadable) and no rule releases a read until the next start.
- **Large results.** Results with more than 60 000 characters of text are not sent (`pii_over_budget`) and wait for a person.
- **Masks that block.** When the detector's texts cannot be masked cleanly, the read waits for a person and the log shows `pii_mask_blocked` with `reasons` (the block reasons' names, for example `MaskStillOccurs` for a text that is also a field name, `UnstableEncoding` or `ReencodeAmbiguous` when the masking ran out of its work budget) and `blocked` (how many places); never the paths, which can hold the masked text. `reasons = rebuild_failed` means the result could not be rebuilt from the audit record.
- **Load.** duck-detective handles one request at a time per pod (about 0.4 s for a paragraph, 5-10 s for 8 000 characters); atlas-duck sends each read in chunks of at most 8 000 characters, one after another, within 90 s. Rule releases are serialized per process (one read at a time, all users together): a read waits in line for its turn, and the wait counts against its 90 s; reads that miss it queue for a person. A rule change during detection also sends the read to the queue. Scale duck-detective if many users rely on allow rules.
- **Audit.** The masks are in `READ_RELEASED.redaction_ops` and the record's `pii` field names the detector and how many texts were masked.

## The user guide (`/docs`)

The server serves the end-user guide (English and German, server set) under `/docs/<lang>/` and `/docs/<lang>/assets/…`, with `/docs` redirecting to the language the browser asks for. It is public: no session, no cookie, no data of any user or instance, only the static pages that were baked into the image (`/app/web/docs`, built from `app/ui/public-server/docs`, which is generated from `docs/user-guide`). Nothing is read from the data volume, so it needs no configuration and adds no state. The pages carry the same CSP as the other pages and `Cache-Control: no-cache`.

- Maintenance mode covers it like everything else: with `admin maintenance on` the guide answers 503 `server/maintenance` too (every request except the probes is refused). The guide lives in the image, not on the volume, so a restore never changes it.
- A new guide ships only with a new image: edit `docs/user-guide`, regenerate (`atlas-duck-docgen`), commit the output, deploy.
- Unknown pages, languages or paths answer a plain 404; the guide never reflects the request path.
## Health

- `/healthz`: `ok` while the process serves. Used by the liveness and startup probes. Answers
  503 `store_unavailable` once the server store has failed every check, or one check has hung,
  for 5 minutes (outside maintenance), so the kubelet restarts the pod. Without this, a store
  that stops answering (the NFS volume, 2026-11-20) leaves the pod unready but alive until
  someone restarts it by hand. The log has `store_unavailable` with SQLite's error text at the
  start of such a spell and `store_recovered` at its end.
- `/readyz`: JSON `{ready, reasons, degraded, checks, directory, offboarding, scripts}`.
  - 503 when `reasons` is not empty:
    - `store_unavailable`: the server store does not answer.
    - `master_key_missing`: the master key is not loaded.
    - `master_key_mismatch`: some data key is wrapped under a key id that is not loaded, for
      example after a rotation that was not finished
      ([master-key-rotation.md](master-key-rotation.md)).
    - `maintenance`;
    - `restore_interrupted` (with `maintenance`): a crash cut a restore; `admin restore
      --resume`, or a restore of the pre-restore bundle.
  - `degraded: ["directory_unreachable"]` comes with a **200** (PD-M13-13). Logged-in users keep
    working, new logins fail with `auth/directory_unavailable`, and the probe result is cached
    for 30 s.
  - `directory` is `ldap` or `stub`. `stub` in production is impossible: the server refuses to
    start that way.
  - `offboarding` is `directory`, `stub` or `manual`.
  - `scripts` is `met`, `not_met`, `probing` or `disabled`; never a reason for 503.

## Metrics

`/metrics` serves Prometheus text on a listener of its own: `ATLAS_DUCK_METRICS_LISTEN` (the chart
sets `0.0.0.0:9090`, the Service port `metrics`; unset means no metrics listener). The Ingress
routes only the `http` port, where `/metrics` is a 404. Scrape the Service's `metrics` port
in-cluster, or `kubectl port-forward svc/atlas-duck 9090:metrics`. Labels never carry a username,
host or id.

| Metric | Meaning |
|---|---|
| `atlas_duck_requests_total{method,status}` | Requests answered, by method and status class |
| `atlas_duck_approvals_pending` | Requests waiting for approval in open runtimes |
| `atlas_duck_open_runtimes` | Open user runtimes (the cap is `ATLAS_DUCK_MAX_OPEN_USERS`) |
| `atlas_duck_scheduler_last_success_seconds{job}` | Last successful `offboarding` / `retention` run (unix time) |
| `atlas_duck_offboarding_enabled` | 1 with a directory lookup, 0 when offboarding is manual |
| `atlas_duck_test_directory_enabled` | 1 when logins use the test directory (must be 0 in production) |
| `atlas_duck_master_key_info{key_id,role}` | The loaded key ids (`primary`, and `accepted` during a rotation) |
| `atlas_duck_build_info{version}` | The server version |
| `atlas_duck_scripts_floor{state}` | 1 for the sandbox state now |
| `atlas_duck_script_runs_active{kind}` / `atlas_duck_script_runs_max{kind}` | Script runs holding a server-wide slot and the slots (`run`, `dry`); runs beyond the slots queue |

## Suggested alerts

- `atlas_duck_scheduler_last_success_seconds` older than 26 h for either job: the daily job
  fails, or the pod was down at 02:00 UTC for longer than an hour of retries.
- `/readyz` 503 for more than 5 minutes, or flapping.
- `atlas_duck_test_directory_enabled == 1` in production (never expected).
- More than one `atlas_duck_master_key_info` series for more than a day: a rotation was left
  half done.
- Repeated `directory_unreachable` degradation.
- `5xx` share of `atlas_duck_requests_total` above the usual level.
- `atlas_duck_scripts_floor{state="not_met"}` in production: no script runs.
- `atlas_duck_script_runs_active == atlas_duck_script_runs_max` for long: scripts queue; raise the pools with the memory limit (`scripts.runsMax`, the PD-246 formula in the chart values).

## Scheduler

The scheduler runs two jobs daily at `ATLAS_DUCK_OFFBOARDING_AT` (UTC, default `02:00`):

- the offboarding check, only with a directory lookup ([offboarding.md](offboarding.md));
- the retention sweep.

A run missed while the pod was down executes once at the next start. A failed run is retried an
hour later. The last runs are kept in `server.db` (`scheduler_state`).

Besides the daily jobs the server runs three interval tasks (M14): `oauth_purge` (daily: unused
and ended OAuth clients, expired codes and tokens), `export_ttl` (hourly and at start: expired
export files and jobs) and the 60 s close of idle auditor store views.

## Logs

Logs are JSON lines on stdout, one event per line:

- level: `RUST_LOG`, default `info`;
- events: `admin_op {op, outcome}`, `user_deactivated`, `chain_deleted`, `backup_taken`,
  `restored`, `master_key_rotated`, `scheduler_job {job, ok}`, `offboarding_implausible`,
  `directory_unavailable {step, rc}`, `login_failed {reason, source_ip}`.

Redaction (SM-8.3) means no log line carries a password, PAT, API key, key material, session id
or payload. Usernames appear only where the spec allows (`LOGIN_FAILED` in the anchor chain);
logs otherwise use user ids.

## Upgrades and restarts

`helm upgrade` (through the pipeline) or `kubectl rollout restart deploy/atlas-duck` stops the
pod and starts a new one (Recreate). On SIGTERM the server:

1. lets connections drain for up to 10 s;
2. closes every user runtime (`APP_STOP`);
3. anchors the final heads and appends `SERVER_STOP`.

All of this fits in the 30 s grace period. Sessions survive the restart. Running export jobs are
cancelled before the runtimes close (start them again after the restart); OAuth grants and tokens
survive.

### Schema migrations

`server.db` is migrated forward at start, one transaction per version (v1 to v2 M13, v2 to v3 the
OAuth and export tables of M14, v3 to v4 the users' language preference `users.lang_pref` of M15,
default `auto`). There is no down path: take `admin backup` before an upgrade
that changes the schema, and roll back by restoring that bundle with the old image.

The v4 column (M15) holds a display preference only: `auto`, `en` or `de`, set by each user's
`PUT /api/me/preferences` (session, CSRF, Origin; no bearer) and returned in `/api/session` as
`lang_pref`. It is not audited and has no anchor row. A backup taken on v4 carries it; a v3 build
refuses to start on a v4 database (`store/newer`, [deployment.md](deployment.md)), so roll back by
restoring the pre-upgrade bundle with the old image; a v3 bundle restored with a v4 build is migrated
forward (every user `auto`). With `auto`, the server picks German from the browser's
`Accept-Language` by its weights, else English; nothing the server logs, records or sends to agents
changes language.
