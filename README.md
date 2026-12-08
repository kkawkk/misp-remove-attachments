# misp-attachment-purge

A container image that runs as a scheduled **Azure Container Apps job**: it permanently deletes every
`attachment` and `malware-sample` attribute from a MISP instance, prints a summary and exits.

## Why

MISP has no setting to turn attachments off. Files arrive as attributes of type `attachment` or
`malware-sample`: uploaded by users, sent through the API, pulled from feeds and sync partners. This job is
for MISP instances that should not store attachments at all.

It is built for MISP running in Azure Container Apps with Azure Database for MySQL Flexible Server 8.4, but
only talks to the MISP API, so it works with any MISP 2.5 instance it can reach.

Deleting rows directly in the database would leave correlations, tags and object references dangling and would not
remove files. This job therefore deletes **through MISP**, with the official [PyMISP](https://github.com/MISP/PyMISP)
library, so MISP does its own cleanup, and API changes are absorbed by PyMISP updates.

## What it does

1. Connects with a **site admin** API key and checks that the key's role is site admin.
2. Searches attributes of the configured types (`PURGE_TYPES`), **including soft-deleted ones**: a
   soft-deleted attribute still has its file on disk until it is hard-deleted.
3. **Hard-deletes** each one: MISP removes the row, the file, its tags, correlations and proposals.
4. Fetches page 1 again and repeats until nothing matches. Deleted attributes drop out of the results, so it
   never advances page numbers. It stops early if a round deletes nothing (attributes that cannot be deleted)
   or after `PURGE_MAX_ROUNDS` rounds.
5. With `PURGE_REPUBLISH=true`: republishes the events MISP unpublished (see [Republishing](#republishing)).
6. Logs one `summary` line and exits:

| Exit code | Meaning |
|---|---|
| `0` | Success (including "nothing to delete") |
| `1` | At least one deletion (or republish) failed |
| `2` | Configuration error, MISP unreachable, key rejected or not site admin, or a search failed |

With `DRY_RUN=true` it only lists what it would delete (the total count, plus id, event id, type and value of
the first 20) and deletes nothing.

> **Deletions are permanent.** There is no undo and no soft-delete step: the rows and files are gone. Test with
> `DRY_RUN=true` first.

### Side effects to know about

- **MISP unpublishes the event** of every attribute it deletes: `MispAttribute::deleteAttribute()` calls
  `unpublishEvent()`, which sets `published = 0` and the event `timestamp` to now (verified on 2.5.53). What
  that changes depends on how the instance is used:

  | If your MISP… | Effect of an unpublished event |
  |---|---|
  | pushes to sync servers | Only published events are pushed: later changes stop reaching partners until the event is published again |
  | is pulled by partners, or serves as their feed | Their pulls ask for published events only and skip it |
  | feeds a SIEM/IDS with `published=1` or `publish_timestamp`/`last` filters, or the built-in CSV/NIDS exports | The event drops out of those exports. Consumers filtering on `timestamp` instead see it as changed |
  | has `MISP.unpublishedprivate` on | Users outside the creating organisation no longer see the event (site admins still do) |

  `PURGE_REPUBLISH=true` undoes this for events that were published before the job touched them.
- **Hard deletes are not synchronised.** Sync partners that already received an attachment keep it; pushing the
  event again sends it without the attribute but does not delete anything on the remote side. The job only
  cleans the instance it talks to.
- Soft-deleted attributes are only returned to roles with **`perm_sync`**. The default site admin role has it;
  if your key's role does not, the job logs `soft_deleted_not_visible` and cannot see soft-deleted attributes.
- If the MISP setting `Security.sanitise_attribute_on_delete` is on, soft-deleting turns an attribute into
  type `comment` with value `deleted`, so this job no longer finds it by type, and the file of such an attribute stays
  on disk.

## Republishing

Off by default. With `PURGE_REPUBLISH=true`:

- The search also asks for event context (`include_context=True`), so each attribute comes with its event's
  `published` flag. The job records that flag the first time it sees an event, which is always before it has
  deleted anything in that event.
- After the last round it republishes each event that **was published before** and **lost at least one
  attribute** in this run, once per event, with `publish(event_id, alert=False)`: no e-mail alerts.
- Events that were unpublished before stay unpublished. Events where every deletion failed are left alone
  (MISP did not unpublish them).
- Republishing also runs when a later search fails, for the events already touched. It does **not** happen if
  the job is killed (replica timeout): those events stay unpublished and the next run does not know they were
  published. Keep the replica timeout generous.
- A failed republish is logged as `republish_failed` and makes the job exit with `1`.

What republishing does in MISP:

- It queues a publish job: MISP's **background workers** must be running (they are in the misp-docker image),
  otherwise the event stays unpublished although the job logged `republished`.
- Publishing pushes the event to sync servers that accept it, triggers ZMQ/Kafka publish notifications if
  those are enabled, and updates `publish_timestamp`, so consumers that pull "published since" receive the
  event again, without the attachment.
- If `MISP.block_publishing_for_same_creator` is on, MISP refuses to publish events created by the job's own
  user (`republish_failed`). Not a concern for a dedicated job user that creates no events.

The dry run logs `would_republish` with the events it would republish.

## Required MISP permissions

A **site admin** API key (role with `perm_site_admin`; the built-in "admin" role). Site admin is needed because
attachments sit in events of every organisation. The job refuses to run with any other key (exit code `2`).

A sync user (role with `perm_sync` but not `perm_site_admin`) is **not** enough. Without site admin,
MISP 2.5 only lets a user delete attributes in events of its own organisation (`Event.orgc_id`, or
`Event.org_id` for events received through sync), and searches only return events visible to that user
through their distribution settings. The `perm_sync` flag is still needed: MISP returns soft-deleted attributes
only to roles that have it. The built-in admin role has both flags.

Without site admin rights MISP answers a delete with 403, and PyMISP then silently creates a *delete proposal*
instead. The job treats that response as a failure, and the startup check prevents it from happening at all.

Create a dedicated user for the job (e.g. `purge-job@<your domain>`, role admin) and an API key for it
(Administration → List Users → the user → Auth keys). That way the MISP audit log shows exactly which
deletions came from the job. The job's HTTP User-Agent is `PyMISP <version> - Python 3.14 - misp-attachment-purge/<version>`.

## Configuration

Environment variables only. All values are validated at startup; any problem exits with code `2` and a
`config_error` log line naming the variable.

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `MISP_URL` | yes | | Base URL, e.g. `https://misp-core.<env-domain>.<region>.azurecontainerapps.io` (a trailing slash is stripped) |
| `MISP_KEY` | yes | | Site admin API key. Never logged, not even partially |
| `MISP_VERIFY_SSL` | no | `true` | `false` disables TLS verification (for testing only) |
| `PURGE_TYPES` | no | `attachment,malware-sample` | Comma-separated attribute types |
| `PURGE_INCLUDE_SOFT_DELETED` | no | `true` | Also hard-delete soft-deleted attributes |
| `PURGE_PAGE_SIZE` | no | `500` | Attributes fetched per round (1–10000) |
| `PURGE_MAX_ROUNDS` | no | `1000` | Safety limit |
| `PURGE_TIMEOUT` | no | `230` | Per-request timeout in seconds. Must stay below 240: Azure Container Apps ingress cuts requests at 240 s |
| `DRY_RUN` | no | `false` | `true` lists only |
| `PURGE_REPUBLISH` | no | `false` | `true` republishes, without e-mail alerts, the events that were published before the job deleted attributes from them (see [Republishing](#republishing)) |
| `LOG_FORMAT` | no | `json` | `json` (one JSON object per line) or `text` |

Booleans accept `true/false`, `1/0`, `yes/no`, `on/off` (any case). An empty variable means the default.

## Logs

Everything goes to stdout, one JSON object per line (`LOG_FORMAT=json`), so Azure collects it into Log Analytics.
Every line has `timestamp` (UTC, ISO 8601), `level` and `event`:

| `event` | Level | Fields |
|---|---|---|
| `start` | INFO | version, url, types, settings (never the key) |
| `connected` | INFO | `misp_version` |
| `found` | INFO | `round`, `count` |
| `would_delete` | INFO | dry run only: `attribute_id`, `event_id`, `type`, `value`, `soft_deleted` |
| `deleted` | INFO | `attribute_id`, `event_id`, `type`, `value`, `soft_deleted` |
| `delete_failed` | ERROR | same, plus `error` |
| `would_republish` | INFO | dry run with `PURGE_REPUBLISH=true`: `count`, `event_ids` (first 20) |
| `republished` | INFO | `event_id` |
| `republish_failed` | ERROR | `event_id`, `error` |
| `summary` | INFO, or ERROR if exit code ≠ 0 | `found`, `deleted`, `failed`, `rounds`, `dry_run`, `stopped`, `republished`, `republish_failed`, `duration_seconds` |
| `config_error`, `connection_error`, `permission_error`, `search_failed` | ERROR | `error` |
| `soft_deleted_not_visible`, `max_rounds_reached`, `tls_verification_disabled` | WARNING | `message` |
| `pymisp_log` | WARNING/ERROR | `message`: warnings and errors from PyMISP itself |

`value` is the file name only: for `malware-sample` (stored as `filename|md5`) the hash part is dropped, values
are cut at 300 characters, and file contents are never downloaded (`with_attachments=False`) or logged.
`stopped` is `done`, `no_progress` (a round deleted nothing), `max_rounds` or `search_failed`.

Example summary:

```json
{"timestamp": "2026-12-08T14:09:08.754Z", "level": "INFO", "event": "summary", "found": 6, "deleted": 6, "failed": 0, "rounds": 2, "dry_run": false, "stopped": "done", "duration_seconds": 3.278}
```

## Running locally

```bash
docker run --rm \
  -e MISP_URL=https://misp.example.org \
  -e MISP_KEY="$MISP_KEY" \
  -e DRY_RUN=true \
  ghcr.io/<owner>/misp-attachment-purge:<tag>
```

Pass the key from a shell variable (`-e MISP_KEY` without a value also works and reads it from your
environment) so it does not end up in your shell history.

Against a MISP with a self-signed certificate on the same machine, add `--network host -e MISP_VERIFY_SSL=false`.

## Deploying as an Azure Container Apps job (portal)

1. **Container App Jobs → Create.**
   - Resource group and region of MISP; **Container Apps environment: the same one as MISP**.
   - Trigger type **Schedule**, cron expression e.g. `0 * * * *` (hourly; Azure evaluates cron in **UTC**).
   - Settings: **replica timeout 1800** seconds, **retry limit 1**, **parallelism 1**, **replica completion count 1**.
2. **Container.**
   - Image source *Docker Hub or other registries*; image `ghcr.io/<owner>/misp-attachment-purge:<pinned tag>`
     (see [Pinning](#pinning)).
   - If the GHCR package is private: registry login server `ghcr.io`, user name your GitHub user, password a
     GitHub token (classic PAT) with only **`read:packages`**. If the package is public, leave this empty.
   - CPU **0.25**, memory **0.5 Gi**. No command or argument override (the image's entrypoint runs the job).
3. **Secret.** After creating the job: job → **Settings → Secrets → Add**, e.g. name `misp-key`, value the site
   admin API key (or a Key Vault reference).
4. **Environment variables** (job → Containers → Edit and deploy → the container → Environment variables):
   - `MISP_URL` = `https://misp-core.<env-domain>.<region>.azurecontainerapps.io`, source *Manual entry*
   - `MISP_KEY`, source **Reference a secret** → `misp-key`
   - `DRY_RUN` = `true` for the first runs; other variables only if you need non-default values.
5. **Network access to MISP.** The MISP container app has **IP security restrictions** on its ingress. The job's
   outgoing traffic comes from the Container Apps environment's subnet, which must be on MISP's allow list
   (MISP container app → Networking → Ingress → IP security restrictions). Otherwise the job gets
   **HTTP 403** and exits with `connection_error` (code 2).
6. **Test.** Job → **Run now** with `DRY_RUN=true`. Check **Execution history** (status *Succeeded*) and the
   logs (Execution history → the run → Console logs, or the KQL below). If the listed attributes are what you
   expect, set `DRY_RUN=false` and run it again.

### Results in Log Analytics

```kusto
ContainerAppConsoleLogs
| where ContainerName == "<container name>"
| extend e = parse_json(Log)
| where e.event == "summary"
| project TimeGenerated, found = toint(e.found), deleted = toint(e.deleted), failed = toint(e.failed),
          rounds = toint(e.rounds), dry_run = tobool(e.dry_run), stopped = tostring(e.stopped),
          duration_seconds = todouble(e.duration_seconds)
| order by TimeGenerated desc
```

Depending on the workspace, the table may be `ContainerAppConsoleLogs_CL` with the column `Log_s`.
Failures: `| where e.event in ("delete_failed", "config_error", "connection_error", "permission_error", "search_failed")`.
Alert on `failed > 0`, on `stopped != "done"`, and on runs that stop appearing (the job no longer starts).

## Pinning

Always deploy a **specific SHA or semver tag** (`ghcr.io/<owner>/misp-attachment-purge:1.0.0` or `:sha-1a2b3c4`),
never `latest`. `latest` follows the main branch: a merged change, or a Dependabot update, would otherwise reach
your MISP at the next scheduled run, untested. Upgrade by changing the tag on the job.

## Development

```bash
python3.14 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/ruff check . && .venv/bin/ruff format --check . && .venv/bin/pytest
docker build -t misp-attachment-purge:dev .
```

Layout:

```
purge/__main__.py        entry point: configuration, connection, permission check, exit codes
purge/config.py          environment variables and validation
purge/runner.py          search / hard-delete loop on top of PyMISP
purge/log.py             JSON / text logging to stdout, key redaction
tests/                   pytest, PyMISP replaced by a fake (no network)
```

### PyMISP version

`pymisp==3.0.0` is pinned in `requirements.txt`: it is the version MISP 2.5.53 itself recommends
(`$pyMispVersion` in `app/Controller/AppController.php`) and it supports MISP 2.5 and 3.0. When you upgrade
MISP, check the new release's recommended PyMISP version and keep the pin at or near it. Dependabot
proposes updates weekly. Merge them only after a dry run against a test instance.

The PyMISP calls used:

| Call | Purpose |
|---|---|
| `PyMISP(url, key, ssl=verify, timeout=PURGE_TIMEOUT, tool=...)` | Session; checks version and the key's user at startup |
| `get_user()` | The key's own user and role (`Role.perm_site_admin`, `Role.perm_sync`) |
| `search(controller="attributes", type_attribute=[...], deleted=[0, 1], limit=N, page=1, with_attachments=False, pythonify=False)` | Matching attributes, active and soft-deleted |
| `delete_attribute(id, hard=True)` | Hard delete; success response `{"message": "Attribute deleted."}` |
| `publish(event_id, alert=False)` | Only with `PURGE_REPUBLISH=true` (the search then adds `include_context=True`); success response `{"saved": true, "success": true, "message": "Job queued", ...}` |
| `misp_instance_version` | MISP version, logged at startup |

### CI

- `.github/workflows/build.yml`: ruff and pytest, then build the image, smoke-test it, and scan it with Trivy
  (fails on fixable CRITICAL findings). It pushes to `ghcr.io/<owner>/misp-attachment-purge` only on `main` and
  `v*` tags, never for pull requests. Tags: `sha-<short sha>` always, `latest` on main, `1.2.3` on tag `v1.2.3`.
- `.github/workflows/security-scan.yml`: a weekly Trivy scan of `:latest` (and right after each main build).
  Results go to the repository's Security tab (code scanning; on private repositories this needs GitHub
  Advanced Security).
- `.github/dependabot.yml`: weekly PRs for GitHub Actions (SHA pins), the base image digest and pip pins.

To release: `git tag v1.0.0 && git push origin v1.0.0`. After the image is pushed, the `release` job creates a
GitHub Release with the image tag and digest and the PRs merged since the previous release (tags like
`v1.1.0-rc1` become pre-releases; a tag that is not `vMAJOR.MINOR.PATCH[-suffix]` fails the job). Then deploy that
tag. After the first push, the GHCR
package is private by default (GitHub → your profile → Packages → the package → Package settings).

## License

GPL-3.0, see [LICENSE](LICENSE).
