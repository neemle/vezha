/**
 * VEZHA-208 S7c: LITERAL COPIES of the parts of the route contract the page depends on, taken from
 * `rust-backend/TESTING.md` `## VEZHA-208 S7b-2` section 5 (branch `run8-notify-s7b2` at the time of writing,
 * lines 51964-51969 the role table, 51975-51988 the one error table, 52006 the kinds and their fields), AND the
 * corrected field table of the QA tip `run8-notify-s7b2-qa` (`CONTRACT_FIELD_TABLE`: the field names are the QA tip's,
 * the rest of the section is unchanged there; the S7c QA compared every line below with that tip's file).
 * `channel-kind-catalog.spec.ts` fails when the catalog, the error table or the role rules diverge from them.
 *
 * S7c-2: the page no longer carries a table of kinds (it reads the server's catalog route), so these copies are now compared
 * with the DECODED recorded answer of that route (`CONTRACT_KINDS_PARAGRAPH` is the S7b-2 text that said "the server has no
 * catalog route yet": it is kept as the contract text it was and is no description of the page). The copies of the S7d-1
 * routes are at the end of this file.
 *
 * One line per array element, byte for byte (markdown escapes included). When the backend contract changes,
 * paste the new text here FIRST: the specs then name what the frontend has to follow. This file uses no vitest
 * global, so the application type-check accepts it.
 */

/**
 * The CORRECTED field table of the QA tip `run8-notify-s7b2-qa` (`rust-backend/TESTING.md` `## VEZHA-208 S7b-2 QA and TL
 * review`, section 5 "Contract for the frontend, corrected"). It SUPERSEDES the kinds paragraph below for the field names:
 * since the QA's F-1 (mass assignment) the server declares every plain field of a kind and answers 400
 * `config.<name>: unknown field` for any other name, and since F-2 a query or a fragment on Matrix `homeserver` and on ntfy
 * and Gotify `server` is a 400. The table equals `secret_fields()` / `plain_fields()` of the 14 adapters
 * (`vezha-adapter-notify-http/src/channels/*.rs`, read on that tip by the QA of S7c).
 */
export const CONTRACT_FIELD_TABLE_INTRO: string =
  'Every field name of a kind, secret and plain (the server answers 400 `config.<name>: unknown field` for any other):';

export const CONTRACT_FIELD_TABLE: readonly string[] = [
  '| kind | secret | plain |',
  '|---|---|---|',
  '| webhook | `url`, `secret`, `bearer_token` | `body_template` |',
  '| slack, teams | `url` | none |',
  '| discord | `url` | `username` |',
  '| mattermost | `url` | `channel`, `username` |',
  '| rocketchat | `url` | `alias` |',
  '| matrix | `access_token` | `homeserver` (no query, no fragment), `room_id` |',
  '| ntfy | `topic`, `token` | `server` (no query, no fragment) |',
  '| pushover | `app_token`, `user_key` | `device`, `sound` |',
  '| gotify | `app_token` | `server` (no query, no fragment) |',
  '| pushbullet | `access_token` | `device_iden`, `channel_tag`, `email` (at most one) |',
  '| pagerduty | `routing_key` | `source` |',
  '| opsgenie | `api_key` | `region` |',
  '| twilio | `auth_token`, `account_sid`, `api_key_sid`, `to` | `from` |',
];

/** The server's own words for a refused query or fragment on a plain address field (`opt_plain_url` of the adapters' config reader). */
export const CONTRACT_PLAIN_URL_REFUSAL: string =
  '{name} must not hold a query or a fragment (a token goes in its own secret field)';

export const CONTRACT_ROLE_TABLE: readonly string[] = [
  '| role | list, get, history | create | update, delete, test send |',
  '|---|---|---|---|',
  '| Owner, Admin | yes | yes | yes |',
  '| Manager | yes | yes | only a channel it created |',
  '| Viewer | no | no | no |',
  '| not a member | no | no | no |',
];

export const CONTRACT_ERROR_TABLE: readonly string[] = [
  '| `ChannelServiceError` | status | code | notes |',
  '|---|---|---|---|',
  '| `UnknownKind` | 400 | `0x00110010` | |',
  '| `Invalid(detail)` | 400 | `0x00110011` | the detail names a FIELD, never a value |',
  '| `NotFound` | 404 | `0x00110012` | |',
  '| `VersionConflict { current }` | 409 | `0x00110013` | the text says the version it is at |',
  '| `LimitReached` | 409 | `0x00110014` | 50 channels per cluster |',
  '| `RateLimited { retry_after }` | 429 | `0x00110015` | `Retry-After` (seconds): 5 per channel and 20 per cluster per 60 s |',
  '| `Store(Secret(NotConfigured))` | 503 | `0x00110017` | NO `Retry-After` (an operator must configure the keys: listed in `NOT_TRANSIENT_503_CODES`) |',
  '| `Store(Secret(Unreadable))` | 409 | `0x00110018` | the stored secrets cannot be read (another key, damage): delete the channel and make it again |',
  '| `Store(Secret(TooLong))` | 400 | `0x00110011` | |',
  '| `Store(Secret(Failed))`, `Store(UnknownKind)` | 500 | `0x00110019` | fixed text |',
  '| `Store(Repo(Reference))` | 404 | `0x00110001` | the cluster went between the check and the write |',
  '| `Store(Repo(other))` | `repo_api_error`: 503 `0x00090001` + `Retry-After: 5` for a pool, lock or server-resource failure, else the fixed 500 `0x00FF0002` | the same table as the PG2 readers |',
];

export const CONTRACT_KINDS_PARAGRAPH: string =
  'The kinds and their fields (the server has no catalog route yet: the frontend carries this table; a `GET .../notification-channel-kinds` is the natural next small slice): `webhook` (secret: `url`, `secret` 16-256 visible ASCII, `bearer_token` 8-512; plain: `body_template`), `slack` (secret `url`: host `hooks.slack.com`, path `/services/..`), `teams` (secret `url`), `discord` (secret `url`: `discord.com` `/api/webhooks/..`), `mattermost` (secret `url`; plain `channel`, `username`), `rocketchat` (secret `url`; plain `alias` <= 64), `matrix` (secret `access_token`; plain `homeserver`, `room_id`), `ntfy` (secret `topic`, `token`; plain `server` default `https://ntfy.sh`), `pushover` (secret `app_token`, `user_key`; plain `device`), `gotify` (secret `app_token`; plain `server`), `pushbullet` (secret `access_token`; plain at most one of `device_iden`, `channel_tag`, `email`), `pagerduty` (secret `routing_key`; plain `source`), `opsgenie` (secret `api_key`; plain `region` `us`\\|`eu`), `twilio` (secret `auth_token`, `account_sid`, `api_key_sid`, `to`; plain: the sender fields in `channels/twilio.rs`). The server is the authority: it answers 400 with the field name, and 503 `0x00110017` when it has no key and the kind has a secret field (every one of the fourteen has).';

export const CONTRACT_ROLE_PARAGRAPH: string =
  'A refusal below Manager is the family\'s ONE 403 `0x00110002` (a Viewer and an outsider alike, logged as a role refusal); a Manager who is not the creator gets the ownership 403 `0x00110016` (not a role refusal: `NOT_A_ROLE_GATE`); an unknown cluster is 404 `0x00110001`; the order is sign-in, cluster exists, role, then the channel (through its cluster: another cluster\'s channel, a legacy personal channel and an unknown id are all 404 `0x00110012`, whoever asks), then the ownership rule, then the body. Update, delete and test send are a MODIFY (the test send makes the server call out as the cluster, S7b-1 QA F-6). Two choices stricter than the rule of favourites, to confirm: a creator who was lowered to Viewer cannot modify (the gate is Manager or above first), and a channel whose creator\'s account is gone (`createdBy` null) is changed by an Admin or above only.';

export const CONTRACT_BODY_ERRORS: string =
  'Body and query errors are 400 / 413 / 415 `0x00110003` with a fixed text that names a field or a parameter.';

/** The routes of the contract (lines 51996-52004: the table rows and the description of a channel). */
export const CONTRACT_ROUTES: readonly string[] = [
  '| `GET /api/clusters/{cluster}/notification-channels` | | 200 array of channel, oldest first |',
  '| `POST /api/clusters/{cluster}/notification-channels` | `{kind, config, displayName?, enabled? (true), minSeverity? ("warning"\\|"critical"; "warning"), retry? {maxAttempts (1..10; 5), backoffSeconds (1..3600; 30)}}`; `kind` and `config` required; `config` an object of STRING values | 201 channel (the id is made by the server and never taken from the caller) |',
  '| `GET .../{channel}` | | 200 channel |',
  '| `PUT .../{channel}` | `{expectedVersion (>= 1), config, displayName? , enabled?, minSeverity?, retry?}`: `config` and `expectedVersion` required; a field left out keeps its stored value (`displayName: null` clears the name); a secret sent as `********` or left out keeps its stored value, `""` clears it, anything else replaces it; an update that changes an address field while it keeps a stored secret is refused (400): retype the secrets | 200 channel (new `version`) |',
  '| `DELETE .../{channel}` | | 204 (opens no secret) |',
  '| `POST .../{channel}/test` | no body | 200 `{delivered, outcome, errorText?, httpStatusClass?, latencyMs, remoteId?, logged}`: the destination\'s refusal is DATA here (`delivered: false`), not an error; a test to PagerDuty or Opsgenie raises a REAL incident there (tell the user) |',
  '| `GET .../{channel}/deliveries?beforeId=&limit=` | `limit` 1..200 (50), `beforeId` >= 1; anything else is a 400 | 200 array of `{id, channelId, messageId, dedupeKey, severity, origin ("alert"\\|"test"), actorId?, attempt, outcome, retryable, retryAfterSeconds?, httpStatusClass?, latencyMs, errorText?, createdAt}`, newest first; the next page is `beforeId` = the id of the last row |',
  '',
  'A channel: `{id, clusterId, kind, displayName?, config {field: value}, enabled, minSeverity, retry {maxAttempts, backoffSeconds}, createdBy? (null when the creator\'s account is gone), updatedBy?, createdAt, updatedAt?, version}`. In `config` every SECRET field that is set shows `********` and one that is not set is ABSENT; the form shows the placeholder, sends it back unchanged to keep the value, and must send `expectedVersion`. The request body is at most 32 KiB (413), `Content-Type: application/json` (415).',
];


/** Line 51962: who ranks as Owner. */
export const CONTRACT_ROLE_INTRO: string =
  'Role table (the existing rule of the cluster objects, `http/access.rs`; the owner\'s veto applies as there). A platform admin, the cluster owner and a grant holder rank as Owner.';


/**
 * VEZHA-208 S7c-2: LITERAL COPIES of the routes the S7d-1 slice added (rust-backend/TESTING.md `## VEZHA-208 S7d-1` section 2 "The
 * routes (the contract for S7c-2)", branch `run8-notify-s7d1-qa`): the list with `lastDelivery`, the cluster-wide delivery history
 * and the kinds catalog. One element per table row, byte for byte (markdown escapes included). When that contract changes, paste
 * the new text here FIRST. `cluster-channel.service.spec.ts` and `channel-kind-catalog.spec.ts` read these rows.
 */
export const CONTRACT_S7D1_ROUTES: readonly string[] = [
  "| `GET /api/clusters/{cluster}/notification-channels` | 200 array as before; each item is the channel exactly as the other routes show it (same fields, same values, same order, secrets `********`) and ONE field more: `lastDelivery`, `null` when nothing was ever sent through the channel, else `{at, outcome, severity, origin (\"alert\"\\|\"test\"), latencyMs, httpClass}` (`httpClass`: the first digit of the HTTP status of a failure, else `null`). Never an error text, a dedupe key, an actor or a notification id |",
  "| `GET /api/clusters/{cluster}/notification-deliveries?channel=&before=&after=&limit=` | 200 array of the same rows as `.../{channel}/deliveries` (shape, redaction, newest first) for ALL the channels of the cluster, a deleted channel's rows included. `limit` 1..200 (50); `before` = the id of the last row of the page before (Older), `after` = the id of the first row of the page after (Newer; `0` is the oldest page), never both; `channel` a channel of THIS cluster (another cluster's channel, a legacy one and an unknown id are the 404 `0x00110012` of every channel route). Every parameter at most once, digits only, anything else 400 `0x00110003` that names a parameter and never quotes a value. A `before` past the newest row is the newest page, an `after` past it is `[]` |",
  "| `GET /api/clusters/{cluster}/notification-channel-kinds` | 200 `{catalogVersion, secretStorage: {available}, limits {maxChannelsPerCluster, displayNameMaxLength, retry {maxAttempts, backoffSeconds: {min, max, default}}, minSeverity {values, default}, secretPlaceholder, testSend {perChannel, perCluster, windowSeconds}}, kinds: [{kind, label, docsUrl, raisesIncident, atMostOneOf?, fields: [{name, secret, required, input (\"text\"\\|\"url\"\\|\"password\"\\|\"textarea\"\\|\"select\"), address?, minLength?, maxLength?, visibleAscii?, https?, hosts?, pathPrefix?, noQueryFragment?, pattern?, options?, defaultValue?, placeholder?}]}]}` in registration order, with `ETag` (strong: the first 16 bytes of the SHA-256 of the body, quoted) and `Cache-Control: private, no-cache`; `If-None-Match` (a list, `W/`, `*`) that names it is a 304 with the validator and no body. The gate runs BEFORE the validator is compared (a caller that may not read the catalog learns nothing from a matching validator) |",
];

export const CONTRACT_S7D1_SECRET_STORAGE: string =
  "`secretStorage.available` is the answer to \"cipher configured?\": `false` means a create or update that carries a secret field answers 503 `0x00110017` (every one of the fourteen kinds has a secret field), so the page shows the administrator notice BEFORE the first save. It is a boolean about the process: no key id, no path, no count. A rolling restart can make two replicas disagree; the validator is a hash of the body, so a client that holds the other answer is not told \"not modified\".";

export const CONTRACT_S7D1_NEVER_HOLDS: string =
  "What the catalog never holds: a secret value, the default of a secret field (the route does not trust the data: a secret that carried one is rendered without it, a test), a key id, a path. `placeholder` of a secret field is a bare URL prefix (`https://`, `https://hooks.slack.com/services/`), a test pins it.";
