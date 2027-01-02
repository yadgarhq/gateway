# gateway — the bilingual edge

MCP over HTTP outward to clients, gRPC inward to the module services. The only
service in the system that speaks anything but gRPC (D16), and the only one that
can measure what D67 exists to measure.

Decisions are recorded in [`yadgarhq/docs`](https://github.com/yadgarhq/docs) —
D16 (transport), D47 (holds nothing), D67 (telemetry), D71 (the TLS edge in front
of it). ADR-0487 and ADR-0488 carry the protocol and attestation arguments.

## Why it exists

Three reasons, and the third is the one that is easy to miss.

- **Clients speak MCP, modules speak gRPC.** Something has to translate, and D16
  puts that in exactly one place rather than in every module.
- **It mints `request_id`.** One logical call fans out gateway → logic → `-db`,
  each hop emitting its own record. Without a shared key those are three
  unrelated rows and "bytes returned" gets counted three times.
- **It is the only hop that can see the answer.** D67 asks how much of a caller's
  context a response consumes. That is a fact about the JSON sent to the client —
  every other hop sees protobuf, which is a different size and answers a
  different question. Measuring it anywhere else would quietly measure the wrong
  thing.

## Protocol

**MCP spec revision `2026-07-28`**, and the revision matters more than usual.
That revision removed protocol sessions, the `initialize` handshake, the GET/SSE
stream and `Last-Event-ID` resumability. Anything you remember about
`Mcp-Session-Id` describes a superseded revision — see the wiki page
`mcp-spec-2026-07-28-shape`, verified against the specification twice, the second
time adversarially, because this revision post-dates the assistant knowledge
cutoff.

Consequences here:

|                   |                                                                                                                                                                                                                                                                                                  |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Statelessness     | No session is minted or echoed. Any replica serves any request; no affinity, which is what D47 assumed.                                                                                                                                                                                          |
| One MCP endpoint  | `POST /`. GET and DELETE get `405` — there is no stream in this revision for a GET to open. `POST /auth/login`, `POST /auth/enrol`, `GET /auth/whoami`, `POST /auth/logout` and the ten `POST /admin/*` verbs are the non-MCP paths. **An administrative verb is never an MCP tool** (ADR-0492). |
| `server/discover` | Implemented, because the spec says servers MUST. It replaces the handshake a stateless protocol has nowhere to keep.                                                                                                                                                                             |
| Three headers     | `MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name` mirror the body's `_meta` and are cross-checked. Disagreement is `-32020 HeaderMismatch`.                                                                                                                                                    |
| `resultType`      | Required on every result. This server only returns `complete`.                                                                                                                                                                                                                                   |
| Origin            | Validated; an invalid one gets `403`. **This is not authentication** — it stops a browser page, not a client that sets its own headers.                                                                                                                                                          |

### The task tools

`tools/list` is the authority for every argument; `src/tools.rs` `definition`
holds the schemas. Four behaviours a caller cannot read off a schema:

- **Every task answer names its project** (yaadgaar #687, option A), as the
  caller's name, never the id. `read_task` carries `project_id`, the project
  the task is in; `find_tasks` carries it once per answer, the project listed,
  in every `fields` shape; `create_task`, `edit_task` and `transition_task`
  carry the project written to. A client confirms the project a call was
  scoped to from the answer, not from its own copy of the client's rule.

- **`find_tasks` returns oldest first** (by id, a UUIDv7 timestamp; task-db
  runs 2 replicas, so ids are ordered to the millisecond across replicas, not
  strictly by number). `task-db` sorts `ORDER BY id`. `statuses` filters by
  status; absent or `[]` means every status, and an unknown name is refused
  rather than dropped. It takes at most 5 entries, and a repeated status counts
  once. `fields: "summary"` returns `id`, `number`, `title`, `status` and
  `version` only; the default `full` adds `body`, `tags` and `links`.
- **`create_task` takes an optional `idempotency_key`.** It makes a retry safe
  for at least the replay window, `task-db`'s `retention.claimDays`, a chart
  value that every install sets and that has no default (ADR-1841, proto
  v10.0.0 `taskapi` and `task`). `task-db` keeps each claim for at least the
  window. Inside the window, the same key with the same arguments returns the
  first call's task, and the same key with different arguments is refused
  (`task-db`, D9). After the window the claim may be gone, because the sweep
  runs in passes, and the same key may then be a new write:
  it may create a second task, or it may still replay. Both answers are OK, so
  a caller cannot tell them apart. Never reuse a key after the window to get a new task. A
  caller that retries later than the window (a bulk import run again, for
  example), or that needs certainty, reads first (`find_tasks` or `read_task`)
  before it writes again. The key is scoped to the caller and the project. It
  is 1 to 255 printable ASCII characters with no spaces, the bound of
  `task-db`'s `task_write.idem_key` column. Keys compare case-insensitively:
  measured on MariaDB 11.8.8, `task_write` is `utf8mb4_uca1400_ai_ci`, so
  `Key-A` and `key-a` are one key, while `-`, `_`, `.` and `:` are
  significant. A replayed create returns the FIRST response's `version`, which
  is stale if the task changed since; re-read the task before editing it.
  Without a key, the gateway mints a fresh key per call, so a retry creates a
  second task.
- **`create_task` takes an optional `legacy_ref`**, stored verbatim (not
  trimmed) as the task's only entry in `links` and returned there by
  `read_task` and `find_tasks`. Pass a URN-shaped reference, e.g.
  `urn:yadgar:ledger:yadgarhq/docs:1558`. That `links` entry is a
  caller-supplied reference, not a parent link. It is 1 to 255 characters and
  must contain a non-whitespace character. No tool edits links after creation.

### The memory tools (memory M6)

`create_memory`, `read_memory`, `find_memories`, `edit_memory` and
`remove_memory` reach `memory`'s `MemoryService` and nothing else. The names
are ruled (ADR-1640): there is no `memorize`, `forget`, `memory_get` or
`memory_update`, and a call of one is the unknown-tool error. Reads spend
`memory.read` and writes `memory.write` (D74), never `task`'s buckets. Four
behaviours a caller cannot read off a schema:

- **`create_memory` is queued where a queue is configured** (queue QU8,
  ADR-1701): it calls `SubmitMemory` and answers
  `{"queued":true,"job_id":…,"idempotency_key":…}`. A write the module
  refuses later reaches the caller as a notice on a later answer (see "Notices"
  below). The key rules are `create_wiki_page`'s, below (ADR-1860). With no
  `QUEUE_HOST` it is synchronous (MO4 (a)): it answers with
  `id`, `version`, `project_id` (the caller's name for the project, never
  the id; #1503) and each tag as resolved, with its `status`. A
  tag name new to the vocabulary is `proposed`; on a PRIVATE or TEAM memory,
  administrators see that name and never the memory (ADR-1639 MQ4).
- **`edit_memory`'s update mask is the set of fields the call names.** A
  field not sent is never written. `null` on `source_path`,
  `provenance_agent`, `anchor_reason` or `valid_until` names the field with no
  value, which clears it; `null` on `content`, `tags` or `is_anchor` is
  refused.
- **`read_memory` takes `id` or `ids` (1 to 500), never both**, and calls
  `ReadMemory` or `BatchReadMemories`. Tags are shown as names from the
  answer's tag rows, an alias as its target's name; when the module could not
  read tag names, the ids are shown and `warnings` says so (MO18).
- **`find_memories` rows carry `id`, `version`, `tags`, `is_anchor` and
  `updated_at`, never `content`**, and the answer carries the `project_id` it
  lists (#687, option A), as the caller's name for it (#1503).

Every tool refuses an argument its schema does not name. A refusal with a
reason token passes through byte for byte, including memory's
`SECRET_DETECTED:` (INVALID_ARGUMENT) and `SECRET_SCAN_INCOMPLETE:`
(RESOURCE_EXHAUSTED) (ADR-1625). An absent `memory` costs these five tools a
tool error and nothing else.

### The wiki tools (wiki W6)

`create_wiki_page`, `read_wiki_page`, `find_wiki_pages`,
`find_wiki_page_versions`, `edit_wiki_page` and `remove_wiki_page` reach
`wiki`'s `WikiService` and nothing else. The names are ruled (ADR-1671).
Reads spend `wiki.read` and writes `wiki.write` (D74). Five behaviours a caller
cannot read off a schema:

- **The six are offered only where a wiki is configured** (ADR-1851 step 1).
  With no `WIKI_HOST` and `WIKI_PORT` the gateway reads no other `WIKI_*`
  variable, `tools/list` names none of the six, and a call of one is the
  unknown-tool error.
- **`create_wiki_page` is also offered only where a queue is configured**
  (#1296). Its refusal reaches the caller only as a notice, and with no
  `QUEUE_HOST` no notice is fetched. With a wiki and no queue, `tools/list`
  names the other five, and a call of `create_wiki_page` is the unknown-tool
  error.
- **`create_wiki_page` is queued** (queue QU12, ADR-1701): it calls
  `SubmitWikiPage` and answers `{"queued":true,"job_id":…,"idempotency_key":…}`
  and `warnings` when wiki sent any (`LARGE_PAGE:`). A refusal reaches the
  caller later as a notice. For a GAVE_UP notice or a lost answer the caller
  resends under the same key; for any other reason nothing was stored, and the
  caller fixes the page and uses a new key (ADR-1860). The key returns the same
  `job_id` only while the job is pending; after it settles a resend is a new
  job. With no `visibility`, a page in an organisation project is PROJECT
  (ADR-1672).
- **`edit_wiki_page` and `remove_wiki_page` take no `idempotency_key`.** Each
  call sends a fresh key, as `edit_task` does. The edit's update mask is the
  set of fields the call names; `patch`, `expect_body_sha256` and
  `patch.expect_new_sha256` follow `edit_task`'s rules.
- **`read_wiki_page` takes `id` (with an optional `version`) or `ids` (1 to
  500), never both**, and answers the whole body.
- **`find_wiki_pages` rows never carry `content`**; `name` is an exact match
  and `tags` are sent as `require_tags`. `find_wiki_page_versions` lists one
  page's versions, newest first.

A refusal with a reason token passes through byte for byte, including
`SEEDED_READ_ONLY:` for a seeded page (ADR-1706). A PERMISSION_DENIED from
`wiki` is a wiring fault and keeps tonic's rendering; it is never shown as
`PROJECT_NOT_MEMBER` (ADR-1769). An absent `wiki` costs these six tools a tool
error and nothing else.

### Notices (queue QU8)

Where a queue is configured (`QUEUE_HOST` and `QUEUE_PORT`), every attested
`tools/call` asks `queue` for the caller's pending notices (`DeliverNotices`,
the attested scope, `max` 5) beside the tool, and attaches them to the answer,
success or tool error. Each notice is one text item appended to
`result.content`, `notice <reason>: <summary> (key <idempotency_key>) — <detail>`,
and one entry under `result._meta["io.yadgarhq/notices"]` with `id`, `reason`,
`summary`, `detail`, `idempotency_key`, `stage` (`ORIGIN` or `PROJECT`),
`collapsed_count` and `target_urn` when set. A notice is acknowledged when it is
attached, so it is delivered once (ADR-1701 QQ4). With no notice pending, the
answer is unchanged byte for byte.

- **Fail open.** The fetch is bounded by `queue.noticeTimeoutMilliseconds`
  (250). A late or failed fetch leaves the answer unchanged, logs one WARN line
  with the gRPC code only, and counts
  `yadgar_gateway_notice_fetch_failed_total`.
- **The breaker** (ADR-1703 QQ11). After `queue.noticeBreakerFailures` (5)
  consecutive failures the gateway skips the fetch for
  `queue.noticeBreakerSeconds` (30), counting each skip in
  `yadgar_gateway_notice_fetch_skipped_total`. After that the next call
  fetches; a success closes the breaker, a failure opens it again.
- **Where it does not run.** `tools/list`, a JSON-RPC error, a call that
  attestation refuses or D74 throttles, `list_projects` and every non-MCP
  route fetch nothing.
- Each attached notice counts `yadgar_gateway_notices_attached_total`. No log
  line, metric label or record carries a notice's summary, detail or key.

### The block tools (block B6)

`create_block`, `read_blocks`, `find_blocks`, `edit_block` and
`remove_block` reach `block`'s `BlockService` and nothing else (ADR-1692).
Reads spend `block.read` and writes `block.write` (D74). The gateway adds no
block to any other answer: the client pulls `read_blocks` at session start
(ADR-1687). Four behaviours a caller cannot read off a schema:

- **`read_blocks` takes no argument** and answers the resolved set for the
  caller's project, SYSTEM first, each block with its `name`, `level` and
  whole `content`, then `ambiguous`: each name two of the caller's teams
  define, with those `team_ids`.
- **`find_blocks` rows carry `id`, `version`, `name`, `level`, `project`,
  `byte_cap`, `content_bytes` and `shadowed`, never `content`**, and the
  answer carries `next_page_token` only when there is a next page.
- **`edit_block` replaces the whole content** (ADR-1690): there is no
  `patch`. Its mask is the set of fields the call names, `content`,
  `byte_cap` or both.
- **Only `create_block` takes an `idempotency_key`.** `edit_block` and
  `remove_block` send a fresh key per call and refuse a caller's key.

A refusal with a reason token passes through byte for byte: `BLOCK_BUDGET:`
(RESOURCE_EXHAUSTED) on a create or a raised `byte_cap` over the owner budget,
and `SEEDED_READ_ONLY:` (FAILED_PRECONDITION) on an edit or removal of a seeded
block (ADR-1625). An absent `block` costs these five tools a tool error and
nothing else.

### The agent-prompt tools (agent-prompt AP6)

`create_agent_prompt`, `read_agent_prompt`, `find_agent_prompts`,
`find_agent_prompt_versions`, `edit_agent_prompt`, `remove_agent_prompt` and
`compose_agent_prelude` reach `agent-prompt`'s `AgentPromptService` and nothing
else (ADR-1684). The engine's `agent_dispatch_prelude` is not carried over and
has no alias: a call of it is the unknown-tool error. Reads spend
`agent-prompt.read` and writes `agent-prompt.write` (D74). Behaviours a caller
cannot read off a schema:

- **The seven are always offered** (ADR-1851 step 3): `agent-prompt` is a
  required hop, so `tools/list` names all seven. The gateway refuses to boot
  with no `AGENT_PROMPT_HOST`.
- **`compose_agent_prelude` answers the prelude text as it is**: the text item
  is `ComposePrelude`'s `text`, byte for byte, with nothing after it, and
  `structuredContent` carries it as `text`.
- **`read_agent_prompt` takes `id` (with an optional `version`) or `name`
  (with an optional `kind`, `pattern` when absent)**, never both. It answers
  the whole `content`, the winning `level`, `version` and `content_sha256` as
  64 lowercase hex characters.
- **`find_agent_prompts` and `find_agent_prompt_versions` rows never carry
  `content`.**
- **`create_agent_prompt` answers `level: "user"`**: every write makes a USER
  prompt (ADR-1683). Only it takes an `idempotency_key`; `edit_agent_prompt`
  and `remove_agent_prompt` send a fresh key per call and refuse a caller's key.
  The edit mask is the set of fields the call names.

A refusal with a reason token passes through byte for byte: `UNRESOLVED_NAME:`
(NOT_FOUND), `UNRESOLVED_DISCIPLINE:`, `AMBIGUOUS_LEVEL:` and
`SEEDED_READ_ONLY:` (FAILED_PRECONDITION) (ADR-1625). An absent `agent-prompt`
costs these seven tools a tool error and nothing else.

### The adr tools (adr S7)

`create_adr`, `read_adr`, `find_adrs`, `edit_adr` and `transition_adr` reach
`adr`'s `AdrService` and nothing else (ADR-1640). No tool reaches `DeleteAdr`.
Reads spend `adr.read` and writes `adr.write` (D74). The gateway checks
project membership before any call (ADR-1650): a non-member is refused
`PROJECT_NOT_MEMBER`, and a `read` grant serves the two reads and refuses the
three writes `PROJECT_READ_ONLY`. Behaviours a caller cannot read off a schema:

- **The five are offered only where an adr is configured** (ADR-1851 step 1):
  with no `ADR_HOST`, `tools/list` names none of them and a call of one is the
  unknown-tool error.
- **A record is named by `id` (its URN) or `number`, never both.** A number
  answers only in the caller's project. `supersedes` takes numbers or URNs.
- **`find_adrs` with no `statuses` asks for `proposed` and `accepted`**, the
  binding set. Its rows carry no prose: use `read_adr`.
- **`create_adr` takes `visibility`** `private` or `project`; omitted, `adr`
  stores the project's default. Only `create_adr` takes an `idempotency_key`;
  `edit_adr` and `transition_adr` send a fresh key per call. The edit mask is
  the set of fields the call names; `status` moves only through
  `transition_adr` (to `accepted` or `rejected`).

A `FAILED_PRECONDITION` (a moved version, or a record out of reach) renders as
the module wrote it, under its code; a `VERSION_MISMATCH:` token passes through
byte for byte (ADR-1625). An absent `adr` costs these five tools a tool error
and nothing else.

### The `recall` tool (recall R5)

`recall` reaches `recall`'s `RecallService.Recall` and nothing else (D77). It
takes exactly one of `query` (at most 4,096 characters, with optional `limit`
1-50 and `tags`, sent as `require_tags`) and `handle`. There is no `profile`
or `mode`: either is refused as an unknown argument (ADR-1666). A query and an
expansion each spend one token of `recall.read` (D74). Behaviours a caller
cannot read off a schema:

- **Offered only where a recall is configured** (ADR-1851 step 1): with no
  `RECALL_HOST`, `tools/list` does not name it and a call is the unknown-tool
  error.
- **A query answers the compact form**, `{handle, results: [{n, content,
tags}]}`. `content` is the hit's snippet; each tag is its name from the
  answer's tag rows (an alias shows its target's name), or the id when no row
  names it (ADR-1799).
- **The full `RecallResponse` is kept behind the handle** in the shared Valkey,
  under the caller's user id and the handle, for `recall.handleTtlSeconds`
  (D77, ADR-1667). `recall(handle=...)` from the same user answers the full
  form, each result's `content`, `tags`, `score`, `provider` and `urn`, with no
  call to `recall`. The full form holds what the providers returned and no other
  record field; read a record's other fields by its URN.
- **A handle is 13 characters of lower-case Crockford base32**, 65 bits from
  the OS random source. Another user's handle, an expired or evicted one and one
  never issued get the same error: "expired or evicted; run the query again".
  A handle never appears in a log line or a metric.
- **`no_handle`**: an answer whose encoding exceeds `recall.handleMaxBytes` is
  kept nowhere and says `"too_large"` in the compact form. A handle write that
  fails, or is still running when the hop's deadline passes, answers the full
  form inline with `"cache_unavailable"`; the call does not fail.
- **`degraded`** lists providers that failed, and **`reranked: false`** says the
  order is each provider's own (ADR-1665); neither appears when nothing
  degraded. `warnings` passes on `recall`'s tag-name warning.

The `Recall` RPC and the handle write run under one deadline,
`recall.requestTimeoutSeconds`, sent as `grpc-timeout` (ADR-1019, ADR-1667). A
refusal from `recall` renders under its code, as for the other module tools. An
absent `recall` costs this tool a tool error and nothing else.

### `list_projects`

The one tool that needs no `x-yadgar-project` header (ADR-0963 (8)); a header
sent anyway is ignored. It answers, from the registry this gateway has loaded
and the caller's attest, every organisation project one of the caller's teams
is granted (`access`: `read` or `readWrite`, inherited down the path tree) and
the caller's own private and local projects (`access`: `owner`), each with
`name` (the caller's label), `id` (the stable project id), `status` (`active`
or `archived`) and `kind` (`root`, `project`, `private` or `local`). A row
whose kind the registry did not state is listed to nobody. An ungranted organisation project and another user's private
project are absent. It takes no argument but `page_token`; anything else is
refused, so it cannot be asked about another user. Pages are bounded by bytes
(D56): a `next_page_token` in the answer names the next page. It applies the
grant rule whatever `projectValidation.orgGrants` says, and moves neither
project counter.

### Project names are labels; ids are the identity

A name the caller sends (`x-yadgar-project`) is resolved to the project's id
(`yadgar:project:<uuid>`), and the id alone goes to `task` as
`scope.project_id`. A name is the caller's own label: two users may own the
same name, and each resolves to their own row. A read also sends
`scope.project_ids`: the resolved id first, then the id of every project
under that name the caller could read when claiming it directly. A write sends
the resolved id only. `find_tasks` names a descendant row by the caller's name
for it. `edit_task` and `transition_task` by id on a read set wider than one
project first read the task; a task in a project below the named one is
refused, naming the project to send instead.

There is no MCP tool that creates a project. `create_project` is removed.

### `POST /project/create`, `/project/rename`, `/project/archive`, `/project/unarchive`

The project verbs, for the `yaadgaar` CLI (`yaadgaar project create`). They are
not MCP tools. Each is attested (`iam` only: under trusted headers each answers
`403` before any upstream call), throttled as a write (`project.write`) and
recorded as one call.

| path                 | body                                                             |
| -------------------- | ---------------------------------------------------------------- |
| `/project/create`    | `{"kind": "private" \| "local", "name": "...", "display_name"?}` |
| `/project/rename`    | `{"from": "...", "to": "..."}`                                   |
| `/project/archive`   | `{"name": "..."}`                                                |
| `/project/unarchive` | `{"name": "..."}`                                                |

Unknown fields are refused with `400`. The answer is `{id, name, kind,
status}`; a create adds `existed`. A create of a name the caller already owns
answers that row with `existed: true`. A refusal from `project` is relayed with
its message unchanged: `FAILED_PRECONDITION` and `INVALID_ARGUMENT` answer
`400` (for example `PROJECT_NAMESPACE_RESERVED` for a name under a seeded
organisation namespace, or the seeder-only refusal for an organisation
archive), `ALREADY_EXISTS` answers `409`.

**Every replica sees a change at once.** After a change the serving replica
reloads its registry, then publishes the project id (and nothing else) on
`yadgar.project.registry.changed`. Every replica subscribes with no queue
group and reloads when a message arrives; messages during a reload cost at
most one more reload. A repeat create (`existed: true`) publishes nothing. A
publish that fails does not fail the call: it is logged and counted on
`yadgar_gateway_registry_broadcast_publish_failures_total`, and the poll
(`projectValidation.registryPollSeconds`) is the bound. The subscription has
its own gauge, `yadgar_gateway_registry_broadcast_consuming`, separate from
the credential-cache gauge; a broker that forbids the subject reads `0` there
and the gateway serves on.

## Identity

`Scope` is constructed in **exactly one function**, `attest::scope`. Everything
else receives one; nothing else builds one. `grep 'Scope {' src/` returns a single
hit, which is what makes the contract's claim — "attested by the gateway… never
supplied by the caller itself" — checkable rather than merely asserted. Two
identity sources did not become two literals: both call that one function.

**The user is RESOLVED; the project and the instance are CLAIMED.** ADR-0488
requires a scope to be minted here and never supplied, and the three fields are
not alike:

| field                    | where it comes from                            | why                                                                                                                                                                                                                                      |
| ------------------------ | ---------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `user_id`                | `iam.ResolveCredential`, from the bearer token | a self-asserted username is forgeable by anyone holding any valid token                                                                                                                                                                  |
| `project_id`             | `X-Yadgar-Project`                             | a workspace fact. It changes as a person moves between checkouts, and a token cannot carry it                                                                                                                                            |
| `instance_id`            | `X-Yadgar-Instance`                            | a session marker rather than an identity (D46 throttles on it, D39 addresses notices with it)                                                                                                                                            |
| `team_ids`               | `iam.ResolveCredential`                        | teams decide what a TEAM-visible record is readable by (D12), so a caller naming its own would read other people's records                                                                                                               |
| `owner_reads_own_record` | `iam.ResolveCredential`                        | ADR-0522's inheritable setting. The gateway carries it and resolves NONE of it — the answer depends on the team of the ROW being read, so it is resolved where the reach is computed. An absent one is forwarded absent, never defaulted |

**A missing `X-Yadgar-Project` is a `400`, not a `401`** (ledger 739). It shared
the `401` with a missing credential until then, so a caller holding a perfectly
good token was told it was unauthenticated and sent to re-authenticate against a
condition re-authenticating cannot fix. The credential is fine; a workspace fact
is absent, which is the caller having omitted a required field of its own
request. `yadgar/project/v1/project.proto` states the rule on `ResolveProject` —
_"IT IS A CALLER ERROR AND MUST NOT BE RENDERED AS `401`."_ A **missing
credential keeps its `401`**: separating the two is the whole of the change.

The JSON-RPC code stays `-32600` on both, so the answer carries the reason in
`error.data` — `{"reason": "MISSING_WORKSPACE", "header": "x-yadgar-project"}` —
and a client branches on that token rather than on the English. It is `400` and
not `404` because this gateway reaches no `ProjectService` and so never meets the
condition `404` is spoken for: `NOT_FOUND` is the registry's answer for a
workspace that was NAMED and resolves to nothing. Naming no workspace and naming
an unregistered one are two conditions, and one code for both is the collapse
this change undoes.

`X-Yadgar-User` is **ignored** on the `iam` path rather than refused: clients
already in flight send it, an ignored forged header is inert, and refusing one
would add a rollout failure that buys nothing. The function that builds a scope
from a resolved credential takes no claimed user at all — the property is in the
signature, not in a rule.

**A credential that does not resolve is a `401`, and `iam` reports that as `Ok`.**
`iam-db` answers an unknown, revoked, expired or soft-deleted credential with an
EMPTY response rather than an error — `iamdb.proto`: _"Empty user_id means no live
credential matched. NOT an error… one is a 401, the other is a 503."_ **The gateway
is the caller that owes the 401**, and nothing downstream would catch a miss: no
service checks for an empty `user_id` on a read path, and every bypasser would
share `user_id: ""`, collapsing D12's scoping into one namespace. `from_resolved`
refuses on either half of the negative answer — an empty `user_id` or a
`valid_for_seconds` of zero, which `iam` sets together — and the refusal goes
through the same `opaque_status` as any other.

The rule is **not** in the proto this crate vendors: `yadgar/iam/v1/iam.proto`
describes `user_id` only as "Identity and AUTHORITY". Only `yadgar/iamdb/v1` states
it, and the gateway deliberately does not vendor that file, so the rule is written
down beside the code that depends on it.

**The secure source is the DEFAULT.** An unset environment resolves the bearer
token against `iam`. `YADGAR_TRUST_UNAUTHENTICATED_HEADERS=1` is an explicit,
named opt-OUT for development, and the service logs a warning on every boot under
it. The process used to refuse to start unless one of two variables was set,
because the only available default was trusting the caller; that gate is gone
along with the reason for it, which is a stronger reading of D69 than the gate was
— a deployment can no longer reach the trusting path by forgetting something.

**The lookup runs on a cache miss, never per request** — D72's words, and this
paragraph used to say the cache did not exist. It does: each replica holds what
`iam` answered, keyed on a SHA-256 of the token, in its own memory. The lookup
carries a 5s deadline; a stall answers through the same opaque status as any other
upstream problem.

**What clears that cache is a broker event, not the TTL.** `gateway` subscribes to
`yadgar.iam.credential.revoked` and `yadgar.iam.user.teams-changed`, and both evict
every entry for the named person — `iam` holds a credential id on a revoke and
never sees the token this cache is keyed on, so the person is the only unit an
event can address. The subscription carries no queue group, because every replica
holds its own map and must receive every message. A broker it cannot reach does
not stop this service starting: it says so at every boot, retries, and
`YADGAR_CREDENTIAL_TTL_SECONDS` is the bound meanwhile.

**Three ways that connection fails, and the log says which.** UNREACHABLE is an
outage and is retried every 5 seconds. REFUSED — a wrong password, or no password
against a broker whose `authorization` block demands one — does not end by itself,
so it is logged as a deployment error and retried a minute apart. FORBIDDEN is the
one with no other symptom: a subject this account may not subscribe to leaves the
connection OPEN and answers an asynchronous `-ERR`, which `async-nats` logs at
`debug!`. `gateway` registers an event callback for it, logs it at ERROR, and ENDS
the subscription so the redial reports it again. NATS acknowledges no `SUB` and
`async-nats`' `flush` is a local socket flush, so the boot line is best-effort:
a broker slower than the short window `gateway` waits gets a boot line that the
ERROR then contradicts — alert on the ERROR. With
`YADGAR_CREDENTIAL_TTL_SECONDS=0` there is no cache to evict from, so the broker
is not dialled at all and the boot warning says so.

`request_id` is minted here and **overwrites anything the client sent**. A caller
that could set it could make two unrelated calls collide, and every roll-up built
on it would be wrong with no error anywhere.

### `POST /auth/login`

One of two unauthenticated paths (D75). `yaadgaar login` posts
`{"username", "password", "label"}` and reads `{"token", "expires_at"}` back; the
gateway translates that to `iam.Login` and drops `credential_id`, which nothing
reads. `expires_at` is when the credential stops resolving, in RFC 3339
(ADR-0972 (3)). An `iam` too old to set it sends none, and then the key is
absent: that means "expiry unknown", never "no expiry".

**Two statuses, and that is the security property.** `UNAUTHENTICATED` is `401`;
**every** other gRPC code is one opaque `503` with a constant body.

Some of those other codes are raised only after the password has verified —
`Internal` when the token cannot be minted, and whatever `create_credential`
propagates from `iam-db` after that — so a caller able to pick one out would learn
from the status alone that its password was right. The gateway **cannot tell which
side of the check a code came from**: the same `Unavailable` arrives from
`get_password_hash`, which runs before any password is checked, and from
`create_credential`, which runs after, and `upstream_failed` preserves the
upstream code either way. Having nothing to distinguish them by, it collapses all
of them. Mapping everything to `401` closes the same leak and was rejected: it
tells a person with the right password that it is wrong every time `iam-db` is
down.

`http::login_answer` decides both the status and the body from a `tonic::Code` —
**not** a `tonic::Status`, so no upstream message is in scope to be interpolated
into a body the client never reads. `login_failure` builds the whole response from
it, and its test walks all 17 codes asserting one refusal, one identical
`(status, body)` for everything else, no `WWW-Authenticate` (D72 — this deployment
implements no discovery flow) and `application/json` throughout.

The RPC carries a 10s deadline; a stall answers through the same `login_failure`
as every other problem, so it is not a third thing to keep opaque.

No rate limit and no audit record. Both are absent org-wide rather than skipped
here; D74's buckets key on a user and a login has none yet.

**The browser session opt-in (web W1, ADR-1716 (1); ADR-1713 UQ5 and UQ8).** A
login whose body adds `"session": true` and whose request carries the header
`X-Yadgar-Session: 1` gets the same `200` with the token moved out of the body:

```text
Set-Cookie: __Host-yadgar-session=<token>; HttpOnly; Secure; SameSite=Strict; Path=/
{"expires_at": "…"}        (or {} when iam set no expiry; never "token")
```

The cookie is a session cookie: no `Max-Age`, `Expires` or `Domain`. `Secure` is
written unconditionally, so a browser on an `http://` origin cannot hold it
(UQ15, ADR-1715). Any other value of `session` (`false`, `"true"`, `1`, `null`),
or `true` without the header, is a `400` before `iam` is asked. Without the key
the answer is unchanged, byte for byte, and a refusal is the same refusal with or
without it. A minted token that is not a valid cookie value (RFC 6265
`cookie-octet`) is refused with the opaque `503` and never escaped. Nothing on
this path reads the cookie; W2 reads it on a closed route set.

### `POST /auth/enrol`

The other unauthenticated path (D73). An admin creates the account and hands over
an enrolment token; the PERSON chooses their own password here, so the admin never
learns it. `yaadgaar` posts `{"secret", "password", "label"}` and reads
`{"token", "username", "expires_at"}` back. `expires_at` follows the
`/auth/login` rule above.

`username` is returned and `credential_id` is dropped. The contract returns the
username because a person enrolling on their first machine would otherwise have to
be told it separately — "a second artefact to lose, which is the exact failure the
token's design exists to remove". `LoginResponse` can omit it because its caller
had to know it to call.

**The same status rule as `/auth/login`, through the same function.**
`http::opaque_status` is the rule — `UNAUTHENTICATED` is `401`, every other code is
one opaque `503` — and all three paths that have one call it, because it is the
security property rather than a mapping table. The **bodies** are per-endpoint:
telling a person redeeming an enrolment that their "username or password" was
invalid sends them looking for an account they do not have yet.

The reason to collapse is sharper here than on login. The contract calls
`RedeemEnrolment` "UNAUTHENTICATED BY CONSTRUCTION" and mandates **one failure, not
three** — unknown, spent and expired are one answer, and "the server tells them
apart and records which; the caller cannot". `InvalidArgument` is the code that
looks safest to pass through, because VALIDATION BEFORE LOOKUP means a
password-policy refusal arrives without the secret having been checked; it is also
what a replayed idempotency key with a different password returns, and that check
runs only once the store has confirmed the secret was good. One code, both sides of
the lookup, nothing to tell them apart — `login`'s problem exactly.

**One code is carved out: `FAILED_PRECONDITION` is
``409 {"error":"your password is set, but the account changed before a credential could be issued; run `yaadgaar login`"}``**
(ADR-0977, a narrow exception to ADR-0927; ADR-0972 (4)). `iam` answers it only after the redemption committed: the secret
is spent, the password is set, and the credential mint lost the epoch race to a
concurrent reset or revoke-all. The opaque `503` would invite a retry with a spent
secret, whose `401` sends the person for an enrolment they do not need. Only a
caller who presented a valid secret can reach this answer, so it is no oracle.
`http::opaque_status` itself is unchanged; the carve-out lives in
`http::enrol_answer`, and `/auth/login` keeps `FAILED_PRECONDITION` opaque.

The idempotency key is **minted per inbound request**, which makes this gateway's
own retry to `iam` safe and does **not** deduplicate a client's retry: a client
that POSTs twice is two requests and two keys, so the second presents a spent
secret and is refused. See `## Risk` on the pull request that added this, and
`lib::idempotency_key`.

No rate limit and no audit record, exactly as `/auth/login` — and this endpoint
does Argon2id work for anyone who can reach the port.

### `POST /admin/create-user`, `POST /admin/issue-enrolment`, `POST /admin/revoke-credentials`, `POST /admin/list-credentials`, `POST /admin/revoke-credential`, the four `/admin/*-tag` routes, `POST /admin/auth-events`, and `POST /admin/lookup-user`

ADR-0492's administrative surface (D73, ledger 638). **These are never MCP
tools**: no name of theirs is in `tools::SERVED`, so `tools/call` cannot dispatch
to one and `tools/list` cannot advertise one.

| path                        | body                                                                              | answers                                                                                  |
| --------------------------- | --------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- |
| `/admin/create-user`        | `external_id`, `display_name`, optional `user_id` (bootstrap only); no `is_admin` | `{"user_id": ...}`                                                                       |
| `/admin/issue-enrolment`    | `user_id`, optional `revoke_existing_credentials` (a boolean)                     | `{"token": ..., "enrolment_id": ..., "revoke_existing_credentials": <bool, as applied>}` |
| `/admin/revoke-credentials` | `user_id` (the only accepted key)                                                 | `{"user_id": ..., "revoked": <rows changed>, "voided_enrolments": <enrolments voided>}`  |
| `/admin/list-credentials`   | `user_id`, optional `page_token` (the only accepted keys)                         | `{"credentials": [{"id", "label", "created_at", "expires_at"?}], "next_page_token"}`     |
| `/admin/revoke-credential`  | `user_id`, `credential_id` (the only accepted keys)                               | `{"user_id": ..., "credential_id": ...}`                                                 |
| `/admin/lookup-user`        | `external_id` (the only accepted key)                                             | `{"user_id": ...}`; `404` `{"error":"no such user"}` when no live user has the name      |

The `user_id` `/admin/create-user` returns is the one the other routes take.

**Retired by team access stage 10** (`plans/team-access.md` §6, ADR-0962):
`/admin/set-user-admin` is no route and answers `404`, and a `create-user` body
that carries `is_admin` (any value, `false` included) answers `400` with this
body, before any credential is read and without an upstream call:

```text
{"error":"`is_admin` is retired: admin is membership of the declared administrators team (ADR-0962), so send create-user without it"}
```

Admin is
membership of the declared `administrators` team: declare a user there in
GitOps instead. Every `CreateUser` this gateway sends carries `is_admin: false`.

**Two authority mechanisms, and neither works alone.**

- **An attested administrator.** The bearer token is resolved through
  `iam.ResolveCredential`, and `is_admin` must come back `true`. A resolved
  caller who is not one gets `403`; a caller presenting no credential gets `401`.
  `x-yadgar-project` is required, exactly as on `tools/call`.
- **D73's bootstrap token**, presented in `X-Yadgar-Bootstrap-Token`. It reaches
  **two things — create the declared first administrator, or issue an
  enrolment** — so `/admin/create-user` only with a `user_id` (the pre-minted
  first administrator, flow F2 of `plans/team-access.md`, ADR-1011), and
  `/admin/issue-enrolment` only for an administrator the enrolment predicate
  admits (ADR-0655 and ADR-0656 with `IAM_ADMIN_FROM_TEAM` off; ADR-0966's
  declared-member predicate with it on, which is the break-glass path).
  Anything else answers
  `403 {"error":"the bootstrap token may only create the declared first administrator or issue an enrolment the enrolment predicate admits"}`.
  Those predicates are enforced inside `iam-db`'s write, never at this gateway.
  The `user_id` of `/admin/create-user` is the bare uuid as declared; the
  gateway sends `yadgar:user:<value>` without judging its format, answers an
  attested administrator who sends it with the opaque `503`, and answers `502`
  ("iam predates pre-minted user ids") when iam's answer names a different id.
  Every upstream refusal of a bootstrap `create-user` (a taken id, a refusal of
  the create-user predicate, a malformed id) is the opaque `503`, byte-equal to
  an outage (ADR-0927; Max's ruling, 2026-10-24).
  `adminBootstrap.refusePreMintedUserId: true` refuses the pre-minted arm with
  `503 {"error":"pre-minted user ids are switched off on this gateway ..."}`
  before the token is compared. A request carrying the header is
  judged by these rules alone and never falls back to the attested path.

**`revoke_existing_credentials: true` makes a re-enrolment a containing reset**
(ADR-0943): when the enrolment is redeemed, every credential the user held is
revoked in the same `iam-db` transaction that replaces the password. Absent, a
reset replaces the password and existing credentials keep working. Only an
attested administrator may set it, and so may the bootstrap path (ADR-0966,
ADR-1014): with `IAM_ADMIN_FROM_TEAM` off, `iam-db` refuses the instruction
beside the bootstrap demand, which answers the opaque `503`. `iam` publishes the cache eviction on redemption, so a revoked
token stops resolving at once; a missed publish leaves it resolving from a
replica's cache for at most `YADGAR_CREDENTIAL_TTL_SECONDS`.
The `200` echoes `revoke_existing_credentials` as applied. Unknown JSON keys are
ignored, so a misspelt field is a plain reset; a client that asked for a revoke
must check the echo.

**`/admin/revoke-credentials` revokes every live credential a user holds, now**
(ADR-0945). Only an attested administrator may call it: the bootstrap token gets
`403` and `iam` is not called. An administrator may not target themselves
(`403`). The body is strict: an unknown key, a missing `user_id` or a
non-string one is a `400`. `user_id` must be spelt exactly as `iam` stores it,
`yadgar:user:` and a lowercase uuidv7, or the answer is `400`: `iam-db` matches
ids case-insensitively while each replica's cache eviction compares bytes, so a
variant spelling would revoke the rows and leave the tokens resolving from the
cache. A user `iam` does not hold is `404`. `iam` publishes the cache eviction
after its commit, so a revoked token stops resolving at once; a missed publish
leaves it resolving for at most `YADGAR_CREDENTIAL_TTL_SECONDS`. `revoked` counts
the rows this request changed, so a retry can answer `0` after an earlier
delivery revoked everything. `voided_enrolments` counts the user's live
enrolments this request voided (ADR-0972 (5)), counted the same way; an `iam`
built before that ADR answers `0`, so zero proves nothing. Revocation does not
change the password or stop the person logging in again.

**`/admin/list-credentials` and `/admin/revoke-credential` find and withdraw one
credential** (ADR-0972 (2)), such as the orphan a lost login or redemption
response leaves. Only an attested administrator may call them: the bootstrap
token gets `403` and there is no owner self-service. Bodies are strict, and
`user_id` must be canonical, as on `/admin/revoke-credentials`. The list omits
revoked rows and includes expired ones. It never carries a token or a hash.
Times are RFC 3339, and a row minted before credentials expired has no
`expires_at` key. `revoke-credential` revokes only a credential of the named
user: an unknown id and another user's id both answer
`404 {"error":"no such credential for this user"}`. An administrator may revoke
their own credential. Every other `iam` refusal answers the opaque `503`
(ADR-0927); an unknown user gets an empty list, not a `404`.

**`/admin/list-tags`, `/admin/promote-tag`, `/admin/alias-tag` and
`/admin/retire-tag` curate the estate tag vocabulary** (tag S8) through `tag`'s
`TagService`. Only an attested administrator may call them: the bootstrap token
gets `403`, and `tag` is sent `Scope.user_id` = that administrator. They are
never MCP tools (D73, ADR-0492). Bodies are strict, and every body is a JSON
object: `/admin/list-tags` with no filter still sends `{}`, because an empty
body or `null` is `400 {"error":"the body must be a JSON object"}`.

| Route                | Body (the only accepted keys)                                                          | `200` answer                                                                                                                      |
| -------------------- | -------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------- |
| `/admin/list-tags`   | optional `status` (`CANONICAL`, `PROPOSED`, `ALIAS`, `RETIRED`), optional `page_token` | `{"tags": [{"id", "name", "status", "version", "usage_count", "canonical_urn"?, "is_prefix", "is_reserved"}], "next_page_token"}` |
| `/admin/promote-tag` | `id`, `expect_version`, `idempotency_key`                                              | `{"meta": {"id", "version", "created_by", "updated_by", "created_at"?, "updated_at"?}}`                                           |
| `/admin/alias-tag`   | `id`, `canonical_urn`, `expect_version`, `idempotency_key`                             | the same `meta`                                                                                                                   |
| `/admin/retire-tag`  | `id`, `expect_version`, `idempotency_key`                                              | the same `meta`                                                                                                                   |

Two `tag` refusals pass through (ADR-1645), each with its reason token and the
message verbatim (ADR-1625): a version mismatch (`FAILED_PRECONDITION` or
`ABORTED` starting `VERSION_MISMATCH:`) is `409`, and `NOT_FOUND` starting
`UNKNOWN_TAG:` is `404`, as `{"error": "<message>", "reason": "<TOKEN>"}`. Every
other refusal keeps ADR-0927's mapping: `UNAUTHENTICATED` is `401
{"error":"refused"}`, and everything else, an unreachable `tag` and a timeout
included, is the opaque `503`. Each
call is bounded by `tag.requestTimeoutSeconds` and states it to `tag` as
`grpc-timeout` (ADR-1019).

**`/admin/auth-events` reads the authentication trail** (audit AU10, ADR-1698
AQ4) through `audit`'s `AuditService.ListAuthEvents`: logins and enrolments,
success or failure, newest first. Only an attested administrator may call it:
no credential is `401`, a non-administrator and the bootstrap token are `403`.
It is never an MCP tool (ADR-0492). The body is a strict JSON object; send `{}`
for no filter.

| Route                | Body (the only accepted keys)                                                                                                                    | `200` answer                                                                                                                  |
| -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------- |
| `/admin/auth-events` | optional `since` (inclusive), `until` (exclusive), both RFC 3339; `source_addr`; `user_id`; `outcome` (`"success"` or `"failure"`); `page_token` | `{"events": [{"id", "occurred_at", "kind" ("login" or "enrol"), "outcome", "user_id"?, "source_addr"?}], "next_page_token"?}` |

`user_id` is the event's self-asserted user, never an attested one (ADR-0569);
a failure has none. An absent user, address or next page is an absent key. Pages
hold 100 events. Every `audit` refusal, an unreachable `audit` and a timeout
answer through `admin_failure` (ADR-0927): `UNAUTHENTICATED` is `401`, the rest
the opaque `503`. **`audit` is required** (ADR-1851 step 3):
`audit.host`, `audit.port` and `audit.tls.enabled` have no chart default, and
a render without them fails. The call
is bounded by `audit.requestTimeoutSeconds` and states it to `audit` as
`grpc-timeout` (ADR-1019).

**An absent or empty bootstrap Secret DISABLES the bootstrap path**, answering
`503 {"error":"the bootstrap token is not configured"}` — never a comparison
against a missing value, because a constant-time comparator over two empty inputs
returns true. Everything else keeps serving; refusing to boot over one
administrative knob would take MCP and login down with it.

**No `/admin` verb demotes an administrator.** D73's self-demotion rule went with
`set-user-admin` (team access stage 10): admin is membership of the declared
`administrators` team (ADR-0962), so an administrator is removed by editing that
declaration in `yadgarhq/argocd`, never by a call to this gateway.

Each verb calls the same `guard()` `/auth/*` does — the `Origin` check and a
throttle — with its own key, and all ten are registered above the 1 MiB body
limit.

**What is NOT here.** These verbs emit no audit record: `iam-db` writes an
attribution line for one verb and it is none of these. A `warn` line marks every
accepted bootstrap token, which is the only observability available on the one
path that has no actor to relay — and a log line is not an audit trail. ADR-0492's
"a leak is loud and lands in the audit trail" premise is therefore unmet.

### `GET /auth/whoami`

ADR-0959. The caller's own identity, for building a private `local/<account_segment>/…`
project path (ADR-0954) without hardcoding a uuid:

```sh
curl -sS -H "Authorization: Bearer $TOKEN" https://<gateway-host>/auth/whoami
# 200 {"account_segment":"0192f0a0-…","user_id":"yadgar:user:0192f0a0-…"}
```

**Attested like `/` and `/admin/*`**: the bearer token is resolved through
`iam.ResolveCredential` by the same `attest::attest_admin` the `/admin` routes use,
which needs no `x-yadgar-project`. The answer is the resolved caller and nothing
else. `x-yadgar-user` is ignored under `iam` attestation, and the route reads no
query or body, so nothing in the request can name another account.

`account_segment` is `project::account_segment(user_id)`. It is `null` for an id
not spelt as `iam-db` mints it, which only the development trusted-headers path
can produce.

**A dead credential gets the `/admin` refusal, byte for byte.** A missing, unknown
or revoked token is that route's `401`; an unreachable `iam` is its opaque `503`.
Both routes render through `authority::attested_refusal`, and a test compares the
whole response against `/admin/create-user`.

It passes the same `guard` as the other non-MCP routes: the `Origin` check, then a
source-address bucket at `credentialLimits` rates under its own `auth/whoami` key,
so it never spends login's budget.

### `POST /auth/logout`

Web W1 (ADR-1716 (5); ADR-1713 UQ7). Clears the browser session cookie and
revokes nothing:

```sh
curl -sS -i -X POST -H 'X-Yadgar-Session: 1' https://<gateway-host>/auth/logout
# 204
# Set-Cookie: __Host-yadgar-session=; Max-Age=0; HttpOnly; Secure; SameSite=Strict; Path=/
```

The answer is the same with or without a cookie: the route reads no cookie, no
body and no credential, and calls `iam` for nothing. The credential the cookie
held stays live until it expires or an administrator revokes it; a revoke on
logout is a stage R gate. Without `X-Yadgar-Session: 1` it answers `400` and sets
no cookie, so a cross-site form cannot sign a browser out. Any method but `POST`
is `405`. It passes the same `guard` as the other non-MCP routes, under its own
`auth/logout` key at `credentialLimits` rates.

## Configuration

| Variable                                                                                                                                                                                                                             | required? — and what the chart renders                                                                                                                                                                                                                                                                     |                                                                                                                                                                                                                                                                                                           |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `LISTEN`                                                                                                                                                                                                                             | required — `0.0.0.0:8080`, matching the chart's `containerPort`                                                                                                                                                                                                                                            | MCP endpoint                                                                                                                                                                                                                                                                                              |
| `METRICS_LISTEN`                                                                                                                                                                                                                     | required — `0.0.0.0:9090`                                                                                                                                                                                                                                                                                  | Prometheus                                                                                                                                                                                                                                                                                                |
| `TASK_HOST` / `TASK_PORT`                                                                                                                                                                                                            | required — from `task.host` / `task.port`                                                                                                                                                                                                                                                                  | the upstream module                                                                                                                                                                                                                                                                                       |
| `IAM_HOST` / `IAM_PORT`                                                                                                                                                                                                              | required — from `iam.host` / `iam.port`                                                                                                                                                                                                                                                                    | the whole credential lifecycle: `/auth/login`, `/auth/enrol` and attestation                                                                                                                                                                                                                              |
| `PROJECT_HOST` / `PROJECT_PORT`                                                                                                                                                                                                      | required — from `project.host` / `project.port`                                                                                                                                                                                                                                                            | the registry's logic tier: the set is LOADED from `ListProjects`, and the refusal path dials `ResolveProject`. Absent or unreachable does NOT fail the boot (ADR-0674)                                                                                                                                    |
| `TAG_HOST` / `TAG_PORT`                                                                                                                                                                                                              | required — from `tag.host` / `tag.port`                                                                                                                                                                                                                                                                    | the tag module's logic tier (tag S8), called only by the four `/admin/*-tag` curation routes. Absent or unreachable does NOT fail the boot: those four routes answer `503`                                                                                                                                |
| `MEMORY_HOST` / `MEMORY_PORT`                                                                                                                                                                                                        | required — from `memory.host` (no chart default) / `memory.port` (`50052`)                                                                                                                                                                                                                                 | the memory module's logic tier (memory M6), called only by the five memory tools. Absent or unreachable does NOT fail the boot: those tools answer a tool error                                                                                                                                           |
| `MEMORY_REQUEST_TIMEOUT_SECONDS`                                                                                                                                                                                                     | required — from `memory.requestTimeoutSeconds` (`16`, schema `14..=18`)                                                                                                                                                                                                                                    | the bound on every memory RPC and its `grpc-timeout` (ADR-1019), capped as `task`'s for the ledger 1284 ordering                                                                                                                                                                                          |
| `BLOCK_HOST` / `BLOCK_PORT`                                                                                                                                                                                                          | required — from `block.host` (no chart default) / `block.port` (`50052`)                                                                                                                                                                                                                                   | the block module's logic tier (block B6), called only by the five block tools . Absent or unreachable does NOT fail the boot: those tools answer a tool error                                                                                                                                             |
| `BLOCK_REQUEST_TIMEOUT_SECONDS`                                                                                                                                                                                                      | required — from `block.requestTimeoutSeconds` (`16`, schema `14..=18`)                                                                                                                                                                                                                                     | the bound on every block RPC and its `grpc-timeout` (ADR-1019), capped as `task`'s for the ledger 1284 ordering                                                                                                                                                                                           |
| `TASK_REQUEST_TIMEOUT_SECONDS` / `IAM_REQUEST_TIMEOUT_SECONDS` / `PROJECT_REQUEST_TIMEOUT_SECONDS` / `TAG_REQUEST_TIMEOUT_SECONDS`                                                                                                   | required — from `task.requestTimeoutSeconds` (`16`, schema max `18`), `iam.requestTimeoutSeconds` / `project.requestTimeoutSeconds` / `tag.requestTimeoutSeconds` (`30`, max `59`)                                                                                                                         | the per-request bound `yadgar-dial` applies on that hop (ADR-0925 Q-C1), and the `grpc-timeout` ceiling each call states (ADR-1019). No compiled-in default; absent, non-numeric or outside `14..=59` EXITS at boot (ADR-0569). `task`'s lower cap keeps the ledger 1284 ordering under the client's 30 s |
| `YADGAR_PROJECT_VALIDATION_ORG_GRANTS`                                                                                                                                                                                               | required — from `projectValidation.orgGrants`, shipped as `counting`                                                                                                                                                                                                                                       | `counting` counts org-project team-grant misses on `yadgar_gateway_project_grant_shadow_total` and serves them; `enforcing` refuses them. No compiled-in default; absent or misspelled EXITS at boot (ADR-0569), and `enforcing` EXITS while headers are trusted                                          |
| `YADGAR_PROJECT_REGISTRY_POLL_SECONDS`                                                                                                                                                                                               | required — from `projectValidation.registryPollSeconds`                                                                                                                                                                                                                                                    | how often the registered set is loaded — the retry after a failure and the refresh after a success. Absent, empty, non-numeric or `0` EXITS at boot (ADR-0569)                                                                                                                                            |
| `PROJECT_TLS_CLIENT_CERT_FILE` / `PROJECT_TLS_CLIENT_KEY_FILE`                                                                                                                                                                       | unset                                                                                                                                                                                                                                                                                                      | the same as the two hops above, for the registry hop. One prefix per hop so each can be cut over one at a time                                                                                                                                                                                            |
| `TAG_TLS_ENABLED` / `TAG_TLS_CA_FILE` / `TAG_TLS_DOMAIN` / `TAG_TLS_CLIENT_CERT_FILE` / `TAG_TLS_CLIENT_KEY_FILE`                                                                                                                    | `TAG_TLS_ENABLED` required UNCONDITIONALLY — from `tag.tls.enabled`, no default (ADR-0845); the rest as for `project`                                                                                                                                                                                      | the same shape as the `project` hop, for the tag hop (tag S8)                                                                                                                                                                                                                                             |
| `MEMORY_TLS_ENABLED` / `MEMORY_TLS_CA_FILE` / `MEMORY_TLS_DOMAIN` / `MEMORY_TLS_CLIENT_CERT_FILE` / `MEMORY_TLS_CLIENT_KEY_FILE`                                                                                                     | `MEMORY_TLS_ENABLED` required UNCONDITIONALLY — from `memory.tls.enabled`, no default (ADR-0845); the CA bundle from `memory.tls.caSecret`, no default; the rest as for `project`                                                                                                                          | the same shape as the `project` hop, for the memory hop (memory M6)                                                                                                                                                                                                                                       |
| `BLOCK_TLS_ENABLED` / `BLOCK_TLS_CA_FILE` / `BLOCK_TLS_DOMAIN` / `BLOCK_TLS_CLIENT_CERT_FILE` / `BLOCK_TLS_CLIENT_KEY_FILE`                                                                                                          | `BLOCK_TLS_ENABLED` required UNCONDITIONALLY — from `block.tls.enabled`, no default (ADR-0845); the CA bundle from `block.tls.caSecret`, no default; the rest as for `project`                                                                                                                             | the same shape as the `project` hop, for the block hop (block B6)                                                                                                                                                                                                                                         |
| `WIKI_HOST` / `WIKI_PORT`                                                                                                                                                                                                            | optional together — from `wiki.host` / `wiki.port`, neither with a chart default (ADR-1851 step 1); one set without the other refuses the boot                                                                                                                                                             | the wiki module's logic tier (wiki W6), called only by the six wiki tools. Both unset: no wiki, and the six tools are not offered. `create_wiki_page` also needs `QUEUE_HOST`. Unreachable does NOT fail the boot                                                                                         |
| `WIKI_REQUEST_TIMEOUT_SECONDS` / `WIKI_TLS_ENABLED` / `WIKI_TLS_CA_FILE` / `WIKI_TLS_DOMAIN` / `WIKI_TLS_CLIENT_CERT_FILE` / `WIKI_TLS_CLIENT_KEY_FILE`                                                                              | read only when `WIKI_HOST` and `WIKI_PORT` are set; then the timeout (`wiki.requestTimeoutSeconds`, `16`, schema `14..=18`) and `WIKI_TLS_ENABLED` are required, as for `memory`                                                                                                                           | the same shape as the `memory` hop, for the wiki hop                                                                                                                                                                                                                                                      |
| `QUEUE_HOST` / `QUEUE_PORT`                                                                                                                                                                                                          | optional together — from `queue.host` / `queue.port`, neither with a chart default (ADR-1851 step 1); one set without the other refuses the boot                                                                                                                                                           | the queue module's logic tier (queue QU8): the notice fetch beside each attested call, and the switch that queues `create_memory`. Both unset: no notice is fetched and `create_memory` is synchronous. Unreachable does NOT fail the boot                                                                |
| `QUEUE_NOTICE_TIMEOUT_MILLISECONDS` / `QUEUE_NOTICE_BREAKER_FAILURES` / `QUEUE_NOTICE_BREAKER_SECONDS` / `QUEUE_TLS_ENABLED` / `QUEUE_TLS_CA_FILE` / `QUEUE_TLS_DOMAIN` / `QUEUE_TLS_CLIENT_CERT_FILE` / `QUEUE_TLS_CLIENT_KEY_FILE` | read only when `QUEUE_HOST` and `QUEUE_PORT` are set; then the three knobs (`250`, `5`, `30`; schema `50..=1000`, `1..=100`, `1..=600`) and `QUEUE_TLS_ENABLED` are required                                                                                                                               | the notice bound, the breaker's N and T, and the same TLS shape as the `wiki` hop                                                                                                                                                                                                                         |
| `AGENT_PROMPT_HOST` / `AGENT_PROMPT_PORT`                                                                                                                                                                                            | required — from `agentPrompt.host` / `agentPrompt.port`, neither with a chart default (ADR-1851 step 3)                                                                                                                                                                                                    | the agent-prompt module's logic tier (agent-prompt AP6), called only by the seven agent-prompt tools. Absent refuses the boot naming the variable. Unreachable does NOT fail the boot: the seven tools answer a tool error                                                                                |
| `AGENT_PROMPT_REQUEST_TIMEOUT_SECONDS` / `AGENT_PROMPT_TLS_ENABLED` / `AGENT_PROMPT_TLS_CA_FILE` / `AGENT_PROMPT_TLS_DOMAIN` / `AGENT_PROMPT_TLS_CLIENT_CERT_FILE` / `AGENT_PROMPT_TLS_CLIENT_KEY_FILE`                              | the timeout (`agentPrompt.requestTimeoutSeconds`, `16`, schema `14..=18`) and `AGENT_PROMPT_TLS_ENABLED` are required, as for `block`; the other four are read when TLS is on                                                                                                                              | the same shape as the `block` hop, for the agent-prompt hop                                                                                                                                                                                                                                               |
| `AUDIT_HOST` / `AUDIT_PORT`                                                                                                                                                                                                          | required — from `audit.host` / `audit.port`, neither with a chart default (ADR-1851 step 3)                                                                                                                                                                                                                | the audit module's logic tier (audit AU10), called only by `POST /admin/auth-events`. Absent refuses the boot naming the variable. Unreachable does NOT fail the boot: the route answers `503`                                                                                                            |
| `AUDIT_REQUEST_TIMEOUT_SECONDS` / `AUDIT_TLS_ENABLED` / `AUDIT_TLS_CA_FILE` / `AUDIT_TLS_DOMAIN` / `AUDIT_TLS_CLIENT_CERT_FILE` / `AUDIT_TLS_CLIENT_KEY_FILE`                                                                        | the timeout (`audit.requestTimeoutSeconds`, `16`, schema `14..=18`) and `AUDIT_TLS_ENABLED` are required, as for `agent-prompt`; the other four are read when TLS is on                                                                                                                                    | the same shape as the `agent-prompt` hop, for the audit hop                                                                                                                                                                                                                                               |
| `ADR_HOST` / `ADR_PORT`                                                                                                                                                                                                              | optional together — from `adr.host` / `adr.port`, neither with a chart default (ADR-1851 step 1); one set without the other refuses the boot, and a Kubernetes service-link `ADR_PORT=tcp://…` alone counts as unset                                                                                       | the adr module's logic tier (adr S7), called only by the five adr tools. Both unset: no adr, and the five tools are not offered. Unreachable does NOT fail the boot: the five tools answer a tool error                                                                                                   |
| `ADR_REQUEST_TIMEOUT_SECONDS` / `ADR_TLS_ENABLED` / `ADR_TLS_CA_FILE` / `ADR_TLS_DOMAIN` / `ADR_TLS_CLIENT_CERT_FILE` / `ADR_TLS_CLIENT_KEY_FILE`                                                                                    | read only when `ADR_HOST` and `ADR_PORT` are set; then the timeout (`adr.requestTimeoutSeconds`, `16`, schema `14..=18`) and `ADR_TLS_ENABLED` are required, as for `audit`                                                                                                                                | the same shape as the `audit` hop, for the adr hop                                                                                                                                                                                                                                                        |
| `RECALL_HOST` / `RECALL_PORT`                                                                                                                                                                                                        | optional together — from `recall.host` / `recall.port`, neither with a chart default (ADR-1851 step 1); one set without the other refuses the boot, and a Kubernetes service-link `RECALL_PORT=tcp://…` alone counts as unset                                                                              | the recall module's orchestrator (recall R5), called only by the `recall` tool. Both unset: no recall, and the tool is not offered. Unreachable does NOT fail the boot: the tool answers a tool error                                                                                                     |
| `RECALL_REQUEST_TIMEOUT_SECONDS` / `RECALL_HANDLE_TTL_SECONDS` / `RECALL_HANDLE_MAX_BYTES` / `RECALL_TLS_ENABLED` / `RECALL_TLS_CA_FILE` / `RECALL_TLS_DOMAIN` / `RECALL_TLS_CLIENT_CERT_FILE` / `RECALL_TLS_CLIENT_KEY_FILE`        | read only when `RECALL_HOST` and `RECALL_PORT` are set; then the timeout (`recall.requestTimeoutSeconds`, `16`, schema `14..=18`), the handle TTL (`recall.handleTtlSeconds`, `3600`, `60..=3600`), the handle cap (`recall.handleMaxBytes`, `131072`, `1..=131072`) and `RECALL_TLS_ENABLED` are required | the same shape as the `adr` hop, for the recall hop; the handle cache uses the rate limiter's Valkey, so it adds no `VALKEY_*` variable                                                                                                                                                                   |
| `YADGAR_TRUST_UNAUTHENTICATED_HEADERS`                                                                                                                                                                                               | unset                                                                                                                                                                                                                                                                                                      | `1` trusts caller identity — development only. Unset resolves the bearer token against `iam`                                                                                                                                                                                                              |
| `YADGAR_ALLOWED_ORIGINS`                                                                                                                                                                                                             | required — empty when `cors.enabled` is false (false wins over both keys below), else from `cors.allowedOrigins`, else `https://` + `global.hostname`; EMPTY is a real answer                                                                                                                              | comma-separated browser origins for the Origin check (not CORS). Empty rejects every browser origin. A wildcard, an `http://` entry without the switch below, and any entry a browser could never send (uppercase, a path or trailing slash, a default port) refuse the boot                              |
| `YADGAR_ALLOWED_ORIGINS_ALLOW_HTTP`                                                                                                                                                                                                  | required — from `cors.allowHttpOrigins`, exactly `1` or `0`, no default (ADR-0569)                                                                                                                                                                                                                         | `1` admits `http://` entries in `YADGAR_ALLOWED_ORIGINS`. Development only                                                                                                                                                                                                                                |
| `YADGAR_VALKEY_ADDR`                                                                                                                                                                                                                 | **required**                                                                                                                                                                                                                                                                                               | the shared cache holding D74's token buckets. Unset EXITS at boot                                                                                                                                                                                                                                         |
| `VALKEY_TLS_ENABLED`                                                                                                                                                                                                                 | required UNCONDITIONALLY — from `valkey.tls.enabled`, no default (ADR-0845)                                                                                                                                                                                                                                | TLS on the cache hop (ADR-0852, B-V3). Exactly `1` or `0`; absent, empty or anything else EXITS at boot naming it and `valkey.tls.enabled`. `1` dials `rediss://` at the cache's fixed TLS port (6380), never at `YADGAR_VALKEY_ADDR`'s own port, and refuses a cache that does not serve TLS             |
| `VALKEY_TLS_CA_FILE`                                                                                                                                                                                                                 | required when `VALKEY_TLS_ENABLED` is `1` — `/var/run/config/valkey-ca/ca.pem` from `valkey.tls.caSecret`                                                                                                                                                                                                  | the ONLY trust store for the cache: no platform or public root is added. Unreadable, or holding no certificate, EXITS at boot naming the path                                                                                                                                                             |
| `VALKEY_TLS_CLIENT_CERT_FILE` / `VALKEY_TLS_CLIENT_KEY_FILE`                                                                                                                                                                         | unset; rendered with `VALKEY_TLS_ENABLED=1` when `clientCertificate.secret` is set                                                                                                                                                                                                                         | the same `gateway-client-tls` leaf the other hops present, so a cache at `clientAuth: optional`/`required` can verify this gateway. Both or neither; unreadable EXITS. `VALKEY_TLS_DOMAIN` is refused: `redis` verifies the dialled host                                                                  |
| `YADGAR_RATE_LIMITS`                                                                                                                                                                                                                 | required — from `rateLimit.limits`; EMPTY is a real answer                                                                                                                                                                                                                                                 | `<module>.<kind>=<rate>:<burst>`, comma-separated. e.g. `task.write=2:120`                                                                                                                                                                                                                                |
| `YADGAR_RATE_LIMIT_DEFAULT`                                                                                                                                                                                                          | required — from `rateLimit.default`                                                                                                                                                                                                                                                                        | the bucket for a `(module, kind)` nobody named                                                                                                                                                                                                                                                            |
| `YADGAR_RATE_LIMIT_TIMEOUT_MS`                                                                                                                                                                                                       | required — from `rateLimit.timeoutMs`                                                                                                                                                                                                                                                                      | how long one bucket lookup may take before the call falls back to the local floor                                                                                                                                                                                                                         |
| `YADGAR_MAX_REPLICAS`                                                                                                                                                                                                                | required — from `autoscaling.maxReplicas`, else `replicaCount`                                                                                                                                                                                                                                             | the autoscaler's ceiling, and the divisor of the degraded floor. Unset EXITS at boot                                                                                                                                                                                                                      |
| `YADGAR_VALKEY_PASSWORD_FILE`                                                                                                                                                                                                        | unset                                                                                                                                                                                                                                                                                                      | a FILE holding the cache's `requirepass`. Unset dials the cache unauthenticated and WARNs; set-but-unreadable or empty EXITS at boot                                                                                                                                                                      |
| `YADGAR_CREDENTIAL_TTL_SECONDS`                                                                                                                                                                                                      | `30`                                                                                                                                                                                                                                                                                                       | how long one resolved credential is reused. The backstop for a missed invalidation event; `0` disables the cache; above `300` EXITS at boot                                                                                                                                                               |
| `NATS_URL`                                                                                                                                                                                                                           | unset                                                                                                                                                                                                                                                                                                      | the broker carrying D72's cache invalidation. Unset consumes NOTHING and WARNs at every boot; unreachable or REFUSED is loud and retried                                                                                                                                                                  |
| `NATS_USER`                                                                                                                                                                                                                          | unset                                                                                                                                                                                                                                                                                                      | the broker account this gateway authenticates as. It is NOT `iam`'s. Set without `NATS_PASSWORD_FILE` EXITS at boot                                                                                                                                                                                       |
| `NATS_PASSWORD_FILE`                                                                                                                                                                                                                 | unset                                                                                                                                                                                                                                                                                                      | a FILE holding that account's password. Unset is REFUSED by a broker that demands one, and says so; set-but-unreadable, empty, or without a user EXITS                                                                                                                                                    |
| `NATS_TLS_ENABLED`                                                                                                                                                                                                                   | required whenever `NATS_URL` is set — from `nats.tls.enabled`, no default (ADR-0845)                                                                                                                                                                                                                       | TLS on the broker hop (ADR-0852, B-N3). Exactly `1` or `0`; absent, empty or anything else EXITS at boot naming it and `nats.tls.enabled`. `1` refuses a broker that does not serve TLS rather than dialling it in cleartext                                                                              |
| `NATS_TLS_CA_FILE`                                                                                                                                                                                                                   | required when `NATS_TLS_ENABLED` is `1` — `/var/run/config/nats-ca/ca.pem` from `nats.tls.caSecret`                                                                                                                                                                                                        | the ONLY trust store for the broker, on every dial and reconnect: no platform or public root is added. Unreadable, or holding no certificate, EXITS at boot naming the path                                                                                                                               |
| `NATS_TLS_CLIENT_CERT_FILE` / `NATS_TLS_CLIENT_KEY_FILE`                                                                                                                                                                             | unset; rendered with `NATS_TLS_ENABLED=1` when `clientCertificate.secret` is set                                                                                                                                                                                                                           | the same `gateway-client-tls` leaf the gRPC hops present, so a broker at `clientAuth: required` can verify this gateway. Both or neither; unreadable EXITS. `NATS_TLS_DOMAIN` is refused: async-nats verifies the `NATS_URL` host                                                                         |
| `YADGAR_TRUSTED_PROXY_HOPS`                                                                                                                                                                                                          | always rendered, empty included; UNSET is the declared `Undeclared` state (an argued ADR-0569 exception)                                                                                                                                                                                                   | how many proxies append to `X-Forwarded-For` in front. Unset RECORDS NO SOURCE ADDRESS; a non-number EXITS at boot                                                                                                                                                                                        |
| `YADGAR_TRUSTED_PROXY_CIDRS`                                                                                                                                                                                                         | required, empty allowed; always rendered from `sourceAddress.trustedProxyCidrs`, comma-separated                                                                                                                                                                                                           | which peers may be those proxies (CIDRs, IPv4 or IPv6, ADR-0520). `X-Forwarded-For` is read only when the socket peer is inside one. Set with the hop count or not at all: either alone, or ranges beside 0 hops, EXITS at boot; an entry that is not a CIDR EXITS naming it                              |
| `YADGAR_LOGIN_RATE_LIMIT`                                                                                                                                                                                                            | required — from `credentialLimits.attributed`                                                                                                                                                                                                                                                              | `<rate>:<burst>` for `/auth/login`, `/auth/enrol`, `/auth/whoami` and `/auth/logout` (each its own bucket), per ATTRIBUTABLE client address                                                                                                                                                               |
| `YADGAR_LOGIN_UNATTRIBUTED_RATE_LIMIT`                                                                                                                                                                                               | required — from `credentialLimits.unattributed`                                                                                                                                                                                                                                                            | the same, per OBSERVED HOP, which is what applies while no trust boundary is declared                                                                                                                                                                                                                     |
| `YADGAR_ADMIN_RATE_LIMIT`                                                                                                                                                                                                            | required — from `adminLimits.attributed`                                                                                                                                                                                                                                                                   | `<rate>:<burst>` for the ten `/admin/*` verbs, per ATTRIBUTABLE client address. A THIRD bucket rather than a share of login's, and each verb keys its own within it                                                                                                                                       |
| `YADGAR_ADMIN_UNATTRIBUTED_RATE_LIMIT`                                                                                                                                                                                               | required — from `adminLimits.unattributed`                                                                                                                                                                                                                                                                 | the same, per OBSERVED HOP                                                                                                                                                                                                                                                                                |
| `YADGAR_ADMIN_BOOTSTRAP_TOKEN_FILE`                                                                                                                                                                                                  | unset (an argued ADR-0569 exception)                                                                                                                                                                                                                                                                       | a FILE holding D73's bootstrap token. **Unset DISABLES the bootstrap path** and serves everything else; set-but-unreadable EXITS at boot. Watched (ADR-0523): rotating the Secret restarts the pod                                                                                                        |
| `YADGAR_ADMIN_REFUSE_PRE_MINTED_USER_ID`                                                                                                                                                                                             | required — from `adminBootstrap.refusePreMintedUserId`, exactly `1` or `0`, no default (ADR-0569)                                                                                                                                                                                                          | `1` refuses the pre-minted `user_id` arm of bootstrap `/admin/create-user` with a `503` before the token is compared; `0` (shipped) admits it                                                                                                                                                             |
| `RUST_LOG`                                                                                                                                                                                                                           | chart renders `info`; the binary also falls back to `info` (an argued ADR-0569 exception)                                                                                                                                                                                                                  | a default, because an unset `RUST_LOG` enables nothing at all                                                                                                                                                                                                                                             |
| `TASK_TLS_CLIENT_CERT_FILE` / `TASK_TLS_CLIENT_KEY_FILE`                                                                                                                                                                             | unset                                                                                                                                                                                                                                                                                                      | the certificate this gateway PRESENTS to `task`, and its key — mutual TLS (ADR-0516). Off by default even when `TASK_TLS_ENABLED` is `1`. Both or neither: half an identity EXITS at boot naming the variable                                                                                             |
| `IAM_TLS_CLIENT_CERT_FILE` / `IAM_TLS_CLIENT_KEY_FILE`                                                                                                                                                                               | unset                                                                                                                                                                                                                                                                                                      | the same for the `iam` hop. The chart points every prefix at ONE mounted leaf; the prefixes exist so one hop can be cut over before the other                                                                                                                                                             |
| `TLS_ROTATION_POLL_SECS` / `TLS_ROTATION_SPLAY_MAX_SECS`                                                                                                                                                                             | deleted (step 2b)                                                                                                                                                                                                                                                                                          | no longer an environment variable. This binary reads the rotation schedule from `yadgarhq/config`'s `shared.yaml` (`tlsRotation.pollSeconds` / `splayMaxSeconds`), mounted at `/etc/yadgar/config/shared/shared.yaml`. No compiled-in default: an absent or empty knob refuses to boot (ADR-0569)         |

## The workspace a caller claims, and what is refused

Every `tools/call` carries `x-yadgar-project`. `/admin/*` is not project-scoped
(ledger 1545): it neither requires nor checks the header. Until
ledger 881 the gateway checked that the header was PRESENT and nothing else: the
value went into the `Scope` unexamined, and `task-db` bound it straight into the
row. A caller could name any string on a write, and the named project's
`task_counter` advanced — a corruption of the partition key, which D52 says no
later pass can merge back.

Name resolution is **always enforced**; `projectValidation.mode` is removed
(OQ2), and a chart that sets it fails to render. The registered set is loaded
from `ProjectService.ListProjects` at boot, re-loaded on
`projectValidation.registryPollSeconds`, and re-loaded at once when a replica
publishes a change (`yadgar.project.registry.changed`). Each claim is walked
against the rows the caller may resolve (organisation rows, and the caller's
own private and local rows) by ANCESTOR, never by exact match, because a
monorepo subpath declared in a `.yadgar/project-id` marker is the DESIGNED
shape (D53). The call is stamped with the resolved row's id. A row whose kind
the registry did not state admits nobody.

| terminal state                  | condition                                                                                                                                  | the answer                                                |
| ------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------- |
| `MISSING_WORKSPACE`             | no `x-yadgar-project` at all — shipped in ledger 739 and unchanged here                                                                    | `400`, `INVALID_ARGUMENT`                                 |
| `PROJECT_INVALID`               | the value is not a project path; refused BEFORE resolution, and never echoed back                                                          | `400`, the grammar stated                                 |
| `PROJECT_UNREGISTERED_ORG`      | the nearest registered ancestor is a single-segment namespace ANCHOR (ADR-0673)                                                            | `400`, "open a PR against `<source_repo>`"                |
| `PROJECT_UNREGISTERED_PERSONAL` | no row the caller may resolve matches the name                                                                                             | `400`, run `yaadgaar project create`                      |
| `PROJECT_AMBIGUOUS`             | the name matches more than one row the caller may resolve                                                                                  | `409`; tell the operator                                  |
| `PROJECT_REGISTRY_UNAVAILABLE`  | the registry has NEVER loaded, so no claim can be checked (ADR-0674)                                                                       | `503`, and a reason distinct from all four above          |
| `PROJECT_ARCHIVED`              | the claim RESOLVES to an archived project and the tool WRITES (ADR-0941)                                                                   | `400`; a read of the same project is served               |
| `PROJECT_NOT_MEMBER`            | a private project the caller does not own, or (under `orgGrants: enforcing`) an organisation project none of the caller's teams is granted | `403`, `PERMISSION_DENIED`; one body for every non-member |
| `PROJECT_READ_ONLY`             | under `orgGrants: enforcing`, a WRITE to an organisation project the caller's teams may only read (ADR-0963 (3))                           | `403`, `PERMISSION_DENIED`; reads are served              |

**Team grants on organisation projects** (ADR-0962, `plans/team-access.md`) have
their own knob, `projectValidation.orgGrants`, shipped as `counting`. A grant
names a team, is `read` or `readWrite`, and covers its row and every row beneath
it; the caller's teams come from `iam` only, so a trusted-header caller has none.
On an org row the order is grant, then level, then archived, so a caller with no
grant learns nothing about archive state. Under `counting` a miss increments
`yadgar_gateway_project_grant_shadow_total{verdict}` (`no_grant` or `read_only`)
and the call is judged exactly as before; under `enforcing` it is refused
`PROJECT_NOT_MEMBER` or `PROJECT_READ_ONLY`. `enforcing` refuses to boot with
trusted headers. The gauge
`yadgar_gateway_project_registry_org_rows_without_effective_grant` counts org
rows no team can reach, so a dropped grant relay is loud.

An archived project refuses WRITES and still answers READS (ADR-0941): archive
keeps history, so `find_tasks` and `read_task` resolve as usual, and
`create_task`, `edit_task` and `transition_task` count under `PROJECT_ARCHIVED`.
Whether a call writes comes from the tool name — the rule that also sets
`CallRecord.kind`. The registry load carries each row's status, and an alias
carries the status of the row it names. Archived rows are NOT dropped from the
walk, so a claim BENEATH an archived project lands on it and its write is refused
too — the resolved project is archived; a live project deeper in the path still
wins, as the deepest match always does. An archived namespace anchor is still an
anchor: the answer stays `PROJECT_UNREGISTERED_ORG`. Only
`PROJECT_STATUS_ARCHIVED` counts as archived; `UNSPECIFIED` and unknown values are
served.

A namespace anchor is resolved THROUGH and is never a landing site, including when
it is named exactly: a registered `yadgarhq` exists to say "this repository is not
registered, and here is the repository whose pull-request flow governs the
namespace", not to be a bucket every unregistered repository's work pools into
(ADR-0673). Composing that remediation needs the anchor row's `source_repo`, which
the loaded set deliberately does not carry, so the refusal path — and only the
refusal path — dials `ResolveProject`. **If that dial fails the refusal still
stands**: the classification came from the loaded set, so the answer stays a `400`
carrying its reason and only the prose degrades. It never becomes a `500`.

Two series, and both are needed:

- `yadgar_gateway_project_refusal_total{reason}` — one label per state above.
- `yadgar_gateway_project_resolution_total{outcome}` — `exact` or `ancestor`, on
  every successful resolution. Without it, a gateway serving no traffic reads
  identically to one whose canonicalisation is perfect.
- `yadgar_gateway_project_registry_loaded` — `1` once a load has EVER succeeded,
  published from boot rather than from the poll loop so "never loaded" and "never
  scraped" are different observations.

## The source address, and what bounds login

`POST /auth/login` and `POST /auth/enrol` are the only surfaces a stranger
reaches with no credential, and each costs `iam` a full Argon2id verification
whether or not the username exists. D74's buckets cannot cover them: those key on
`(user, module, kind)`, and a login has no user until it succeeds. So they bucket
on the SOURCE ADDRESS instead, in their own key space, at their own rates.

Which needs an address the caller cannot choose, and that is what
`YADGAR_TRUSTED_PROXY_HOPS` and `YADGAR_TRUSTED_PROXY_CIDRS` declare. Each proxy
APPENDS the address it saw to `X-Forwarded-For`, so the gateway reads the entry
that many places from the RIGHT. Everything to the left of that index is text the
caller could have written.

**The depth says where to read; the ranges say whether to believe it**
(ADR-0520). The gateway reads the header only when the address on its own socket
is inside one of the declared ranges. A peer outside every range is throttled on
its own address and records no source address. The two are declared together or
not at all, and the gateway refuses to start on either one alone. Declare the
address the pod sees on the socket: under `externalTrafficPolicy: Cluster` that
is the node, not the ingress pod (the SNAT trap,
`audit-store-and-source-address-design.md` §5).

**The default refuses.** Unset means unknown, and an unknown address is recorded
as nothing rather than guessed — because the naive guess is the LEFTMOST entry,
which is exactly the one the caller controls. An audit record carrying a forged
address is worse than one carrying none: the empty field is honestly empty, the
forged one reads as evidence (ADR-0491).

A hop count and ranges rather than an ingress-specific resource, per D80: yadgar
runs on EKS, AKS and GKE and behind NGINX, Traefik, HAProxy, an ALB or an
Application Gateway. Every one of them appends to this header; only the depth and
the peer address differ, and those are what an operator declares once.

Leaving it unset costs two things and neither is an outage. Authentication events
carry no source address. And the two endpoints are bounded per OBSERVED HOP —
behind an ingress, one bucket for everybody — so `YADGAR_LOGIN_UNATTRIBUTED_RATE_LIMIT`
applies rather than `YADGAR_LOGIN_RATE_LIMIT`. Those two numbers are different
CONTROLS rather than two strengths of one. The attributable one prevents guessing.
The shared one bounds the Argon2id CPU a stranger can spend, and is deliberately
loose: a guess-prevention rate on a key everybody shares would let one attacker
refuse every login in the installation.

**There is no lockout.** A per-username lockout answers a question about a
USERNAME, so refusing early on a locked account tells a stranger which usernames
exist — reopening the timing oracle `iam`'s `LOGIN_RESPONSE_FLOOR_MS` exists to
close. It is also an availability weapon: anyone who can guess at a name can lock
the person behind it out. Any lockout has to be paid BEHIND the floor, inside
`iam`, and it needs a durable failed-attempt counter that the contract has no
field for.

The throttle above does not have that problem, and the reason is structural
rather than argued: it runs BEFORE the request body is parsed, so at the point the
decision is made no username is in scope that the outcome could depend on. A 429
is fast, a real attempt is floored, and the difference names an address's budget
rather than an account's existence.

## Rate limiting

Every user-attributed call spends a token from a bucket keyed on
`(user, module, kind)` (D74). An empty bucket is `429` with an exact
`Retry-After`. Nothing runs on a timer: the refill is computed from elapsed time
on each request.

**The buckets live in Valkey, and the read-compute-write is one Lua script.** This
is the whole reason the module is not a `HashMap`. The gateway runs at least two
replicas and scales to six; done as a read then a write, two replicas both see one
token left, both allow, and the configured limit is quietly multiplied by the
replica count — under exactly the load the limit exists for. `tests/rate_limit.rs`
measures both: 200 concurrent callers against a bucket of 20 were granted **200**
by a read-then-write and exactly **20** by the script.

The script reads Valkey's own clock rather than taking one from the caller, so
replica clock skew cannot buy anybody extra tokens.

**A key's lifetime is a property of the deployment, not of the bucket that wrote
it.** An absent key is read as a full bucket, so a key must outlive the refill
window of whichever bucket READS it — and the writer's window is the same number
only while nobody changes a limit. Every key therefore gets one hour, and a bucket
that would take longer than an hour to refill is refused at boot.

**The user id reaches the key hashed.** It is caller-supplied under
`YADGAR_TRUST_UNAUTHENTICATED_HEADERS`, and the key lands in the one Valkey D21
shares with four other subsystems under `allkeys-lru`. Hashing bounds the size of
a key; it does not bound how many a caller can mint, and that half is inside D74's
posture — capacity protection, not authorisation.

**If Valkey cannot answer, the call PROCEEDS under a local floor** — each replica
holds callers to `rate / YADGAR_MAX_REPLICAS` in process, so six replicas sum to
the configured rate and never more. It is loud:
`yadgar_gateway_rate_limit_degraded_total` counts every degraded call under
`unreachable`, `timeout`, `error` or `unauthenticated`, and under whether the
outcome was `allowed`, `throttled` or `refused`, and a warning is logged. The argument is on `limit::Decision::Degraded`; the
short form is that D74 calls this capacity protection rather than authorisation,
and this Valkey is one replica with no persistence, so failing closed would make
it a hard dependency of every call at the one hop all traffic already passes
through — while failing open with no floor at all would leave the number
unenforced for the length of the outage.

**A cache that REFUSES this gateway's credential is the one case that does not
proceed.** `YADGAR_VALKEY_PASSWORD_FILE` names a file holding the cache's
`requirepass`; unset means the cache asks for none, and gateway warns at every
boot that the hop is unauthenticated. Set with nothing readable behind it, the
pod exits at boot naming the path — it never falls back to an unauthenticated
connection. And if the cache demands a password this process cannot satisfy, the
call is REFUSED with a `503`, counted under `unauthenticated` / `refused`, rather
than held to the floor above.

The floor is for an OUTAGE, and every clause of the argument for it depends on
the failure being transient. A rejected credential is not: it is a deployment
somebody assembled wrong, it will still be wrong on the next call, and failing
open onto the floor for ever would be a rate limiter that reads healthy while
enforcing a sixth of what it says. Nothing dials the cache at boot, deliberately,
so this cannot be caught earlier than the first call.

**Per-user overrides are wired.** D74 puts them on `ResolveCredentialResponse`,
`attest` maps them into `limit::Overrides`, and `Limits::effective` merges them
over the configured defaults — one lookup answering both "who are you" and "what
may you spend". On the trusted-header path they stay empty, because no credential
is resolved and no header could carry a limit; empty means the configured default
applies.

An override this gateway **cannot enforce refuses the whole credential** rather
than being dropped, because dropping it applies the default instead and silently
undoes whoever set it. That includes the contract's DENY — an entry with
`rate = 0, burst = 0`: `limit::Bucket` has no representation for a denial, and
`validate` refuses a zero rate because the Lua script turns it into a permanent
lockout with a 24-hour `Retry-After`.

**Be clear about what that costs, because it is not a throttle.** A refused
credential fails ATTESTATION, so the person loses reads as well as writes, on every
call, until an admin clears the row — an admin who denied `task.write` takes away
much more than they asked for. It answers `500` with its own body and its own
`FAILED_PRECONDITION` metric label, deliberately distinct from the `503` and
`UNAVAILABLE` of an `iam` outage: the two were byte-identical at first, which would
have sent an operator hunting an outage that was not happening. A narrower answer
needs a `Decision::Denied` in `limit.rs`.

An entry with `limit` unset is skipped rather than read as a denial, on the
contract's own instruction — and it is skipped **before** its `kind` or `module` is
judged, so a cleared override carrying a nonsense kind stays "no override for that
bucket" instead of becoming a refusal.

## Mutual TLS, and a renewed certificate arriving by restart

**This gateway serves no certificate**, so unlike every other module the material
it holds is entirely inbound-facing: the CA bundles it verifies `task`, `iam`, `project`, `tag`, `memory`, `wiki`, `queue`, `block`, `agent-prompt`, `audit`, `adr`, `recall`, NATS and Valkey
against, and — once ADR-0516's cut-over runs — the client certificate it presents
to its peers. TLS at the edge is terminated by the ingress in front of it (D71, D80),
and `gateway-tls` is never read by this process.

**One leaf, every peer.** `gateway-client-tls` is this process's identity
rather than a property of a hop, so the chart mounts it once at
`/var/run/secrets/client-cert` and points every prefix at the same two files.
The prefixes still keep the hops apart, so `task` can be cut over before `iam`.

**Both files are read ONCE**, and nothing re-reads a dialled channel's material.
cert-manager renews 30 days before expiry and kubelet refreshes the mount — a
DIRECTORY, never `subPath`, precisely so it does — but the process would go on
presenting its day-0 leaf until something restarted it. So `rotate` hashes what
`main` opened, and on a change logs which file and the old and new fingerprint,
waits out this pod's splay, drains, and returns 0 (ADR-0523).

**That is not a nicety here, it is the deadline.** ADR-0516 records that an
expired CLIENT leaf STOPS a hop rather than weakening it, so an unwatched gateway
would keep answering `/` and stop being able to reach `iam` or `task`, on a date,
with nothing having warned. `yadgar_tls_certificate_not_after_seconds` carries the
expiry of the leaf actually loaded — one series, `kind="client"`, because that is
the only certificate this process holds.

**Two of the watched files are not certificates.** The password this gateway
presents to the shared cache (D74) and the one it presents to the broker (D72)
are read once at boot and then held as values for the life of the process — the
first baked into `Limiter`, the second into an `async-nats` client. ADR-0523's
rule is about provenance rather than payload, so both are members of the set.
Rotating either without a restart costs more than a stale bundle does: the cache
password is on the hot path of every user-attributed call and
`limit::Decision::Unauthenticated` deliberately does not take the fail-open floor
an unreachable cache takes, so every such call becomes a refusal; the broker
password fails quieter and lasts longer, because the consumer redials against
`AuthorizationViolation` for ever and no invalidation is consumed, so a revoked
credential keeps working until its cached identity ages out. Both are set on the
deployment running today, so a reference pod watches five files rather than
three. They stay optional for the off-reference deployment that runs an open
cache or an open broker (D80): there a credential names no file, and nothing is
watched for it rather than a path that never existed.

**The drain is bounded now, and it had to become so in the same change.**
`terminationGracePeriodSeconds` bounds a drain kubelet started; the watcher ends
the serve itself, so kubelet's clock never runs — and tokio never unregisters a
libc signal handler, so once the rotation arm wins the `select!` a later SIGTERM
is swallowed and only SIGKILL is left. `yadgar_lifecycle::DRAIN_BUDGET` is 25s
against the default 30s grace period, and its clock starts when shutdown is
REQUESTED. The crate's `tests/drain.rs` is the regression that keeps a budget
measuring the server's whole life from coming back.

**The watcher itself is `yadgar-lifecycle`'s now**, pinned by tag per ADR-0526.
`src/rotate.rs` was the THIRD copy of `iam`'s and `src/serve.rs` held one of five
copies of `shutdown`, which is the state ADR-0523 asked to be ended before it
arrived. What is left in this repository is `rotate::watch_set` — the one
expression naming what a `gateway` reads at boot — and the `Material`
implementations that say which files an upstream's configuration and a broker
credential read.

**That function is the point of the lift, not the de-duplication.** The set used
to be two chained builder calls in `main.rs`, and no test here spawned the binary
then: either could be deleted and every test still passed. `main.rs` calls `watch_set`
now and `tests/assembly.rs` calls the same function, so that edit turns a test
red. Measured rather than asserted: each of the five members was deleted in turn
and each deletion failed at least two cases in `tests/assembly.rs`.

## Balancing, and how an absent upstream becomes visible

The gateway balances across `task`'s replicas rather than pinning to one.

This was a real defect until `task`'s Service became headless: gRPC holds one
long-lived HTTP/2 connection, so against a virtual IP every request reached the
same upstream pod while the other sat idle looking healthy. The balancing itself
lives in `yadgar-dial`, shared with `task` rather than copied, because two
services holding their own copy is how they come to disagree about how they find
their peers.

**ALL TWELVE gRPC upstreams — `task`, `iam`, `project`, `tag`, `memory`, `block`, `agent-prompt`, `audit` and the optional `wiki`, `queue`, `adr` and `recall` —
go through that crate.** The `iam` hop used to build its own
`Endpoint`, because `iam`'s Service was a ClusterIP rather than headless at the
time. That made no difference to the balancing — a ClusterIP resolves to one address, so
one endpoint is all there ever was to hold, and kube-proxy picks the pod — and
it cost a second implementation of the rule that the URI scheme and the TLS
configuration are decided together (ADR-0514), which drifted once before a test
caught it.

**What it also cost was the only signal that says a dial is pointed at
nothing.** An absent upstream is no longer a failed boot (ADR-0532): the dial is
lazy, so the pod is `1/1 Running`, Argo reports `Healthy`, and every login
fails. `yadgar-dial` publishes `yadgar_dial_upstream_never_resolved{upstream}`
for that — `1` for a name that has not resolved since boot, `0` once it has,
and never back to `1` — and `deploy`'s `DialUpstreamNeverResolved` rule alerts
on it. The gauge is emitted from inside the crate, so the hop that bypassed the
crate published nothing: the series existed for `task`, `task-db` and `iam-db`,
and not for `iam` — the one hop carrying every login, enrolment and
attestation. Routing `iam` through `yadgar_dial` is what closes that.

**THIS USED TO CLOSE LESS FOR `iam` THAN FOR A HEADLESS UPSTREAM, AND LEDGER 615
CLOSED THE GAP.** CoreDNS answers a ClusterIP Service's A record from
`spec.clusterIP` alone; it consults that Service's EndpointSlices for nothing.
For a headless Service it answers with the ready endpoint addresses instead, and
NXDOMAIN when there are none. `iam` was a ClusterIP — the only one among the
upstreams `DialUpstreamNeverResolved` then covered, `task`, `task-db` and `iam-db` all
being headless. Scaling it to zero, or crash-looping every replica, left the
Service object answering its virtual IP: the dial resolved, and the gauge was
written `0` while every login, enrolment and attestation failed. A gateway that
RESTARTED into that outage published `0` as well.

**`iam`'s Service IS HEADLESS NOW** — `clusterIP: None` in its chart, shipped as
ledger 615. So that outage answers NXDOMAIN, a gateway starting during it
publishes `1`, and `DialUpstreamNeverResolved` fires for `iam` exactly as it does
for the others. Every upstream the rule covered then is headless, and the
gauge means one thing on every hop. **This section previously said the alert
could not fire for `iam` and that the fix was outstanding; both statements are
now wrong, and an operator reading them would understate the alerting that
exists.**

**THE GAUGE STILL ANSWERS A QUESTION ABOUT BOOT RATHER THAN ABOUT NOW**, and
that limit is real on every hop rather than special to one. It goes `1` to `0`
and never back: `dial` forbids a resolved upstream from returning to the
unresolved state, because a headless Service briefly answers nothing during a
rollout and acting on that would empty the balancer. So the series answers "did
this name resolve when this process started" — a restart during an outage reports
it, and an outage that begins after boot does not. That is a property of the
gauge, not of the Service type, and it is the same on `task`, `task-db`,
`iam-db` and `iam`.

`iam` published no series at all before the hop was routed through `yadgar_dial`,
so it goes from no signal to one that catches an `iam` Service that was never
created, a mistyped `IAM_HOST` and a resolver that is not answering when the pod
starts — the boot-time mistakes ADR-0532 made survivable, and therefore silent.

The label is the host dialled, so it is whatever `IAM_HOST` and `TASK_HOST` are
set to — `iam` and `task` in the reference deployment. There is no `service`
label: `dial` writes one dimension and the exporter adds no global one, so the
pod and the job come from the scrape.

## Installing

Install gateway from the published OCI chart: `helm install gateway oci://ghcr.io/yadgarhq/charts/gateway --version <version>`. The release pins that chart to the image digest.

A checkout of `chart/` renders `image.tag: latest`, a moving tag. Use a checkout for development only.

## Development

```bash
make proto    # refresh vendored protos from the pin in PROTO_VERSION
make test
```

The rate-limit tests need a real Valkey — a bucket's only interesting property
is what concurrent callers get, and nothing but a real server can answer that.
**CI runs them**: the shared workflow supplies a Valkey beside its MariaDB
(`yadgarhq/actions#30`). Locally they skip loudly without one, and **on a runner
they FAIL rather than skip** (`CI=true` with `YADGAR_TEST_VALKEY` unset is a
panic), so they cannot silently stop running if that service is ever removed.

```bash
podman run -d --rm --name valkey-test -p 16379:6379 \
    docker.io/valkey/valkey:9.1.1 --save "" --appendonly no
YADGAR_TEST_VALKEY=127.0.0.1:16379 cargo test --all-features -- --nocapture
```

`protoc` must be on `PATH` with its well-known types available — `build.rs`
honours `PROTOC_INCLUDE` and otherwise looks in `/usr/include`.
