# Migration notes

> **Read the entries below as run logs.** `yadgarhq/deploy` is retired (ADR-0803,
> ADR-0828) and `yadgarhq/argocd`'s `applicationsets/modules.yaml` was deleted
> (ADR-0848). An entry that tells you to act in either was true when it was
> written. The live places are `yadgarhq/argocd` (`applications/`, which sets
> `gateway.adminBootstrap` and `gateway.sourceAddress`) and the `platform` chart
> (the broker, the cache, and the `bootstrap-secrets` and `admin-bootstrap-token`
> hook Jobs that create `valkey-password`, `nats-auth-gateway` and
> `admin-bootstrap-token`). Checked at `argocd` a97616a and `platform` f41f081.

## The `audit` keys are required (audit AU10, ADR-1851 step 3, yaadgaar #1306)

**Breaking for every values file.** `audit.host`, `audit.port` and
`audit.tls.enabled` have no chart default and are required, and
`audit.tls.caSecret` is required whenever `audit.tls.enabled` is `true`:

- `audit.tls.enabled` is schema-`required` (ADR-0845), as
  `agentPrompt.tls.enabled` is. Absent fails `helm template` with the schema
  refusal, or with `audit.tls.enabled must be set to true or false; it renders
AUDIT_TLS_ENABLED`.
- `audit.host` (ADR-0705 R-c) is template-`required`. Absent fails with
  `audit.host names the audit service POST /admin/auth-events reads from`.
- `audit.port` is template-`required`, with no default. Absent fails with
  `audit.port names the port of the audit service`.
- `audit.tls.caSecret` (ADR-0705 R-a) is template-`required` whenever
  `audit.tls.enabled` is `true`.

What changes in the binary:

- The boot refuses a missing `AUDIT_HOST`, `AUDIT_PORT`,
  `AUDIT_REQUEST_TIMEOUT_SECONDS` or `AUDIT_TLS_ENABLED`, naming it. A
  service-link `AUDIT_PORT` (`tcp://...`) is no longer set aside: it is an
  unparsable port. The boot no longer logs `no audit configured`.
- `POST /admin/auth-events` always dials `audit`. An unreachable `audit` is
  still the opaque `503` (the dial is lazy, ADR-0532).

What to do:

- **This is step 3 of ADR-1851.** The parent chart states the keys
  (`yadgarhq/chart` chart#194, v0.98.12: `gateway.audit {host: audit, port:
50052, tls: {enabled: true, caSecret: audit-tls}}`) and `yadgarhq/argocd`
  states the same block (argocd#419, a91b9a9; live at parent 0.104.69 with
  `audit channel ready`), so pinning this release needs no further values
  change there.
- **Any other consumer states the keys BEFORE the pin moves.** An image run
  outside this chart must set the four variables above.

## The optional recall upstream and the `recall` tool (recall R5, yaadgaar #774)

**Not breaking.** A values file that does not state `recall.host` renders
exactly as before plus one inert default block (`recall.requestTimeoutSeconds`,
`recall.handleTtlSeconds`, `recall.handleMaxBytes`, `recall.tls.caSecretKey`,
`recall.tls.domain`). No `RECALL_*` variable and no `recall-ca` mount are
rendered. The binary then reads no `RECALL_*` variable, dials no recall, and
`tools/list` does not name `recall`; a call of it is the unknown-tool error. No
estate sets `recall.host` today (checked 2027-01-01: `yadgarhq/argocd`
`applications/yadgar.yaml` and `yadgarhq/chart` `chart/values.yaml` name no
`gateway.recall`).

This is step 1 of ADR-1851, as for `adr`: every new `recall.*` key is
optional, and `recall.host` and `recall.port` have no chart default, so the
parent chart's dial gate (`pre_pin_parent`) stays green at this pin. A
Kubernetes service-link `RECALL_PORT=tcp://…` with no `RECALL_HOST`, which every
gateway pod gets once a Service named `recall` exists in its namespace, counts
as unset.

To offer the tool, state all of these together:

```yaml
gateway:
  recall:
    host: recall # the recall Service (ADR-0705 R-c), no default
    port: 50052 # the module port, no default
    tls:
      enabled: false # required once host is set (ADR-0845)
      # caSecret: recall-tls  # required when enabled is true (R-a)
```

- The template refuses `recall.host` without `recall.tls.enabled` or without
  `recall.port`, and `enabled: true` without `recall.tls.caSecret`. Each
  refusal names the key.
- The binary refuses a boot where only one of `RECALL_HOST` and `RECALL_PORT`
  is set. With both set, `RECALL_REQUEST_TIMEOUT_SECONDS` (14..=18, chart
  default 16), `RECALL_HANDLE_TTL_SECONDS` (60..=3600, default 3600),
  `RECALL_HANDLE_MAX_BYTES` (1..=131072, default 131072) and
  `RECALL_TLS_ENABLED` are required, and their refusals name the `recall.*`
  chart key.
- **The handle cache is the shared Valkey** the rate limiter already dials
  (ADR-1667): no new `VALKEY_*` value, no new Secret. Each handle holds at most
  `recall.handleMaxBytes` bytes for `recall.handleTtlSeconds`. The worst-case
  footprint beside the 512 MB `allkeys-lru` instance is in docs
  `plans/adr-0705-knob-classification.md` (recall addendum).
- `recall`'s own ingress must admit the gateway on 50052 (recall P5,
  yaadgaar #755). This chart's `networkpolicy.yaml` is unchanged: the gateway's
  policy declares no egress.
- **`recall` serves real results only when every hop behind it is deployed**:
  `memory` (and `wiki` once registered), `rank`, `embed` and `tag`, with their
  ingress admitting `recall` (P5). Until then the tool answers `recall`'s
  `UNAVAILABLE`.
- **Keep `enabled: false` until `platform` mints `recall-tls`** and the recall
  chart serves TLS. A rendered `recall-ca` mount with no Secret stops the boot.
- The dial is lazy (ADR-0532): an absent `recall` costs the tool a tool error
  and nothing else.
- `PROTO_VERSION` stays v13.1.0: `yadgar/recall/v1` was already vendored
  through `memory.proto`'s import and carries every field R5 reads
  (`Hit.tags`, `RecallResponse.tag_rows`, `degraded_providers`, `reranked`).
  `PROTO_PATHS` now names it, so the client is a stated dependency.
- **The yadgar client must name `recall` before the estate turns the hop on**
  (recall R6, yaadgaar #768): its rules name the served tools.

The next steps, in order (ADR-1851, K-8), are yaadgaar follow-up work:

1. The parent fixture states `gateway.recall` and claims `RECALL_HOST` and
   `RECALL_PORT` in `scripts/tests/test_dial_agreement.py`; `yadgarhq/argocd`
   `applications/yadgar.yaml` states the same block, with `enabled: false`.
2. A later gateway release makes the keys required (`recall.tls.enabled` in
   the schema, `recall.host` and `recall.port` in the template), as `block`'s
   are.

## The optional adr upstream and the five adr tools (adr S7, yaadgaar #747)

**Not breaking.** A values file that does not state `adr.host` renders exactly
as before plus one inert default block (`adr.requestTimeoutSeconds`,
`adr.tls.caSecretKey`, `adr.tls.domain`). No `ADR_*` variable and no `adr-ca`
mount are rendered. The binary then reads no `ADR_*` variable, dials no adr,
and `tools/list` names none of `create_adr`, `read_adr`, `find_adrs`,
`edit_adr` and `transition_adr`; a call of one is the unknown-tool error. No
estate sets `adr.host` today (checked 2026-12-30: `yadgarhq/argocd`
`applications/yadgar.yaml` at 58bb930 and `yadgarhq/chart` `chart/values.yaml`
at 3253cf2 name no `gateway.adr`).

This is step 1 of ADR-1851, as for `audit`: every new `adr.*` key is optional,
and `adr.host` and `adr.port` have no chart default, so the parent chart's dial
gate (`pre_pin_parent`) stays green at this pin. A Kubernetes service-link
`ADR_PORT=tcp://…` with no `ADR_HOST`, which every gateway pod gets once a
Service named `adr` exists in its namespace, counts as unset.

To offer the five tools, state all of these together:

```yaml
gateway:
  adr:
    host: adr # the adr Service (ADR-0705 R-c), no default
    port: 50052 # the module port, no default
    tls:
      enabled: false # required once host is set (ADR-0845)
      # caSecret: adr-tls  # required when enabled is true (R-a)
```

- The template refuses `adr.host` without `adr.tls.enabled` or without
  `adr.port`, and `enabled: true` without `adr.tls.caSecret`. Each refusal
  names the key.
- The binary refuses a boot where only one of `ADR_HOST` and `ADR_PORT` is set.
  With both set, `ADR_REQUEST_TIMEOUT_SECONDS` (14..=18, chart default 16) and
  `ADR_TLS_ENABLED` are required, and their refusals name the `adr.*` chart
  key.
- `adr`'s own ingress must admit the gateway. This chart's `networkpolicy.yaml`
  is unchanged: the gateway's policy declares no egress.
- **Keep `enabled: false` until `platform` mints `adr-tls`** and the adr chart
  serves TLS. A rendered `adr-ca` mount with no Secret stops the boot.
- The dial is lazy (ADR-0532): an absent `adr` costs the five tools a tool
  error and nothing else.
- `PROTO_VERSION` moves from v11.2.1 to v13.1.0, the pin `adr` itself serves
  (`AdrFields.visibility = 13`, S2b). `PROTO_PATHS` adds `yadgar/adrapi/v1`,
  whose closure brings `yadgar/adr/v1`; `memory.proto` now imports
  `yadgar/recall/v1`, which the closure brings too. The other vendored changes
  are additive (`ReadWikiPageRequest.anchor`, memory search fields), and the
  gateway sends their zero values.
- **The yaadgaar client must list the five tools before the estate turns the
  hop on** (adr S8, yaadgaar #748): its `GATEWAY_TOOLS` list and rules name the
  served tools.

The next steps, in order (ADR-1851, K-8), are yaadgaar follow-up work:

1. The parent fixture states `gateway.adr` and claims `ADR_HOST` and
   `ADR_PORT` in `scripts/tests/test_dial_agreement.py`; `yadgarhq/argocd`
   `applications/yadgar.yaml` states the same block, with `enabled: false`.
2. A later gateway release makes the keys required (`adr.tls.enabled` in the
   schema, `adr.host` and `adr.port` in the template), as `block`'s are.

## The `agentPrompt` keys are required (agent-prompt AP6, ADR-1851 step 3, yaadgaar #822)

**Breaking for every values file.** `agentPrompt.host`, `agentPrompt.port` and
`agentPrompt.tls.enabled` have no chart default and are required, and
`agentPrompt.tls.caSecret` is required whenever `agentPrompt.tls.enabled` is
`true`:

- `agentPrompt.tls.enabled` is schema-`required` (ADR-0845), as
  `block.tls.enabled` is. Absent fails `helm template` with the schema
  refusal, or with `agentPrompt.tls.enabled must be set to true or false; it
renders AGENT_PROMPT_TLS_ENABLED`.
- `agentPrompt.host` (ADR-0705 R-c) is template-`required`. Absent fails with
  `agentPrompt.host names the agent-prompt service the seven agent-prompt tools
are sent to`.
- `agentPrompt.port` is template-`required`. Absent fails with
  `agentPrompt.port names the port of the agent-prompt service`.
- `agentPrompt.tls.caSecret` (ADR-0705 R-a) is template-`required` whenever
  `agentPrompt.tls.enabled` is `true`.

What changes in the binary:

- The boot refuses a missing `AGENT_PROMPT_HOST`, `AGENT_PROMPT_PORT`,
  `AGENT_PROMPT_REQUEST_TIMEOUT_SECONDS` or `AGENT_PROMPT_TLS_ENABLED`, naming
  it. A service-link `AGENT_PROMPT_PORT` (`tcp://...`) is no longer set aside:
  it is an unparsable port.
- The seven agent-prompt tools are always in `tools/list`. A call with no
  `agent-prompt` running is a tool error (the dial is lazy, ADR-0532), not the
  unknown-tool error.

What to do:

- **This is step 3 of ADR-1851.** The parent chart states the keys
  (`yadgarhq/chart` chart#155: `gateway.agentPrompt {host: agent-prompt, port:
50052, tls: {enabled: true, caSecret: agent-prompt-tls}}`) and
  `yadgarhq/argocd` states the same block (argocd#356, af10f99, live at parent
  0.74.7), so pinning this release needs no further values change there.
- **Any other consumer states the keys BEFORE the pin moves.** An image run
  outside this chart must set the four variables above.
- **`agent-prompt` must be deployed to be useful**, but the dial is lazy: an
  absent one costs the seven tools a tool error, and
  `DialUpstreamNeverResolved{upstream="agent-prompt"}` fires.

## `POST /admin/auth-events` and the optional audit upstream (audit AU10, yaadgaar #851; required since ADR-1851 step 3, see the entry above)

**Not breaking.** A values file that does not state `audit.host` renders
exactly as before plus one inert default block (`audit.requestTimeoutSeconds`,
`audit.tls.caSecretKey`, `audit.tls.domain`). No `AUDIT_*` variable and no
`audit-ca` mount are rendered. The binary then reads no `AUDIT_*` variable and
dials no audit. `POST /admin/auth-events` is served at every pin: with no audit
it answers an administrator the opaque `503`, after the usual `401`, `403` and
`400` checks. No estate sets `audit.host` today (checked 2026-12-28:
`yadgarhq/argocd` `applications/yadgar.yaml` and `yadgarhq/chart`
`chart/values.yaml` name no `audit`).

This is step 1 of ADR-1851, as for `agentPrompt`: every new `audit.*` key is
optional, and `audit.host` and `audit.port` have no chart default, so the parent
chart's dial gate (`pre_pin_parent`) stays green at this pin. A Kubernetes
service-link `AUDIT_PORT=tcp://…` with no `AUDIT_HOST`, which every gateway pod
gets once a Service named `audit` exists in its namespace, counts as unset.

To turn the route on, state all of these together:

```yaml
gateway:
  audit:
    host: audit # the audit Service (ADR-0705 R-c), no default
    port: 50052 # the module port, no default
    tls:
      enabled: false # required once host is set (ADR-0845)
      # caSecret: audit-tls  # required when enabled is true (R-a)
```

- The template refuses `audit.host` without `audit.tls.enabled` or without
  `audit.port`, and `enabled: true` without `audit.tls.caSecret`. Each refusal
  names the key.
- The binary refuses a boot where only one of `AUDIT_HOST` and `AUDIT_PORT` is
  set. With both set, `AUDIT_REQUEST_TIMEOUT_SECONDS` and `AUDIT_TLS_ENABLED`
  are required, and their refusals name the `audit.*` chart key.
- `audit`'s own ingress must admit the gateway (AU6, P7). This chart's
  `networkpolicy.yaml` is unchanged: the gateway's policy declares no egress.
- **Keep `enabled: false` until `platform` mints `audit-tls`** and the audit
  chart serves TLS. A rendered `audit-ca` mount with no Secret stops the boot.
- The dial is lazy (ADR-0532): an absent `audit` costs the route a `503` and
  nothing else.
- `PROTO_VERSION` moves from v11.2.0 to v11.2.1 (comment-only changes) and
  `PROTO_PATHS` adds `yadgar/auditapi/v1`, whose closure brings
  `yadgar/audit/v1`.

The next steps, in order (ADR-1851, K-8), are yaadgaar follow-up work:

1. The parent fixture states `gateway.audit` and claims `AUDIT_HOST` and
   `AUDIT_PORT` in `scripts/tests/test_dial_agreement.py`; `yadgarhq/argocd`
   `applications/yadgar.yaml` states the same block, with `enabled: false`.
2. A later gateway release makes the keys required (`audit.tls.enabled` in the
   schema, `audit.host` and `audit.port` in the template), as `block`'s are.

## The agent-prompt upstream and the seven agent-prompt tools, optional (agent-prompt AP6, yaadgaar #805; required since ADR-1851 step 3, see the entry above)

**Not breaking.** A values file that does not state `agentPrompt.host` renders
exactly as before plus one inert default block
(`agentPrompt.requestTimeoutSeconds`, `agentPrompt.tls.caSecretKey`,
`agentPrompt.tls.domain`). No `AGENT_PROMPT_*` variable and no
`agent-prompt-ca` mount are rendered. The binary then reads no
`AGENT_PROMPT_*` variable, dials no agent-prompt, and does not offer the seven
agent-prompt tools: `tools/list` names none of them, and a call of one is the
unknown-tool error. No estate sets `agentPrompt.host` today.

This is step 1 of ADR-1851, as for `wiki`: every new `agentPrompt.*` key is
optional, and `agentPrompt.host` and `agentPrompt.port` have no chart default,
so the parent chart's dial gate (`pre_pin_parent`) stays green at this pin.

To turn the agent-prompt tools on, state all of these together:

```yaml
gateway:
  agentPrompt:
    host: agent-prompt # the agent-prompt Service (ADR-0705 R-c), no default
    port: 50052 # the module port, no default
    tls:
      enabled: false # required once host is set (ADR-0845)
      # caSecret: agent-prompt-tls  # required when enabled is true (R-a)
```

- The template refuses `agentPrompt.host` without `agentPrompt.tls.enabled` or
  without `agentPrompt.port`, and `enabled: true` without
  `agentPrompt.tls.caSecret`. Each refusal names the key.
- The binary refuses a boot where only one of `AGENT_PROMPT_HOST` and
  `AGENT_PROMPT_PORT` is set. With both set,
  `AGENT_PROMPT_REQUEST_TIMEOUT_SECONDS` and `AGENT_PROMPT_TLS_ENABLED` are
  required, and their refusals name the `agentPrompt.*` chart key.
- `agent-prompt` checks no caller CN: it admits any leaf from its CA under
  `clientAuth` required. With TLS on, the gateway presents
  `gateway-client-tls`, as on every other hop.
- **Keep `enabled: false` until `platform` mints `agent-prompt-tls`** and the
  agent-prompt chart serves TLS. A rendered `agent-prompt-ca` mount with no
  Secret stops the boot.
- The dial is lazy (ADR-0532): an absent `agent-prompt` costs the seven tools a
  tool error and nothing else.
- Rate limits: reads spend `agent-prompt.read` and writes `agent-prompt.write`.
  An unconfigured pair takes the configured fallback.

The next steps, in order (ADR-1851, K-8):

1. `agent-prompt` and `agent-prompt-db` join `yadgarhq/chart`, so the parent
   renders an `agent-prompt` Service on 50052. The parent dial gate refuses an
   `AGENT_PROMPT_HOST` it cannot match to a Service.
2. The parent fixture states `gateway.agentPrompt` and claims
   `AGENT_PROMPT_HOST` and `AGENT_PROMPT_PORT` in
   `scripts/tests/test_dial_agreement.py`; `yadgarhq/argocd`
   `applications/yadgar.yaml` states the same block, with `enabled: false`.
3. A later gateway release makes the keys required
   (`agentPrompt.tls.enabled` in the schema, `agentPrompt.host` and
   `agentPrompt.port` in the template), as `block`'s are.

## `create_wiki_page` calls `SubmitWikiPage` and answers the queued job (queue QU12, yaadgaar #1029)

**Not breaking.** The six wiki tools exist only where `wiki.host` is set, and
no estate sets it: no client can have read the old answer. `tools::SERVED` and
`is_write` are unchanged. The chart is unchanged. `PROTO_VERSION` moves from
v11.0.0 to v11.2.0, which carries `WikiService.SubmitWikiPage` (v11.1.0) and
two comment-only or optional-field changes in vendored files this crate does not
compile into a new type (`Scope` doc comment, `CallRecord.subject` and
`CallRecord.subject_level`).

**What changes (client-visible, D11):** `create_wiki_page` calls wiki's
`SubmitWikiPage` with the attested `Scope` and the key (the caller's, or a fresh
one), never `CreateWikiPage`. The answer is

```json
{ "queued": true, "job_id": "…", "idempotency_key": "…" }
```

in place of `id`, `version`, `project_id` and the tag statuses, with
`"warnings": [...]` when wiki sends any (`LARGE_PAGE:`). A refusal wiki makes at
once (`SECRET_DETECTED:`, `SECRET_SCAN_INCOMPLETE:`, a bad argument) is the tool
error with its token, as before. A write refused later arrives as a notice on a
later answer that names the `idempotency_key`. The `tools/list` description
states this. `edit_wiki_page` and `remove_wiki_page` are unchanged.

Unlike `create_memory`, there is no synchronous path to keep: the tool does not
read `QUEUE_HOST`.

**Order matters.** Do not point a gateway carrying this release at a wiki
before wiki's own queue hop is wired (`wiki.queue.*` and
`wiki.sealKey.secretName`, queue P7). Until then wiki answers every
`SubmitWikiPage` with `UNAVAILABLE`, so every valid `create_wiki_page` fails.
A request with a bad argument still gets `INVALID_ARGUMENT`, or `SECRET_*` for a
secret, first: wiki checks those before the queue hop.

`SubmitWikiPage` admits the gateway's caller leaf (`gateway-caller`) only. The
wiki hop therefore needs the gateway client leaf (`gateway-client-tls`) and
`clientAuth` on, as on every other TLS hop. Without them wiki refuses the call.

The notice attach (QU8) needs `gateway.queue.host`; without it a refused queued
write reaches nobody.

## The `block` upstream and the five block tools (block B6, yaadgaar #812)

**Breaking for every values file.** Three `block.*` keys have no chart
default:

- `block.tls.enabled` is schema-`required` (ADR-0845), as
  `memory.tls.enabled` is. Absent fails `helm template` with
  `block.tls.enabled must be set to true or false; it renders
BLOCK_TLS_ENABLED`.
- `block.host` (ADR-0705 R-c) is template-`required`. Absent fails with
  `block.host names the block service the five block tools are sent to`.
- `block.tls.caSecret` (ADR-0705 R-a) is template-`required` whenever
  `block.tls.enabled` is `true`.

What to do:

- **This is the K-8 contract (ADR-1851).** The expand (gateway#280) declared
  the three keys optional, and the parent fixture must state them; both land
  first, because the parent cannot state a key the pinned chart does not
  declare.
- **State the keys BEFORE the pin moves**, in each place that renders this
  chart:
  1. `yadgarhq/chart` `chart/ci/values.yaml` and the `example/` values, under
     `gateway:`: `block: { host: block, tls: { enabled: <bool>, caSecret:
block-tls } }`.
  2. `yadgarhq/argocd` `applications/yadgar.yaml`, under the gateway values.
     **State `enabled: false` until `platform` mints `block-tls`** and
     `block` serves TLS: `true` without that Secret stops the gateway at
     boot naming `BLOCK_TLS_CA_FILE`'s path.
- **`block` does not have to be deployed.** The dial is lazy (ADR-0532): an
  absent `block` costs the five block tools a tool error whose text is
  `TRANSPORT_FAILED`'s, and nothing else.
  `yadgar_dial_upstream_never_resolved{upstream="block"}` reads `1` until
  `block` resolves, so `DialUpstreamNeverResolved{upstream="block"}` fires on
  a cluster without `block`.
- **`block`'s own chart admits this gateway** in its `networkPolicy.clients`
  (B5). This chart declares no egress policy, so nothing changes on this side.
- **New environment variables**, all rendered by the chart: `BLOCK_HOST`,
  `BLOCK_PORT` (`50052`), `BLOCK_REQUEST_TIMEOUT_SECONDS` (`16`; the chart
  allows 14..=18, the binary 14..=59, no binary default), `BLOCK_TLS_ENABLED`
  (no default), and with TLS on `BLOCK_TLS_CA_FILE`, `BLOCK_TLS_DOMAIN` and
  the client pair. An image run outside this chart must set the first four,
  or the boot refuses naming the missing one.
- **`block` must serve proto v11.0.0 `yadgar.blockapi.v1.BlockService`**
  (block v0.1.1 does).
- **Four more reason tokens pass through verbatim** (proto v11.0.0
  `common.proto`, ADR-1625): `BLOCK_BUDGET`, `UNRESOLVED_NAME`,
  `UNRESOLVED_DISCIPLINE` and `AMBIGUOUS_LEVEL`. A refusal on
  FAILED_PRECONDITION, INVALID_ARGUMENT, NOT_FOUND or RESOURCE_EXHAUSTED whose
  message starts with one of them used to keep tonic's rendering.
  `SEEDED_READ_ONLY` already passed through since wiki W6; `edit_block` and
  `remove_block` relay it too.
- **Client co-change (B7):** the yadgar client's rules list the served tool
  names (`src/tools.rs` `SERVED`); the five block names are new.

## The queue upstream, the notice attach and the queued create_memory, optional (queue QU8, yaadgaar #865)

**Not breaking.** A values file that does not state `queue.host` renders
exactly as before plus one inert default block
(`queue.noticeTimeoutMilliseconds: 250`, `queue.noticeBreakerFailures: 5`,
`queue.noticeBreakerSeconds: 30`, `queue.tls.caSecretKey`,
`queue.tls.domain`). No `QUEUE_*` variable and no `queue-ca` mount are
rendered. The binary then reads no `QUEUE_*` variable, dials no queue,
fetches no notice, and keeps `create_memory` on the synchronous
`CreateMemory` path with the same answer as before. Every answer is
unchanged.

This is step 1 of ADR-1851: every new `queue.*` key is optional, and
`queue.host` and `queue.port` have no chart default, so `pre_pin_parent`
stays green at this pin.

**What changes once `queue.host` is set (client-visible, D11):**

- `create_memory` calls memory's `SubmitMemory` and answers
  `{"queued":true,"job_id":"…","idempotency_key":"…"}` in place of `id`,
  `version`, `project_id` and the tag statuses. A write the module refuses
  later arrives as a notice on a later answer. `tools/list` describes the
  queued answer.
- Every attested `tools/call` may carry notices: appended text items and
  `result._meta["io.yadgarhq/notices"]`.

**Order matters.** Set `gateway.queue.host` only after memory's own queue hop
is wired (`memory.queue.*` and `memory.sealKey.secretName`, memory #1266
step 2). Before that, memory answers every `SubmitMemory` with
`UNAVAILABLE`, so every `create_memory` would fail.

To turn the hop on, state all of these together:

```yaml
gateway:
  queue:
    host: queue # the queue Service (ADR-0705 R-c), no default
    port: 50052 # the module port, no default
    tls:
      enabled: false # required once host is set (ADR-0845)
      # caSecret: queue-tls  # required when enabled is true (R-a)
```

- The template refuses `queue.host` without `queue.tls.enabled` or without
  `queue.port`, and `enabled: true` without `queue.tls.caSecret`. Each
  refusal names the key.
- The binary refuses a boot where only one of `QUEUE_HOST` and `QUEUE_PORT`
  is set. With both set, the three knob variables and `QUEUE_TLS_ENABLED` are
  required, and a knob outside its schema bounds refuses the boot naming it.
- `queue` admits the gateway's client certificate on `DeliverNotices` only.
  A refused fetch is a wiring fault: it is logged with its code and the
  answer goes out without notices (fail open).

The next steps, in order (ADR-1851, K-8; follow-up task yaadgaar #1281):

1. The parent wires `queue` and memory's queue hop first, then states
   `gateway.queue` and claims `QUEUE_HOST` and `QUEUE_PORT` in
   `scripts/tests/test_dial_agreement.py`.
2. A later gateway release makes the keys required (`queue.tls.enabled` in
   the schema, `queue.host` and `queue.port` in the template, boot refuses an
   unset `QUEUE_HOST`) and ships `queue.port: 50052`, as the plan states.

## The wiki upstream and the six wiki tools, optional (wiki W6, yaadgaar #786)

**Not breaking.** A values file that does not state `wiki.host` renders
exactly as before plus one inert default block (`wiki.requestTimeoutSeconds`,
`wiki.tls.caSecretKey`, `wiki.tls.domain`). No `WIKI_*` variable and no
`wiki-ca` mount are rendered. The binary then reads no `WIKI_*` variable,
dials no wiki, and does not offer the six wiki tools: `tools/list` names
none of them, and a call of one is the unknown-tool error.

This is step 1 of ADR-1851: every new `wiki.*` key is optional, and
`wiki.host` and `wiki.port` have no chart default, so the parent chart's
dial gate (`pre_pin_parent`) stays green at this pin.

To turn the wiki tools on, state all of these together:

```yaml
gateway:
  wiki:
    host: wiki # the wiki Service (ADR-0705 R-c), no default
    port: 50052 # the module port, no default
    tls:
      enabled: false # required once host is set (ADR-0845)
      # caSecret: wiki-tls  # required when enabled is true (R-a)
```

- The template refuses `wiki.host` without `wiki.tls.enabled` or without
  `wiki.port`, and `enabled: true` without `wiki.tls.caSecret`. Each refusal
  names the key.
- The binary refuses a boot where only one of `WIKI_HOST` and `WIKI_PORT` is
  set. With both set, `WIKI_REQUEST_TIMEOUT_SECONDS` and `WIKI_TLS_ENABLED`
  are required, as for `memory`.
- **Keep `enabled: false` until `platform` mints `wiki-tls`** and the wiki
  chart serves TLS. A rendered `wiki-ca` mount with no Secret stops the boot.
- The dial is lazy (ADR-0532): an absent `wiki` costs the six wiki tools a
  tool error and nothing else.

The next steps, in order (ADR-1851, K-8):

1. `wiki` and `wiki-db` join `yadgarhq/chart`, so the parent renders a `wiki`
   Service on 50052. The parent dial gate refuses a `WIKI_HOST` it cannot
   match to a Service.
2. The parent fixture states `gateway.wiki` and claims `WIKI_HOST` and
   `WIKI_PORT` in `scripts/tests/test_dial_agreement.py`; `yadgarhq/argocd`
   `applications/yadgar.yaml` states the same block, with `enabled: false`.
3. A later gateway release makes the keys required (`wiki.tls.enabled` in the
   schema, `wiki.host` and `wiki.port` in the template), as `memory`'s are.

`create_wiki_page` is synchronous in this release. The queue plan's QU12
(yaadgaar #1029) moves it to `SubmitWikiPage`, and its answer changes then.

## `block.host`, `block.tls.enabled` and `block.tls.caSecret` are declared, optional (block B6, K-8 expand)

**Not breaking.** This chart version declares `block.host`,
`block.tls.enabled` (an optional boolean) and `block.tls.caSecret`, under
closed `block` and `block.tls` blocks. Absent and stated render the same
manifest. No `BLOCK_*` variable or `block-ca` mount is rendered, and the
binary is unchanged.

It exists so the next two steps can land in order (K-8, ADR-1851):

1. After this release is pinned into `yadgarhq/chart`, state
   `gateway.block: { host: block, tls: { enabled: <bool>, caSecret:
block-tls } }` in the parent fixture (`chart/ci/values.yaml` and the
   `example/` values that set `gateway.memory.tls.enabled`), and in
   `yadgarhq/argocd` `applications/yadgar.yaml`. **In argocd, state
   `enabled: false` until `platform` mints `block-tls`**: under the
   contract, `true` with no `block-tls` Secret stops the gateway at boot.
2. Then the block B6 contract (yaadgaar #812) makes `block.tls.enabled`
   required and `block.host` and `block.tls.caSecret` template-required,
   all with no chart default, and dials `block`.

Before this release, a values file that states `gateway.block` is refused
(`additional properties 'block' not allowed`).

## `create_task`'s key replays only within the replay window (background P8, yaadgaar #912)

**A narrowed promise. No value, binary input or wire shape changes.** The
`create_task` description and the README now say that an `idempotency_key`
replays for at least `task-db`'s replay window, `retention.claimDays`
(ADR-1841, proto v10.0.0), and that no replay is promised after it. After the
window the claim may be gone, and the same key may then be a new write:
`create_task` may create a second task, with an OK answer that looks like a
replay. The sweep runs in passes, so a late retry can also still replay.

This gateway release ships before `task-db` stage B1, which starts the claim
sweep. Until B1 deploys, `task-db` keeps every claim, so a key still replays
with no time limit.

What to do:

- **A caller that re-runs a bulk import, or retries a create later than the
  window, reads first.** Use `find_tasks` (or `read_task`) to find the tasks
  the earlier run made, and send `create_task` only for the ones that are
  missing. A re-run that relied on replayed keys alone stops being safe once
  B1 deploys.
- **`edit_task` and `transition_task`: nothing.** The gateway mints a fresh
  key for each call, so no caller retry of these tools is a replay, and a
  retry of an applied change is refused on `expect_version`
  (`VERSION_MISMATCH`), inside the window and after it.
- **The memory tools: nothing.** The memory module's window covers only
  `AdjustHeat` claims (proto v10.0.0 `memoryapi`), and no gateway tool sends
  `AdjustHeat`.

## The ADR-0520 peer check: `sourceAddress.trustedProxyCidrs` (audit AU1, yaadgaar #842)

**Breaking only for a values file that sets `sourceAddress.trustedProxyHops`
to 1 or more.** The chart gains `sourceAddress.trustedProxyCidrs` (default
`[]`), rendered as `YADGAR_TRUSTED_PROXY_CIDRS`, comma-separated, always,
empty included. The gateway reads `X-Forwarded-For` only when the peer on its
socket is inside one of these ranges (ADR-0520).

The depth and the ranges are declared together or not at all. What fails
after the upgrade:

- A depth of 1 or more with no ranges: `helm template` fails with
  ``gateway: `sourceAddress.trustedProxyHops` and
`sourceAddress.trustedProxyCidrs` are declared together or not at all``. A
  binary started without the chart exits at boot with `the source-address
trust boundary is not usable`, naming both keys.
- Ranges with no depth, or ranges beside a depth of `0`: the same two
  refusals.
- An entry that is not a CIDR (`10.0.0.0/33`, `example`, a bare `10.0.0.5`, or
  host bits set as in `10.0.0.5/24`): the gateway exits at boot naming the
  entry.

What to do:

- **Reference deployment: nothing.** `yadgarhq/argocd`
  `applications/yadgar.yaml` sets `sourceAddress: { trustedProxyHops: "" }`
  (checked at argocd origin/main on 2026-12-26), so both halves stay empty and
  nothing is attributed, as before. P7 of the audit plan sets the reference
  values for both keys (F5).
- **A deployment that sets the depth:** add the ranges the gateway pod sees on
  its socket, in the same change. Under `externalTrafficPolicy: Cluster`
  kube-proxy SNATs the packet, so that is the node range, not the ingress pod
  range (the SNAT trap, docs `audit-store-and-source-address-design.md` §5). A
  wrong range does not fail: every request is then unattributed and throttled
  per observed hop. Check the boot line `trust boundary declared` and an audit
  record after the change.
- **A binary run outside the chart** must now set
  `YADGAR_TRUSTED_PROXY_CIDRS` (empty is allowed). Absence exits at boot
  (ADR-0569).

## The `memory` upstream and the five memory tools (memory M6, yaadgaar #732)

**Breaking for every values file.** Three `memory.*` keys have no chart
default:

- `memory.tls.enabled` is schema-`required` (ADR-0845), as `tag.tls.enabled`
  is. Absent fails `helm template` with `memory.tls.enabled must be set to
true or false; it renders MEMORY_TLS_ENABLED`.
- `memory.host` (ADR-0705 R-c) is template-`required`. Absent fails with
  `memory.host names the memory service the five memory tools are sent to`.
- `memory.tls.caSecret` (ADR-0705 R-a) is template-`required` whenever
  `memory.tls.enabled` is `true`.

What to do:

- **This is the K-8 contract.** The expand (gateway#268, released as
  0.18.2) declared the three keys optional, and the parent fixture states
  them; both had to land first, because the parent cannot state a key the
  pinned chart does not declare.
- **State the keys BEFORE the pin moves**, in each place that renders this
  chart:
  1. `yadgarhq/chart` `chart/ci/values.yaml` and the `example/` values, under
     `gateway:`: `memory: { host: memory, tls: { enabled: <bool>, caSecret:
memory-tls } }`.
  2. `yadgarhq/argocd` `applications/yadgar.yaml`, under the gateway values.
     **State `enabled: false` until `platform` mints `memory-tls`** and
     `memory` serves TLS: `true` without that Secret exits the gateway at
     boot naming `MEMORY_TLS_CA_FILE`'s path.
- **`memory` does not have to be deployed** (it is not on kind yet; P8). The
  dial is lazy (ADR-0532): an absent `memory` costs the five memory tools a
  tool error whose text is `TRANSPORT_FAILED`'s, and nothing else.
  `yadgar_dial_upstream_never_resolved{upstream="memory"}` reads `1` until
  `memory` resolves, so `DialUpstreamNeverResolved{upstream="memory"}` fires
  on a cluster without `memory`.
- **`memory`'s own chart must admit this gateway** in its
  `networkPolicy.clients` (P8). This chart declares no egress policy, so
  nothing changes on this side.
- **New environment variables**, all rendered by the chart: `MEMORY_HOST`,
  `MEMORY_PORT` (`50052`), `MEMORY_REQUEST_TIMEOUT_SECONDS` (`16`; the chart
  allows 14..=18, the binary 14..=59, no binary default), `MEMORY_TLS_ENABLED`
  (no default), and with TLS on `MEMORY_TLS_CA_FILE`, `MEMORY_TLS_DOMAIN` and
  the client pair. An image run outside this chart must set the first four,
  or the boot refuses naming the missing one.
- **`memory` must serve proto v5.1.0 `yadgar.memoryapi.v1.MemoryService`**
  (memory v0.1.1 does).
- **A tokened NOT_FOUND or RESOURCE_EXHAUSTED now passes through verbatim**
  on every tool (ADR-1625), and `SECRET_DETECTED` and
  `SECRET_SCAN_INCOMPLETE` are reason tokens. A task NOT_FOUND whose message
  starts with a listed token used to keep tonic's rendering.
- **Client co-change (M7):** the yadgar client's rules list the served tool
  names (`src/tools.rs` `SERVED`); the five memory names are new.

## The `tag` upstream and four `/admin/*-tag` routes (tag S8, yaadgaar #724)

**Breaking for every values file.** `tag.tls.enabled` is schema-`required`
with no chart default (ADR-0845), as `project.tls.enabled` is. A values file
that does not set it fails `helm template` with
`tag.tls.enabled must be set to true or false; it renders TAG_TLS_ENABLED`.

- **This is the K-8 contract.** The expand (gateway#262, released as 0.17.1
  and pinned into `yadgarhq/chart` by 58421f3) declares the key as optional;
  it had to be released and pinned first, because the parent cannot state a
  key the pinned chart does not declare.
- **HELD UNMERGED until `tag` joins the parent chart (tag P6).** Merging this
  makes the gateway dial `tag`. Until `tag` is a dependency of
  `yadgarhq/chart`, nothing in kind-yadgar answers at `tag:50052`, so
  `yadgar_dial_upstream_never_resolved{upstream="tag"}` stays `1` and
  `deploy`'s `DialUpstreamNeverResolved{upstream="tag"}` alert fires on
  kind-yadgar. Nothing else breaks (the dial is lazy), but an alert that
  fires by design is noise that hides a real one.
- **Set `tag.tls.enabled` BEFORE the pin moves**, in each place that renders
  this chart:
  1. `yadgarhq/chart` `chart/ci/values.yaml`, under `gateway:` beside
     `project: { tls: { enabled: true } }`, and the `example/` values that
     state `gateway.project.tls.enabled` (yadgarhq/chart#122 states `false`).
     Without it the parent chart's own CI render fails on the first gateway
     pin that carries this release.
  2. `yadgarhq/argocd` `applications/yadgar.yaml`, under the gateway values
     beside `project: { tls: { enabled: true } }` (yadgarhq/argocd#288 states
     `false`). **State `false` until `platform` mints `tag-tls`**: it does not
     yet, and `true` without that Secret exits the gateway at boot (below).
- **`tag` does not have to be deployed.** The dial is lazy (ADR-0532): an
  absent or unreachable `tag` costs the four `/admin/*-tag` routes a `503`, and
  nothing else. Login, enrolment, whoami and every MCP tool are unaffected.
  `yadgar_dial_upstream_never_resolved{upstream="tag"}` reads `1` until `tag`
  resolves.
- **With `tag.tls.enabled: true`, the `tag-tls` Secret must exist in the
  gateway's namespace** with the CA bundle under `ca.crt` (`tag.tls.caSecret`,
  `tag.tls.caSecretKey`). The mount is `optional: true`, as for every other
  hop, so a missing Secret mounts an empty directory and the gateway EXITS at
  boot naming `TAG_TLS_CA_FILE`'s path: the bundle is read at boot even though
  the dial is lazy. If `tag-tls` does not exist yet, state `false`.
- **`tag`'s own chart must admit this gateway on its ingress** NetworkPolicy
  (port 50052) when that policy is on. This chart declares no egress policy
  (`templates/networkpolicy.yaml`), so nothing changes on this side.
- **New environment variables**, all rendered by the chart: `TAG_HOST`,
  `TAG_PORT` (`50052`), `TAG_REQUEST_TIMEOUT_SECONDS` (`30`, 14..=59, no binary
  default), `TAG_TLS_ENABLED` (no default), and with TLS on `TAG_TLS_CA_FILE`,
  `TAG_TLS_DOMAIN` and the client pair. An image run outside this chart must
  set the first four, or the boot refuses naming the missing one.
- **`tag` must serve proto v4.0.1 `yadgar.tagapi.v1.TagService`** for the
  routes to answer `200`. An older `tag` answers `UNIMPLEMENTED`, which these
  routes render as the opaque `503`.
- **Merging this is a deploy to kind-yadgar** (ADR-0722 auto-pin). Both
  values files above must carry `tag.tls.enabled` before the merge, and `tag`
  must be in the parent chart (the hold above). To pause
  the deploy, open an `auto-pin-hold` issue in `yadgarhq/argocd` first.

## Names to ids, CLI-only create, registry broadcast (projects refactor PX6, yaadgaar #1078)

**Breaking.** Release target v0.17.0.

- **`projectValidation.mode` is removed.** Name resolution is always
  enforced. A values file that sets the key fails `helm template`, naming
  `plans/projects-refactor-2026-12-22.md`. Delete the key from every values
  file (`yadgarhq/argocd` `applications/`) BEFORE the pin moves.
  `YADGAR_PROJECT_VALIDATION_MODE` is no longer read.
- **The `create_project` MCP tool is removed.** Projects are created with
  `POST /project/create` (the `yaadgaar project create` CLI). Rename, archive
  and unarchive are `POST /project/{rename,archive,unarchive}`.
- **`task` receives ids, not names.** `scope.project_id` is the resolved
  project id; reads also carry `scope.project_ids`. `task` must accept ids
  (the task stage of `plans/projects-refactor-2026-12-22.md`) before this
  image serves traffic.
- **`project` must serve proto v2.0.0** (`CreateProject`, `RenameProject`,
  `ArchiveProject`, `UnarchiveProject`, and `RegisteredPath.id`/`kind`/
  `version`). An older `project` answers `UNIMPLEMENTED` to the verbs, and
  every row it lists has kind UNSPECIFIED, which admits nobody.
- **The broker account needs one more subject.** The gateway publishes and
  subscribes on `yadgar.project.registry.changed`. Add it to both the
  `publish.allow` and `subscribe.allow` of the gateway's broker user in the
  `platform` chart. Without it the gateway serves and reloads on its poll;
  `yadgar_gateway_registry_broadcast_consuming` reads `0` and
  `yadgar_gateway_registry_broadcast_publish_failures_total` rises.
- **Merging this is a deploy to kind-yadgar** (ADR-0722 auto-pin). Every item
  above must hold before the merge. To pause the deploy, open an
  `auto-pin-hold` issue in `yadgarhq/argocd` before the merge.

## `/admin/set-user-admin` and the `is_admin` field of `create-user` are retired (team access stage 10)

**Breaking.** `POST /admin/set-user-admin` answers `404`. A `create-user` body
carrying `is_admin` (any value) answers `400` naming the field, with no
upstream call. The bootstrap token reaches `create-user` only with a
pre-minted `user_id` (flow F2). The verb-rule `403` now reads "the bootstrap
token may only create the declared first administrator or issue an enrolment
the enrolment predicate admits".

- **Merging this is a deploy to kind-yadgar.** The merge cuts a gateway
  release. The `parent` job of `yadgarhq/actions` `ci-release.yaml` then
  writes the parent chart pin and cuts a chart release, with no human step
  (ADR-0722). In `yadgarhq/argocd`, `AUTO_PIN_ENABLED=true` and
  `AUTO_PIN_MERGE=true` make the bot open and merge the pin for that chart
  release, and Argo CD syncs it to kind-yadgar. No one can "hold the pin by
  hand" after the merge.
- **Order (plans/team-access.md, stage 10 and stage 9b ordering 2).** Every
  item below must hold BEFORE the merge:
  1. argocd sets `IAM_ADMIN_FROM_TEAM=true`, and stage 10's kind-yadgar
     gates 1-3 pass. Gates 1 and 2 call `POST /admin/set-user-admin`, which
     this image removes, so they run against the current gateway.
  2. Stage 10's ADR-0831 VM gates 1-7 pass on an install made by the ported
     `kind-up.sh`.
  3. A chart release that carries the ported `kind-up.sh` is strictly earlier
     than the release this merge cuts. The port is in `yadgarhq/chart` from
     `v0.47.3`, so this holds today. An older `kind-up.sh` sends `is_admin` in
     both its `create-user` bodies and gets `400` from this image.
- **To pause the deploy after the merge:** before the merge, open an issue in
  `yadgarhq/argocd` with the label `auto-pin-hold`. Any open issue with that
  label stops `auto-pin.yaml` at its first step (no pin PR) and stops
  `auto-pin-merge.yaml` from merging one (`scripts/auto_pin.py`
  `open_holds`). The automation never closes a hold: close it by hand to let
  the pin through. A hold blocks every automatic pin, not only this one.
- **Gate after deploy:** as Max, `POST /admin/set-user-admin` answers `404`.
- **Rollback:** pin the previous gateway image. Setting
  `IAM_ADMIN_FROM_TEAM=false` does not bring the route back.

## Each upstream's request timeout is a chart value (ADR-0925 Q-C1, ledger 1490)

**The binary now requires `TASK_REQUEST_TIMEOUT_SECONDS`,
`IAM_REQUEST_TIMEOUT_SECONDS` and `PROJECT_REQUEST_TIMEOUT_SECONDS`.** Each is
the per-request bound `yadgar-dial` v0.2.20 applies on that hop. There is no
compiled-in default (ADR-0569): an absent, non-numeric or out-of-range value
(outside `14..=59`) refuses boot, naming the variable and the chart key.

- The chart renders all three from `task.requestTimeoutSeconds` (default
  `16`, schema `14..=18`), `iam.requestTimeoutSeconds` and
  `project.requestTimeoutSeconds` (default `30`, schema `14..=59`). A values
  source that sets nothing gets the defaults. No adopter values change is
  needed.
- **Behaviour change on `task`:** the bound drops from dial's compiled-in 30 s
  to 16 s. A `task` call that has not started its answer after 16 s now fails
  where it used to wait up to 30 s.
- **Chart and image move together.** This image under the OLD chart exits at
  boot on the missing `TASK_REQUEST_TIMEOUT_SECONDS`. Land the chart with or
  before the image.
- **Deadline inversion one hop down (ledger 1522).** Gateway → task is now
  16 s (max 18). Task → task-db stays at 30 s, and task-db's
  `acquireTimeoutSeconds` defaults to 25 (max 29). A call that waits 16–25 s
  for a task-db pool connection now fails at the gateway with a generic
  deadline error, not task-db's pool error. A Create, Edit or Transition that
  is mid-flight when the gateway gives up can still commit. Each inbound
  request gets a new idempotency key, so a client retry can create a
  duplicate. The task call has no gateway-side tokio deadline either (ledger
  1534).
- `yadgar_call_duration_seconds` now exports as a histogram, not a summary
  (`yadgar-telemetry` v0.2.0, ADR-0925 Q-C2). Its `quantile` series are
  replaced by `_bucket{le}`; no rule or dashboard read them.

## The cache hop's TLS switch is now required (B-V3, ADR-0852, ADR-0845)

**Breaking: `valkey.tls.enabled` must be set to `true` or `false` explicitly.**
The expand release (B-V3E) made it optional; this release makes it `required`
in the schema with no chart default, guarded in `templates/deployment.yaml`
like the other dials' switches. A values source without it is refused at
`helm template` / `helm lint --strict` / an Argo sync, naming the key. Unlike
`NATS_TLS_ENABLED` (required only once `NATS_URL` is set), the binary refuses
to boot on an absent, empty or not-`1`/`0` `VALKEY_TLS_ENABLED` UNCONDITIONALLY
— `YADGAR_VALKEY_ADDR` is itself always required, so there is no cleartext
deployment with no cache to gate this on.

- `yadgarhq/chart`'s `chart/ci/values.yaml` and `example/values.yaml` already
  state `gateway.valkey.tls.enabled: false` (chart#39, B-P2). argocd's values
  gain it in PB-3, before argocd moves past parent 0.19.1.
- `false` renders exactly what the expand rendered: `VALKEY_TLS_ENABLED="0"`
  and nothing else.
- `true` dials the cache over TLS, with `redis`'s `tokio-rustls-comp` feature
  and `rediss://`. It verifies the cache against `valkey.tls.caSecret` /
  `caSecretKey` (default `valkey-tls` / `ca.crt`, one key mounted at
  `/var/run/config/valkey-ca/ca.pem`) and nothing else. It presents
  `clientCertificate.secret` when that is set. **It dials the cache's FIXED
  TLS port, 6380 (B-V2), rather than whatever port `rateLimit.addr` names** —
  the address's host half still names the cache, but the port half is only
  ever the plaintext one; a TLS dial never reaches it. Set `enabled: true`
  only after platform's valkey serves TLS (B-V4.1). The flip is B-V4.2.
- `VALKEY_TLS_CA_FILE` holding no PEM certificate refuses the boot by name:
  `redis` treats an empty bundle as zero trust anchors and no error, which
  would otherwise surface as every handshake failing as an unknown issuer.

Revert is a straight `git revert`.

## The broker hop's TLS switch is now required (B-N3, ADR-0852, ADR-0845)

**Breaking: `nats.tls.enabled` must be set to `true` or `false` explicitly.**
The expand release (B-N3E) made it optional; this release makes it `required`
in the schema with no chart default, guarded in `templates/deployment.yaml`
like the three dials' switches. A values source without it is refused at
`helm template` / `helm lint --strict` / an Argo sync, naming the key. The
binary refuses to boot when `NATS_URL` is set and `NATS_TLS_ENABLED` is
absent, empty, or not `1`/`0`.

- `yadgarhq/chart`'s `chart/ci/values.yaml` and `example/values.yaml` already
  state `gateway.nats.tls.enabled: false` (chart#39, B-P2). argocd's values
  gain it in PB-3, before argocd moves past parent 0.19.1.
- `false` renders exactly what the expand rendered: `NATS_TLS_ENABLED="0"`
  and nothing else.
- `true` dials the broker over TLS. It verifies the broker against
  `nats.tls.caSecret` / `caSecretKey` (default `nats-tls` / `ca.crt`, one key
  mounted at `/var/run/config/nats-ca/ca.pem`) and nothing else. It refuses a
  broker that serves no TLS. It presents `clientCertificate.secret` when that
  is set. Set it only after platform's NATS serves TLS (B-N4.1). The flip is
  B-N4.2.

Revert is a straight `git revert`.

## Every dial's TLS switch is now required, with no chart default (ADR-0845, ledger 965, 1278)

**Breaking: `task.tls.enabled`, `iam.tls.enabled` and `project.tls.enabled` must
each be set to `true` or `false` explicitly.** This chart shipped `false` as
the default for all three; that default is gone. An install or upgrade that
does not set one of them is refused at `helm template` / `helm lint --strict`
/ an Argo sync, naming the chart key — never at apply, and never as a silent
fallback to cleartext. `credentialCache.ttlSeconds` still ships `30`. This
release deletes the binary's compiled-in 30-second fallback for
`YADGAR_CREDENTIAL_TTL_SECONDS` (ledger 1279), so an empty or absent value now
refuses boot. The schema now makes the key `required` and `type: integer`, so
a quoted `ttlSeconds: "30"` or a `null` is refused at render.

**Chart and image move together, the same rule ledger 881 states above.**
`TASK_TLS_ENABLED`, `IAM_TLS_ENABLED` and `PROJECT_TLS_ENABLED` now render
UNCONDITIONALLY as `"1"` or `"0"` — never omitted — and the binary refuses to
boot if any of the three is absent or not exactly `"1"`/`"0"`. A pod that gets
this image under the OLD chart (which renders the variable only when
`tls.enabled` is `true`) exits at boot naming the missing variable on every
dial left at its old implicit `false`. Land the chart with or before the
image, never after.

**What to set it to.** Set each dial's `enabled` to match what is already
true of that hop: `true` if the upstream already serves TLS and this gateway
already dials it over TLS, `false` if it does not. The kind reference
deployment serves TLS on every dial today (ledger 1294), so its values set all
three `true`; a deployment that has not cut a given hop over sets that one
`false` — `false` is an explicit, supported, fully cleartext value, not a
deprecated one.

**Nothing about `UpstreamTls`'s decision logic changed except what counts as a
valid value for the switch itself.** `"1"` still means TLS on, `"0"` still
means TLS off with a warning if a CA bundle or client certificate is left
configured; only "unset" and anything other than exactly `"1"` or `"0"` moved
from "quietly off" to "refuses to boot", naming the variable and the chart
key.

## Project validation — three new required variables, and the chart and the image must move together (ledger 881)

**What this release does: it resolves every claimed workspace, counts what it
would refuse, and refuses NOTHING.** `projectValidation.mode` ships as
`counting`. Do not change it as part of this rollout.

**The manual step is the ORDER, and it is the same trap D74's buckets were.**
This image refuses to boot without three variables the previous chart does not
render — `PROJECT_HOST`, `PROJECT_PORT`, `YADGAR_PROJECT_VALIDATION_MODE` and
`YADGAR_PROJECT_REGISTRY_POLL_SECONDS` (the host and port are one pair). All four
come from this chart, so **land the chart before or with the image, never after**.
A pod that gets this image under the old chart exits at boot naming the missing
variable, which is the intended ADR-0569 behaviour and is still an outage.

**`project` does NOT have to exist first.** The dial is lazy and the load runs
behind the boot (ADR-0674), so installing this against a cluster with no
`project` Deployment costs exactly one observable:

```
yadgar_gateway_project_registry_loaded 0
```

and, because the mode is `counting`, nothing else — every scoped call is served
exactly as before. Two series appear beside it as soon as traffic arrives:
`yadgar_gateway_project_refusal_total{reason}` and
`yadgar_gateway_project_resolution_total{outcome}`. With no registry loaded every
call counts under `reason="PROJECT_REGISTRY_UNAVAILABLE"`, which is the state to
expect until `project` is deployed AND the registry is seeded.

### How to read the gauge and the counters without a shell

This image is distroless (D63) — there is no shell to exec into. Read the metrics
endpoint from another pod, or port-forward it:

```bash
kubectl -n yadgar port-forward deploy/gateway 9090:9090
curl -s localhost:9090/metrics | grep -E 'yadgar_gateway_project_(registry_loaded|refusal_total|resolution_total)'
```

### Do NOT flip the mode yet

Ledger 829 records `yadgarhq/docs` as the ONLY registered project, with 18
repositories absent, so `enforcing` today refuses essentially every call in the
estate. The gate is `plans/project-validation.md` and it has three legs, in this
order:

1. One deliberate probe per reason class, BEFORE the observation window opens,
   each observed to move its own label — a gate whose counter cannot move measures
   nothing.
2. Then, over the window: `increase(yadgar_gateway_project_refusal_total[window])`
   is zero.
3. And over the SAME window:
   `increase(yadgar_gateway_project_resolution_total[window])` is nonzero.

Alert on the first occurrence after any flip with `max_over_time`, never
`increase` — ADR-0620's proved rule for a lazily registered counter.

**One thing to settle before the flip that this release does not settle.** The
administrative routes (`/admin/create-user` and the other two) attest through the
same path, so they are in the counted population too. Under `enforcing` an
administrative call from an unregistered repository is refused — and the
administrative path is how an operator repairs the registry. The plan's second
requested ruling (the admin exception) is where that belongs; until it is ruled,
the flip has an unexamined circular dependency.

## The bootstrap token CAN now be mounted, and one value in `yadgarhq/argocd` turns it on (ADR-0492, ledger 638, step 7)

**Superseded by team access stage 10 (see the top of this file).** Step 2
below is history: `create-user` now refuses `is_admin` with `400`,
`set-user-admin` answers `404`, and the bootstrap token creates only the
declared first administrator by its pre-minted `user_id`.

**This supersedes the "ships DISABLED" paragraph in the section below.** That
section described the release that added the routes; this one describes the
release that gives the credential they need a way in. The path is still disabled
until somebody sets one value, so read the next paragraph before assuming the
surface came up.

**NOTHING CHANGES ON AN UPGRADE, AND THAT IS DELIBERATE.**
`adminBootstrap.tokenSecret` defaults to `""`, so this release renders no
`YADGAR_ADMIN_BOOTSTRAP_TOKEN_FILE`, no mount and no volume. The bootstrap path
stays disabled and every request presenting `X-Yadgar-Bootstrap-Token` is still
answered `503 {"error":"the bootstrap token is not configured"}`. An adopter
upgrading onto this chart cannot be broken by it. What the release adds is the
MECHANISM: name a Secret and the variable, the mount and the volume appear
together.

**TURNING IT ON IN THE REFERENCE DEPLOYMENT IS ONE ENTRY, AND IT IS NOT IN THIS
REPOSITORY.** `yadgarhq/argocd`'s `applicationsets/modules.yaml` shared
`helm.values` block needs

```
adminBootstrap:
  tokenSecret: admin-bootstrap-token
```

beside the `sourceAddress.trustedProxyHops` already there — that value is
gateway-only too, and its own comment records why a gateway-only value belongs in
the shared block rather than in a per-module list D54 forbids. Helm ignores a
value a chart does not read, so it is inert for every other module.
`yadgarhq/deploy` already creates the Secret (namespace `yadgar`, key `token`,
generated only-if-absent by a Job), so nothing else is needed. **Until that entry
lands the administrative surface stays unreachable**, which is the safe direction:
gateway-disabled with argocd-not-yet-set outages nothing, while the reverse would
CrashLoop every replica.

**DO NOT SET THIS AGAINST A CLUSTER WITHOUT THE SECRET.** The mount is
`optional: true`, so a Secret named and not found is an empty directory rather
than a stuck pod — the file is not there, and gateway EXITS naming
`/var/run/secrets/admin-bootstrap/token`. The binary tells "not configured", which
disables one path and serves, apart from "configured and broken", which refuses
the boot; naming a Secret that does not exist is the second. It is the same shape
`nats.passwordSecret` has. The way back is to clear the value, which removes the
variable and the mount together.

**WHAT AN OPERATOR MUST DO TO ACTUALLY USE THE ADMINISTRATIVE SURFACE**, once that
argocd entry has landed. Mounting the token changes nothing by itself: there are
still ZERO administrators, because `is_admin` defaults to 0 for every user that
exists (`iam-db` migration 8). Three steps, in this order.

1. **Read the token out.** It is the only credential that reaches the surface
   while no administrator exists, and ADR-0517 requires it be retrievable at least
   once through a documented command. That command is `yadgarhq/deploy`'s, in this
   repository so it is findable from the consumer side:

   ```
   kubectl -n yadgar get secret admin-bootstrap-token -o jsonpath='{.data.token}' | base64 -d; echo
   ```

   `yadgarhq/deploy`'s `MIGRATION_NOTES.md`, "The administrative bootstrap token",
   is the runbook copy and carries the same warning. A cluster rebuild mints a
   DIFFERENT token while the old one still looks valid in an operator's notes —
   the Secret is never absent, only present-and-wrong — so retrieve it again after
   every recreate and never reuse a value copied from before one.

2. **Create the first administrator**, presenting that token in
   `X-Yadgar-Bootstrap-Token` on `POST /admin/create-user` with `is_admin: true`.
   The token reaches creating an administrator and promoting one, and nothing
   else: it is refused on `/admin/issue-enrolment`, on a `create-user` that does
   not set the flag, and on a `set-user-admin` that clears it.

3. **From then on use the administrator**, not the token. `/admin/issue-enrolment`
   is reachable only by an attested administrator, and the enrolment blob it mints
   is what `yaadgaar enrol` redeems.

**An operator values file that does not mention `adminBootstrap` needs no edit.**
Helm coalesces `chart/values.yaml` beneath every `-f` file, so a user file lacking
the block renders the chart defaults. The case that breaks is an explicit
`adminBootstrap: null`, and it breaks in the safe direction: a RENDER-time nil
pointer, so `helm upgrade` refuses before anything is applied and the running pods
are untouched — the same behaviour `adminLimits: null` has.

**Rotating the token restarts the pod, by design (ADR-0523).** The mount is a
DIRECTORY, never `subPath`, so kubelet's swap reaches the container; the token is
held as a digest for the life of the process, so a rotation that did not restart
the pod would leave this gateway comparing against the value it booted with.
Replacing the Secret ends the pod and the replacement boots on the new value,
exactly as editing a CA bundle does.

**No audit record, still.** None of the three verbs emits one; there is no audit
store on this boundary. A `warn` line and a counter mark every accepted bootstrap
token and that is the whole of the observability. Do not read ADR-0492's "a leak
is loud and lands in the audit trail" as met.

## The administrative surface — three routes, two new required knobs, one Secret still unmounted (ADR-0492, ledger 638)

**Nothing to run against the cluster from here.** The chart renders the two new
required variables itself, so an ordinary upgrade needs no operator action. What
follows is what changes and what is deliberately still missing.

**The two new REQUIRED variables ship with their chart keys, in this repository.**
`YADGAR_ADMIN_RATE_LIMIT` and `YADGAR_ADMIN_UNATTRIBUTED_RATE_LIMIT` come from
`adminLimits.attributed` / `adminLimits.unattributed`. They are required because
ADR-0569 forbids a compiled-in default and this repository's own
`no-compiled-in-defaults` hook enforces it — so the chart key has to exist in the
same change, or every gateway in the estate fails to boot.

**An operator values file that does NOT mention `adminLimits` needs no edit**, and
an earlier draft of this note said the opposite. Helm coalesces the chart's own
`values.yaml` beneath every `-f` file, and `chart/values.yaml` defines both keys,
so a user file lacking the block renders the chart defaults (`0.05:6` and `1:30`).
Measured rather than assumed: `helm template` against a values file carrying only
`replicaCount` and `cors.allowedOrigins` renders both variables at those values.

**The one case that does break is an explicit `adminLimits: null`**, and it breaks
in the safe direction. That is a RENDER-time failure —
`nil pointer evaluating interface {}.attributed` — so `helm upgrade` refuses
before anything is applied and the pods already running are untouched. It is not a
booted pod refusing to start. An operator who deliberately nulls the block wanted
something and should set the two values instead.

**The bootstrap path ships DISABLED, and that is the design rather than a gap in
it.** **SUPERSEDED — the section above mounts the Secret; what follows describes
the release that added the routes, not the state of the chart today.**
`YADGAR_ADMIN_BOOTSTRAP_TOKEN_FILE` is unset, no Secret is mounted, and
every request presenting `X-Yadgar-Bootstrap-Token` is answered
`503 {"error":"the bootstrap token is not configured"}`. MCP, `/auth/login`,
`/auth/enrol` and the administrator-authenticated half of `/admin` are unaffected.
`yadgarhq/deploy` already creates the `admin-bootstrap-token` Secret
(namespace `yadgar`, key `token`); mounting it into this deployment and pointing
the variable at it is the plan's step 7 and is NOT in this change.

**Until that mount lands there is no way to create the first administrator through
this surface**, because `is_admin` defaults to 0 for every user that exists
(`iam-db` migration 8). The in-cluster ceremony in `estate/MIGRATION_NOTES.md`
remains the only route to one, exactly as before this change.

**Retrieving the token when the mount does land** — the command
`yadgarhq/deploy`'s manifest documents, reproduced so it is findable from the
consumer side:

```
kubectl -n yadgar get secret admin-bootstrap-token -o jsonpath='{.data.token}' | base64 -d; echo
```

A cluster rebuild mints a DIFFERENT token while the old one still looks valid in
an operator's notes — the Secret is never absent, only present-and-wrong — so
retrieve it again after every recreate.

**The token file is WATCHED (ADR-0523).** It is held as a digest for the life of
the process, so a rotated Secret would otherwise leave this gateway comparing
against the value it booted with. Rotating it ends the pod, exactly as editing a
CA bundle does.

**No audit record.** None of the three verbs emits one; there is no audit store on
this boundary. A `warn` line marks every accepted bootstrap token and that is the
whole of the observability. Do not read ADR-0492's "a leak is loud and lands in
the audit trail" as met.

## A missing workspace header answers `400` instead of `401` (ledger 739)

**Nothing to run against the cluster.** No manifest, no chart value and no
environment variable changes; this is a status code a client sees.

A `tools/call` with no `x-yadgar-project` used to answer `401 UNAUTHENTICATED`
and now answers `400`, carrying
`error.data = {"reason": "MISSING_WORKSPACE", "header": "x-yadgar-project"}`.
A request with no `Authorization: Bearer <token>` is unaffected and still
answers `401`. The reasoning is in `README.md`, beside the scope table it
belongs to, rather than repeated here.

**What to check before merging, in this order:**

- **A client that retries a `401` by re-authenticating** now stops looping on
  this condition, which is the point. A client that treated any non-`401` as
  fatal sees a new terminal error instead of a retry — an improvement, but a
  visible change in behaviour.
- **A dashboard or alert counting the outcome label `UNAUTHENTICATED`** loses
  these refusals; they are counted as `INVALID_ARGUMENT` now. If an alert
  thresholds on credential failures, its numbers move down by however many of
  them were never credential failures.

## The Valkey password — this image first, the cache second (ledger 518)

`gateway` can now present a password to the shared cache. **Nothing to run
against the cluster from here**, and nothing in this repository changes what the
running deployment does until `yadgarhq/deploy` gives the cache a `requirepass`.

**The ordering is not symmetric, and getting it backwards is an outage.** Merge
this repository first and `yadgarhq/deploy` second:

- **This image under a cache with no password**: unchanged behaviour.
  `rateLimit.passwordSecret` is empty by default, so the chart sets no password
  variable, and gateway dials the cache exactly as it always did. It logs a
  warning at every boot saying the hop is unauthenticated, which is true and is
  the point.
- **The cache with a password, under an image that predates this**: every
  user-attributed call gets `NOAUTH` from the cache, the old code files that
  under `error`, and every call falls open onto the degraded floor —
  `rate / maxReplicas` on each replica, for as long as the mistake stands. The
  gateway keeps serving, which is why nobody would notice.

So the cache must not gain a password before this image is running everywhere.
Argo auto-syncs `yadgarhq/deploy`, so that ordering is decided by which pull
request merges first.

**The two failure modes, and they are deliberately different.**
`YADGAR_VALKEY_PASSWORD_FILE` set with no readable, non-empty file behind it
**exits at boot** naming the path — the same rule `TASK_TLS_CA_FILE` already
applies, and it is what stops a missing Secret from silently becoming an
unauthenticated connection. A cache that demands a password this process cannot
satisfy is **refused at the first call** with a `503`, not held to the floor. It
cannot be caught at boot, because nothing dials the cache at boot: `Limiter`'s
connection is built on first use so a slow cache cannot stop this pod binding its
listener, and that decision is unchanged.

**To revert**, clear `rateLimit.passwordSecret` in the chart. That is one value
and no new image, the same shape as `trustUnauthenticatedHeaders` — but it is
only the revert while the cache still accepts an unauthenticated client, so
revert `yadgarhq/deploy` first if `requirepass` has already landed.

`yadgar_gateway_rate_limit_degraded_total{reason="unauthenticated"}` is how you
tell. Any value above zero is a deployment error rather than an outage: it does
not recover on its own.

## iam-backed attestation — DONE, and here is what it cost

**The switch is thrown.** `trustUnauthenticatedHeaders` is `false` in the chart, so
`gateway` resolves a caller's identity from the request's bearer token through
`iam.ResolveCredential` and ignores `x-yadgar-user`. Until this change the running
cluster had `YADGAR_TRUST_UNAUTHENTICATED_HEADERS=1`, which meant any caller who
wrote `x-yadgar-user: someone` was attested as that person with no credential at
all. That is what ended here.

**Reverting is one value.** Setting it back to `true` restores the old behaviour
without touching the image, which is the whole reason this was a separate change
from the code that made it possible.

The four preconditions below were the pre-flight, and all four were checked before
the flip. They are kept because a revert has to re-check them:

- `iam` is deployed and reachable at `iam.host` / `iam.port`. It is not a secondary
  upstream any more: **an `iam` outage degrades all MCP traffic**, not just
  `/auth/login`. Every `tools/call` was one round trip when this was written; the
  cache D72 asks for — "on a cache miss, never per request" — is built now, so the
  outage costs the callers whose entries expire during it rather than every call in
  flight. See "The credential cache" below.
- **A token `iam` does not recognise is actually refused.** Check this one by hand,
  because a broken deployment passes the others silently: `iam` reports "no live
  credential" as `Ok` with an empty `user_id` rather than as an error, so a gateway
  that reads it as a success accepts `Bearer <anything>`, makes revocation and
  expiry inert, and attests every bypasser as `user_id: ""` — one D12 namespace for
  all of them. Send a `tools/call` with a junk token and confirm a `401`. A `200`
  means the running image predates this fix: do not throw the switch.

  **This check now passes against the live cluster**: the junk token below returns
  `401` with `"the credential could not be verified"`. Run 2026-09-02.

  ```
  curl -sS -o /dev/null -w '%{http_code}\n' -XPOST http://<gateway>/ \
    -H 'content-type: application/json' \
    -H 'mcp-protocol-version: 2026-07-28' \
    -H 'mcp-method: tools/call' -H 'mcp-name: find_tasks' \
    -H 'x-yadgar-project: acme/demo' \
    -H 'authorization: Bearer definitely-not-a-real-token' \
    -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
          "_meta":{
            "io.modelcontextprotocol/protocolVersion":"2026-07-28",
            "io.modelcontextprotocol/clientCapabilities":{}
          },
          "name":"find_tasks","arguments":{}}}'
  ```

  **`params._meta` IS NOT OPTIONAL AND THIS COMMAND USED TO OMIT IT.** As written
  before, the gateway answered `400` with `-32602` — "params._meta[...] is
  required" — before attestation ran at all, so the check reported a failure that
  had nothing to do with the credential and never reached the 401-versus-200
  distinction it exists to make. `protocolVersion` and `clientCapabilities` are
  required fields under the `io.modelcontextprotocol` namespace (ADR-0489), and
  `mcp-protocol-version` must carry the same value the body declares because the
  server cross-validates the two. A literal `<version>` fails that check as well.

- Every client sends `Authorization: Bearer <token>`. A request without one is
  `401`, and `x-yadgar-user` will not stand in for it.
- Clients still send `x-yadgar-project`. It stays caller-supplied — a workspace
  fact a token cannot carry — and a request without it is refused. `x-yadgar-user`
  is IGNORED rather than refused, so a client that keeps sending it is not broken
  by the switch.

`YADGAR_IAM_ADDR` is **deleted**. Nothing can have been setting it: it was a
boot-killer, so a pod given it never started, and this chart never set it. Nothing
to remove from a manifest, and nothing to run against the cluster.

## The credential cache — one value, and it is a security bound

`gateway` now holds what `iam` answered for each bearer token it has seen, keyed
on a SHA-256 of the token, in **each replica's own memory**. `tools/call` resolves
against `iam` on a miss instead of on every request (D72, ADR-0491).

**`credentialCache.ttlSeconds` is the backstop for a missed invalidation event, and
it defaults to 30.** The event itself is consumed from the broker — see the section
below. Whenever `gateway` is not consuming, **a credential revoked in `iam` keeps
working at the gateway for up to this many seconds**, and `gateway` logs a warning
saying exactly that at every boot. Any value above 300 is refused at boot rather
than clamped.

Nothing to run against the cluster. The chart sets the variable, so an ordinary
GitOps sync carries it. Rolling the image without the chart is safe here — the
binary's own default is the same 30 — which is the opposite of the `YADGAR_VALKEY_ADDR`
case below, and it is deliberate: a cache is an optimisation with a safe default,
and a missing rate limit is not.

**To turn it off**, set `credentialCache.ttlSeconds: 0`. Every `tools/call` goes
back to a round trip against `iam`. That is the revert and it needs no new image,
the same shape as `trustUnauthenticatedHeaders`.

`yadgar_gateway_credential_cache_total{outcome="hit"|"miss"}` is how you tell
whether it is working. A miss rate near 100% with steady traffic means tokens are
rotating, or the TTL is shorter than the gap between one client's calls.

## The invalidation consumer — the broker needs an account for `gateway`

`gateway` now subscribes to `yadgar.iam.credential.revoked` and
`yadgar.iam.user.teams-changed`, which `iam` has published all along, and evicts
every cached entry for the named user (D72). The subscription carries **no queue
group**, so every replica receives every message — a queue group would evict one
pod and leave the rest serving the revoked credential.

**Nothing to run against the cluster from this repository.** `nats.url` is set to
`nats://nats:4222` and the chart carries the credential, so an ordinary GitOps
sync starts the consumer.

**Both halves are in place.** `yadgarhq/deploy#15` merged on 2026-09-02 at
20:51:33Z. Verified live, read-only, on the reference cluster: `cm/nats-config` in
namespace `yadgar` declares a `gateway` user whose `subscribe.allow` names exactly
`yadgar.iam.credential.revoked` and `yadgar.iam.user.teams-changed`, with
`publish.deny: ">"`, and Secret `nats-auth-gateway` exists carrying key
`password`.

**Why the order mattered.** A NATS server with an `authorization` block REFUSES a
credential-less `CONNECT` — `-ERR 'Authorization Violation'`, connection closed,
exactly as for a wrong password. Before deploy#15 that block declared only `iam`,
so a chart pointing at this broker would have put every gateway pod in a state
where it is refused, consumes nothing, and redials for ever. That is not "connects
unauthenticated", and it is why the url waited for the account rather than
shipping ahead of it.

The chart sets `nats.passwordSecret: nats-auth-gateway`, `nats.user: gateway` and
the mount. Those are inert whenever `nats.url` is empty, because the binary reads
the url first and returns "no broker configured" before it looks at a credential
at all.

**Now that `nats.url` is set, the Secret is a hard prerequisite of the chart's
defaults.** The volume is `optional: true`, so a cluster without
`nats-auth-gateway` mounts an empty directory, `NATS_PASSWORD_FILE` names a file
that is not there, and **the pod exits at boot naming that path**. It is the
designed failure — gateway never falls back to presenting no credential — but it
is a boot failure, not a degraded start, and it is new: while the url was empty
the same missing Secret was inert. Deploying these defaults into a cluster that
has not applied `yadgarhq/deploy#15` crash-loops the gateway. Clear `nats.url`
there instead.

**What `yadgarhq/deploy` owns, and now carries.** In its `infra/nats.yaml`:

- a second user, `gateway`, in `config.merge.authorization.users`, with its
  password from a **new** Secret — `nats-auth-gateway`, key `password`. A new
  Secret rather than a second key in `nats-auth`, because `infra/bootstrap/`
  creates Secrets with `create`-only RBAC and treats the `409 AlreadyExists` on
  every later run as success: a key added to an existing Secret would never
  materialise on a running cluster.
- **subscribe-only permissions** on exactly those two subjects, and publish denied.
  This service has no business publishing on a subject `iam` owns, and no
  request/reply, so it needs no `_INBOX.>` either.
- `gateway` added to the `nats-ingress` NetworkPolicy in
  `infra/network-policies/shared-infrastructure.yaml`, whose 4222 rule named only
  `app: iam`. Nothing enforces NetworkPolicy on the reference cluster's CNI, so
  this is for the day one does.
  **WITHDRAWN — ADR-0688 (2026-09-14):** that premise is false of
  `kindest/kindnetd:v20260528-9350166c`, which runs the kube-network-policies
  controller. Enforcement of this policy was measured live in the `yadgar`
  namespace on 2026-09-12 (six module policies, each refusing an unallowed
  peer at ~4s while an unpoliced control connected at 0s) — the day has
  already come, and this rule has been protecting the hop since.

Both, or neither: the pod exits at boot naming `/var/run/secrets/nats/password` if
only one of `nats.passwordSecret` and `nats.user` is set, in either direction.

**A FORBIDDEN SUBSCRIPTION IS THE FAILURE TO WATCH FOR after the cut-over**, and
it is the quiet one. A wrong password closes the connection and is impossible to
miss. A subject missing from the `subscribe.allow` list does not: the broker
leaves the connection open and answers an asynchronous
`-ERR 'Permissions Violation for Subscription to ...'`. `gateway` registers an
event callback for exactly that, logs it at ERROR, and ENDS the subscription so
the redial reports it again for as long as it stands.

**The boot line can still be wrong for one cycle, and that is a real limit rather
than an oversight.** NATS acknowledges no `SUB`, and `async-nats`' `flush` is a
local socket flush that enqueues no `PING` — so nothing in the client can wait for
the server's verdict. `gateway` gives a refusal a short window before it writes its
boot line; a broker slower than that window gets a boot line saying "consuming"
which the ERROR and the redial then contradict. **Alert on the ERROR, not on the
boot line.**

The subjects are now written in three places — `iam`'s publisher, `gateway`'s
constants, and the broker's `subscribe.allow` list — and only the first two are
pinned by a test. A typo in the third shows up solely in that ERROR.

**To revert**, clear `nats.url`. One value, no new image: no broker is dialled and
`credentialCache.ttlSeconds` is the bound again. Setting
`credentialCache.ttlSeconds: 0` also stops the consumer, because with no cache
there is nothing for an event to evict — the binary skips the broker entirely and
says so at boot.

## D74 token buckets — the chart and the image must move together

`gateway` now **exits at boot** without `YADGAR_VALKEY_ADDR` or without
`YADGAR_MAX_REPLICAS`. A gateway with nowhere to keep its buckets enforces no
capacity limit at all, and one that cannot say how far it scales cannot compute a
correct degraded-mode floor — `rate / max_replicas` per replica, whose aggregate
bound is the whole reason the floor is acceptable. Both are deployment mistakes
rather than outages, so D69's fail-at-boot rule applies to them. An unreachable
Valkey at runtime is the other case entirely: there the call proceeds under that
floor and the degradation is counted.

`YADGAR_MAX_REPLICAS` comes from `autoscaling.maxReplicas` when autoscaling is
enabled and from `replicaCount` when it is not. **Raising either without rolling
the pods leaves the floor computed from the old number** — too loose by the ratio,
and only while Valkey is unreachable. Roll the Deployment after changing it.

The chart in this repository sets the variable, so an ordinary GitOps sync needs
nothing done by hand. **The ordering matters only if the image and the chart are
rolled separately**: a new image under an old chart crash-loops with the message
naming the variable. Roll the chart first, or roll both.

Nothing to run against the cluster. The Valkey the variable points at already
exists — it is the one shared cache from D21, deployed by
`yadgarhq/deploy/infra/valkey/`.

## The Valkey these tests need is in the shared workflow

`tests/rate_limit.rs` and `tests/throttle_http.rs` need a real Valkey. The shared
workflow (`yadgarhq/actions`, `.github/workflows/ci-pr.yaml`) supplies one beside
its MariaDB, digest-pinned, so they run on every pull request. Nothing to do
here.

That was added by `yadgarhq/actions#30` and proved on a real runner before it
merged, by pointing this repository's caller at the branch and watching the
eight live-Valkey tests go from failing to passing.

## ADR-0522's setting — no manual step, but the DEPLOY ORDER is part of the contract

This image populates `Scope.owner_reads_own_record` from what `iam` answers. It
resolves none of it: the answer depends on the team of the ROW being read, which
this hop does not know, so a `-db` computes it where it computes the reach.

**Populate, deploy, then enforce, and the order is not a preference.** A `-db`
that reads the field REFUSES an unset `org_value` rather than choosing a value —
`task-db`'s `src/setting.rs:113` answers `INVALID_ARGUMENT` with "a store may not
choose one on its behalf". So a `-db` that read the field ahead of the modules
supplying it would refuse every read. That is an outage rather than a wrong
answer, which is the better failure of the two and is still one.

**No `-db` reads the field today, and that is what makes the order achievable.**
`task-db` v0.4.1 adds `resolve()` and calls it from nowhere: on v0.4.2
`grep -rn 'setting::' src/ tests/` outside `src/setting.rs` returns nothing, and
so does `owner_reads_own_record`. `task-db#28` says so in as many words —
"IT IS DELIBERATELY NOT CALLED FROM THE REQUEST PATH, AND THAT IS THE WHOLE
POINT OF THIS CAR" — and names the wiring as the next car, a change to
`src/sql.rs`. Until that change is made and released, `task-db` is in the
pre-enforcement state and behaves exactly as it always has. **Do not read a
`task-db` version number, or the presence of `setting.rs`, as enforcement.**

**The chain has five links, not three, and the store is the first of them.**

| link      | version  | what it does                                                                                     |
| --------- | -------- | ------------------------------------------------------------------------------------------------ |
| `iam-db`  | ≥ v0.5.1 | creates `iam_org_setting` and `iam_team_setting_override`, and seeds the shipped default         |
| `iam`     | ≥ v0.7.2 | validates `SetInheritedSetting` and forwards it, and carries the setting out beside the identity |
| `gateway` | ≥ v0.8.3 | populates `Scope.owner_reads_own_record` from what `iam` answers                                 |
| `task`    | ≥ v0.4.3 | takes proto v1.9.0, so the field survives the hop to `task-db`                                   |
| `task-db` | ≥ v0.4.1 | CARRIES the resolver (`src/setting.rs`), deliberately unwired — enforcement is a later change    |

**An earlier revision of this note said `iam` v0.7.2 already stores ADR-0522's
shipped default. It does not, and the enforcement car is the one that would pay
for it.** `iam` commit `1b21bcc`, first tagged v0.7.2, validates and forwards; it
stores nothing. The tables and the seed row are in `iam-db` commit `13f997f`,
first tagged **v0.5.1** — migrations 10, 11 and 12 of its `src/schema.rs`. An
operator who confirmed `iam` alone, concluded the chain was populated, and then
released and rolled the wiring change would find `iam_org_setting` absent and
every read refused. That is why the store is named here as the first link.

**Nothing to run BY HAND against the cluster — but there is a rollout.** No new
variable, no new secret, no chart change, and no manual SQL. The seed is a
migration, not an operator step: `seed_owner_reads_own_record()` inserts
`owner_reads_own_record` as `SETTING_VALUE_ON` with the lock engaged, and it
applies at `iam-db` boot like every other migration. **Nobody has to call
`SetInheritedSetting` to get the shipped default.** An operator who wants a value
other than ON does call it, under the TTL bound described below. So the
prerequisite is a rollout list — and the next section is how to check it, because
a merge does not deploy.

**A change to the setting binds by the credential cache's TTL, and nothing
shortens that.** `YADGAR_CREDENTIAL_TTL_SECONDS` defaults to 30, and the setting
rides the cached credential because it arrives on the same response as the
identity. No invalidation event closes the window at either level:
`SetInheritedSetting` publishes nothing at all, and the two subjects `iam` does
publish are keyed on a `user_id` — which an organisation-level write does not
have. So after changing the policy, expect up to the TTL before every replica
honours it, and treat that as the bound rather than watching for an event that
is not coming.

## A merge is not a deploy — every Deployment pins `latest`

Measured read-only against the kind cluster on 2026-09-03.

Every yadgar Deployment sets `image: ghcr.io/yadgarhq/<module>:latest` with
`imagePullPolicy: Always`. Merging moves the `latest` tag and publishes an image.
It restarts nothing. A running pod keeps the digest it started with until
something unrelated restarts it, so a merged and published change is not a
deployed change.

**Two things that look like evidence and are not.** Argo CD's `Synced/Healthy` is
not evidence: every Application reported Synced and Healthy while four of the
five modules ran stale binaries. The pod's image TAG is not evidence either,
because every one of them reads `latest`. What is evidence is the pod's
`imageID` DIGEST, compared against the GHCR version list.

### How to check what is actually running

**Both flags are mandatory, on every command in this section and the next.**
`$CLAUDE_JOB_DIR` below is an agent-session path and will be unset for you:
substitute the path to your own kubeconfig. What must not change is that the
kubeconfig holds the kind cluster ONLY and that the context is `kind-yadgar`.
Those two together are what stop a copy-paste reaching production, because the
default context on a workstation here is production.

```bash
kubectl --kubeconfig "$CLAUDE_JOB_DIR/tmp/kubeconfig-kind-only.yaml" --context kind-yadgar \
  -n yadgar get pods -o custom-columns='POD:.metadata.name,DIGEST:.status.containerStatuses[*].imageID'
```

Then name the digest. GHCR holds the tag the digest was published under:

```bash
gh api --paginate /orgs/yadgarhq/packages/container/iam-db/versions \
  --jq '.[] | select(.name == "sha256:<digest from above>") | .metadata.container.tags'
```

For a `-db` there is a second, independent check that needs no database session:
the module logs its schema position at boot.

```bash
kubectl --kubeconfig "$CLAUDE_JOB_DIR/tmp/kubeconfig-kind-only.yaml" --context kind-yadgar \
  -n yadgar logs deployment/iam-db | grep 'schema at migration'
```

`iam-db` v0.5.1 carries twelve migrations. A line reading `schema at migration 9`
means migrations 10, 11 and 12 have not run, so `iam_org_setting` does not exist
and the seed row is absent.

### What was running on 2026-09-03

| module    | running | `latest` published | ADR-0522 needs |
| --------- | ------- | ------------------ | -------------- |
| `iam-db`  | 0.5.0   | 0.6.0              | ≥ 0.5.1        |
| `iam`     | 0.7.0   | 0.7.3              | ≥ 0.7.2        |
| `gateway` | 0.8.4   | 0.8.4              | ≥ 0.8.3        |
| `task`    | 0.4.2   | 0.4.3              | ≥ 0.4.3        |
| `task-db` | 0.3.0   | 0.4.2              | ≥ 0.4.1        |

`gateway` already satisfies its link, and only because an unrelated pod-spec
change restarted it. The other four are behind.

**There is no armed outage here, and the last row is why.** `task-db:latest`
resolves to 0.4.2, which carries `setting.rs` and calls it from nowhere, so a
`task-db` restart today changes no behaviour. Roll `iam-db` first all the same:
it is the prerequisite the enforcement car will need in place before it can be
released, and `iam-db` is the link furthest behind. The order below is what makes
that car safe to cut later, not a response to a hazard running now.

### Rolling the stale modules, in prerequisite order

**Check the preconditions first. They hold as of 2026-09-03.** The only boot
gate any of these jumps crosses is `fix!: refuse DB_SSL_MODE=verify_ca`, which
arrives in `iam-db` v0.6.0 and `task-db` v0.4.2. Both Deployments set
`DB_SSL_MODE=required`, so neither refusal fires — but re-read the value before
rolling, because a `-db` that refuses at boot turns this runbook into the outage
it exists to prevent:

```bash
kubectl --kubeconfig "$CLAUDE_JOB_DIR/tmp/kubeconfig-kind-only.yaml" --context kind-yadgar \
  -n yadgar get deploy iam-db task-db \
  -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.spec.template.spec.containers[*].env}{"\n"}{end}'
```

Nothing else across `iam-db` v0.5.0..v0.6.0, `iam` v0.7.0..v0.7.3, `task`
v0.4.2..v0.4.3 or `task-db` v0.3.0..v0.4.2 adds a required variable. `iam`
v0.7.3 mounts a client certificate for `iam-db`, and that is opt-in rather than
a gate: `clientCertSecret` defaults to empty and is empty here.

Then run these yourself, in this order, and wait for each before starting the
next.

```bash
kubectl --kubeconfig "$CLAUDE_JOB_DIR/tmp/kubeconfig-kind-only.yaml" --context kind-yadgar \
  -n yadgar rollout restart deployment/iam-db
kubectl --kubeconfig "$CLAUDE_JOB_DIR/tmp/kubeconfig-kind-only.yaml" --context kind-yadgar \
  -n yadgar rollout status deployment/iam-db

kubectl --kubeconfig "$CLAUDE_JOB_DIR/tmp/kubeconfig-kind-only.yaml" --context kind-yadgar \
  -n yadgar rollout restart deployment/iam
kubectl --kubeconfig "$CLAUDE_JOB_DIR/tmp/kubeconfig-kind-only.yaml" --context kind-yadgar \
  -n yadgar rollout status deployment/iam

kubectl --kubeconfig "$CLAUDE_JOB_DIR/tmp/kubeconfig-kind-only.yaml" --context kind-yadgar \
  -n yadgar rollout restart deployment/task
kubectl --kubeconfig "$CLAUDE_JOB_DIR/tmp/kubeconfig-kind-only.yaml" --context kind-yadgar \
  -n yadgar rollout status deployment/task

kubectl --kubeconfig "$CLAUDE_JOB_DIR/tmp/kubeconfig-kind-only.yaml" --context kind-yadgar \
  -n yadgar rollout restart deployment/task-db
kubectl --kubeconfig "$CLAUDE_JOB_DIR/tmp/kubeconfig-kind-only.yaml" --context kind-yadgar \
  -n yadgar rollout status deployment/task-db
```

After `iam-db` reports ready, confirm the migration line reads `schema at
migration 12` before starting `iam`. That is the check that the seed row now
exists, and it is the one the rest of the chain depends on.

`gateway` needs no restart today: it is already at 0.8.4.

**Expect a second rollout of each Deployment.** All four Applications set
`syncPolicy.automated.selfHeal: true` and none sets `ignoreDifferences`, so Argo
reverts the `kubectl.kubernetes.io/restartedAt` annotation that
`rollout restart` writes into the pod template. Both rollouts pull the same
`latest` digest, so the result is the same either way.
