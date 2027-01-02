# opencode-screen-probe

Public probing and artifact pipeline for the official OpenCode free-tier
screening request shape and TLS ClientHello profile.

This repository only contains:

- a capture harness that runs the pinned official `anomalyco/opencode`
  release binary (`@opencode/cli-linux-x64` from npm) against a local mock
  OpenAI-compatible endpoint;
- a sanitizer/validator that turns the captured request into a versioned shape
  artifact;
- a GitHub Actions workflow that resolves the latest stable official tag and
  commit, downloads and verifies the matching release binary, derives the
  shape, live-verifies that a fresh request built from it returns HTTP 200 and
  a completed SSE response, and publishes it to `artifacts/`;
- a TLS profile derivation workflow that captures fresh and resumed official
  ClientHello records, verifies them, and publishes an immutable profile +
  manifest under `artifacts/tls-profile/`;
- a scheduled Cloudflare Cron Worker that pulls both published manifests into a
  KV namespace (`screen-shape/v1/active` and `tls-profile/v1/active`).

Running a source checkout instead of the release binary is intentionally not
supported: the `local` channel enables experimental flags (`full_codemode`,
`codemode_agents`, `machines`, `subagent_join`) that change the system prompt
and tool schemas compared with production release builds.

It intentionally contains no Pages Functions, Dashboard, Durable Objects, exit
pool, or Cloudflare credentials/tokens. The runtime that uses the KV namespace
stays in a separate private/local project.

## Artifacts

`artifacts/manifest.json` is the stable index:

```json
{
  "schemaVersion": 1,
  "channel": "stable",
  "revision": 1,
  "shapeId": "ocshape_...",
  "sha256": "<sha256 of exact shape file bytes>",
  "shapeUrl": "https://raw.githubusercontent.com/Hi0721yep/opencode-screen-probe/main/artifacts/shapes/<sha256>.json",
  "source": {
    "repo": "anomalyco/opencode",
    "tag": "v2.6.7",
    "commit": "<40-hex commit>",
    "license": "MIT"
  },
  "generatedAt": "2026-12-29T05:46:13.481Z",
  "publishedAt": "2026-12-29T05:55:00.000Z"
}
```

Immutable shape files live at `artifacts/shapes/<sha256>.json`. A shape has the
following structure (validated by `tools/screen-shape/validate.mjs`):

- `schemaVersion`: `1`
- `shapeId`: `ocshape_<hex>`
- `source`: `repo`, `tag`, `commit`, `license`, optional `generatedAt`
- `target`: `model`, `provider`, `protocol` (`openai-chat`)
- `request`: `method`, fixed `host=opencode.ai`, fixed
  `path=/inference/openai/v1/chat/completions`, `headers`, `body`
- `rewrite` (optional): semantic rewrite contract derived from the same release
  binary, with `schemaVersion: 1` and four sections: `system` (`dateMarker`,
  `workspaceMarker`), `session` (`headers`, `parentHeader`, `idPrefix`,
  `idTimestampHex`, `idSuffixLength`), `title` (`systemPrefix`,
  `userPrefixes`, `replySuffixes`) and `compaction` (`formatMarker`,
  `promptMarkers`, `trailingMessages`). Shapes without `rewrite` remain valid
  and consumers fall back to their built-in defaults.

The request is fully rendered by the official release binary; dynamic values
are normalized to placeholders or canonical values and filled at request time:

| Placeholder / value | Meaning |
| --- | --- |
| `{{oc_date}}` | Current UTC date in `Www Mmm DD YYYY` format |
| `{{oc_workspace}}` | Fresh synthetic absolute workspace path generated per screening request |
| `{{oc_session_id}}` | Official-format session ID (`ses_` + 12 hex + 14 base62) |
| `{{oc_project_id}}` | `SHA1("directory:" + workspacePath)` matching the request's `{{oc_workspace}}`; legacy shapes storing the canonical clean-workspace ID `b3814c639681fe3db93d07add83625aa4b982052` (and `/home/user/project`) are normalized to the same fresh matching pair at request time |
| `{{oc_trace_id}}` | 32-hex trace ID |
| `{{oc_span_id}}` | 16-hex span ID |
| `{{oc_parent_span_id}}` | 16-hex parent span ID for `b3` |

Transport headers (`Connection: keep-alive`, `Accept: */*`, `Host`,
`Accept-Encoding: gzip, deflate, br, zstd`, `Content-Length`) are rebuilt by
the runtime in the exact order/casing emitted by the official Bun HTTP client
and are not stored in the shape. The release binary's `User-Agent` is verified
to be `opencode/latest/<version>/cli`. Consumers that send the advertised
`Accept-Encoding` should decode gzip/deflate/br/zstd responses for both SSE
validation and JSON error classification.

The validator enforces a strict allowlist: fixed endpoint, `Bearer public`,
official User-Agent shape, required `x-opencode-project` (40-hex or
`{{oc_project_id}}`), streaming usage, at least one tool, message roles, known
placeholders only, header count/no CRLF/no transport-managed headers, no
unknown body keys, strict `rewrite` profile keys/types plus marker presence in
the system template, and a 512 KiB size cap.

## Local derivation

Requirements: Node.js >= 22.5, Git, and the official release binary for the
target tag (for example from `@opencode/cli-linux-x64`). Bun and a checkout are
not required to execute the CLI.

```bash
version=2.6.7
mkdir -p out
npm pack --pack-destination out "@opencode/cli-linux-x64@${version}"
mkdir -p out/opencode-release
tar -xzf "out/opencode-cli-linux-x64-${version}.tgz" -C out/opencode-release
# The source checkout is optional metadata only (version/commit verification);
# the CLI executed below is always the release binary.
git clone --depth 1 --branch "v${version}" https://github.com/anomalyco/opencode.git official

node tools/screen-shape/derive.mjs \
  --binary "out/opencode-release/package/bin/opencode" \
  --official-dir official \
  --tag "v${version}" \
  --generated-at 2026-12-29T05:46:13.481Z \
  --out out/shape.json

node tools/screen-shape/validate-cli.mjs out/shape.json
node tools/screen-shape/publish.mjs \
  --shape out/shape.json \
  --artifacts artifacts \
  --repo Hi0721yep/opencode-screen-probe
```

`derive.mjs` validates the release binary's `--version`, starts a local raw TCP
server on `127.0.0.1`, configures the CLI through `OPENCODE_CONFIG_CONTENT`
with an isolated temporary `HOME` and workspace, runs
`opencode run --format json ...`, records the exact first
`POST /inference/openai/v1/chat/completions` request, returns a minimal SSE
completion, replaces local temp paths/date/IDs with placeholders (workspace
path -> `{{oc_workspace}}`, workspace-derived project ID -> `{{oc_project_id}}`),
verifies the official transport header tail, validates the result, and exits
non-zero on any sanitization leak or validation error. Outbound network is
blocked through a closed local proxy so the capture cannot accidentally hit the
real upstream. `derive.mjs` then runs `tools/screen-shape/capture-contract.mjs`,
which starts the same release binary as a loopback `opencode serve` process and
drives its public session API (create -> prompt -> compact -> follow-up ->
compact) through a mock OpenAI endpoint to capture the binary's own title
helper and initial/update compaction prompts; `tools/screen-shape/rewrite-profile.mjs`
turns those captures and the sanitized system template into the `rewrite`
profile embedded in the shape.

`publish.mjs` never rewrites an existing immutable shape file and bumps
`manifest.revision` only when the semantic `shapeId` (which excludes
`source.generatedAt`) changes. A scheduled re-derivation of the same release
with a fresh `generatedAt` leaves the manifest and `artifacts/shapes/` untouched.

## Screen wire capture

`tools/screen-wire/capture.mjs` captures the official release binary's screen
request behavior against a loopback TLS mock (`tools/screen-wire/capture-cli.mjs`
writes a JSON report). All non-local proxy traffic is blocked. Scenarios:

- `normal`: single fresh TLS 1.3 connection, complete SSE response, close behavior
- `retry-keepalive`: HTTP 500 with keep-alive, then retry on the same connection
- `retry-close`: HTTP 500 with `Connection: close`, then retry on a new connection
- `no-done`: complete SSE response without the terminal `[DONE]` event
- `stall-after-finish`: `finish_reason` delivered but the declared body is never completed
- `hrr`: server forces `HelloRetryRequest` with P-384 to capture the second ClientHello
- `tls12`: TLS 1.2 fallback handshake and record layout

Each connection records the client TLS record sequence, TCP write chunks, exact
HTTP request head/body metadata, request record layout, and lifecycle events:

```bash
node tools/screen-wire/capture-cli.mjs \
  --binary out/opencode-release/package/bin/opencode \
  --tag v2.7.0 \
  --out out/screen-wire-capture.json \
  --raw-dir out/screen-wire-raw
```

The capture report is an investigation/reference tool for deriving transport
behavior; it is not published to `artifacts/` or consumed by the Cron Worker.

## GitHub Actions

`.github/workflows/ci.yml` runs `node --test test/*.test.mjs` on pushes, pull
requests and manual dispatch with `contents: read`.

`.github/workflows/derive-screen-shape.yml` pulls upstream on its own 15-minute
schedule (and remains manually dispatchable with an optional stable tag input);
no external service triggers it:

1. resolves the latest stable official `vX.Y.Z` tag (or uses the manual
   dispatch input) and its official commit;
2. downloads the matching `@opencode/cli-linux-x64` release tarball, verifies
   the npm `dist.integrity` SHA-512 and `dist.shasum` SHA-1, and caches the
   extracted binary by tag;
3. derives from that release binary (verifying `--version` and logging the
   binary SHA-256) with a fresh `generatedAt` timestamp (content identity is
   determined by `shapeId`, not the timestamp);
4. validates the shape (including the captured `rewrite` profile) and uploads
   it as a short-lived workflow artifact;
5. runs up to five serial direct-probe child jobs (`probe_1` through
   `probe_5`), each on a fresh GitHub-hosted runner. Every probe runs
   `tools/screen-shape/verify-live.mjs`: it builds a fresh screen request from
   the derived shape (rotating workspace, matching `x-opencode-project`,
   session, date and trace ids), sends it with the published TLS profile
   cipher order directly to
   `https://opencode.ai/inference/openai/v1/chat/completions`, and requires
   HTTP 200 plus an SSE response with a non-empty `finish_reason` and no
   upstream error. A miss reports `hit=false` and the next serial probe runs;
   the first `hit=true` skips all remaining probes. No relays are used;
6. publishes and commits `artifacts/` only when at least one direct probe
   succeeded (`hit=true`), failing closed if all probes miss or no result is
   observed.

`update-tls-profile.yml` runs on its own three-hour schedule and uses the same
serial direct-probe workflow with the derived TLS profile before publishing a
new profile. Top-level workflow permissions are `contents: read`; only the
`publish` job receives `contents: write` to commit artifact updates back to this
repository. No secrets are required in this repository, no external service
triggers these workflows, and CI never calls the production admin API. The
gateway's Cron Worker pulls the published manifests and artifacts into KV on a
five-minute schedule and never dispatches workflows or CI.

The `rewrite` profile is a new optional shape field. Publish a profile-bearing
shape only after the gateway runtime that accepts `rewrite` has been deployed;
older runtimes reject unknown top-level shape keys.

## Cron Worker

`cron-worker/` is the reference copy of the scheduled sync Worker (no public
HTTP route; all requests return 404). The deployable copy with the pull-only
release watcher and runtime-config support lives in the gateway repository.
Every 30 minutes this reference copy:

1. fetches `MANIFEST_URL` (cache-busted) and validates the manifest;
2. fetches the immutable shape URL, verifies SHA-256, validates the shape
   schema, and checks shape/source consistency with the manifest;
3. reads the current `screen-shape/v1/active` KV envelope;
4. skips stale manifests (`manifest.revision < active.revision`) and no-ops
   when the active revision is valid and current;
5. otherwise writes `screen-shape/v1/previous` (previous valid active),
   `screen-shape/v1/history/<revision>`, then `screen-shape/v1/active`.

KV layout:

| Key | Value |
| --- | --- |
| `screen-shape/v1/active` | `{"revision":N,"shape":{...}}` |
| `screen-shape/v1/previous` | previous active envelope |
| `screen-shape/v1/history/<revision>` | immutable envelope for that revision |

Deploying the Worker (the config is bound to the shared `SCREEN_SHAPE` KV
namespace; deploy from a location where your Cloudflare credentials are set
locally, never commit tokens):

```bash
npx wrangler deploy --config cron-worker/wrangler.jsonc
```

The same KV namespace ID must be bound as `SCREEN_SHAPE` in the runtime's Pages
and Registry Worker configs. Bindings are read-only from the runtime's point of
view; only this Cron Worker writes KV.

Rollback is performed by deriving/publishing the desired older shape as a new
manifest revision, or by letting the runtime fall back to its built-in shape
when KV is empty/unavailable. The runtime reads KV at most once per screening
batch and never fetches this repository at runtime.

## Tests

```bash
node --test test/*.test.mjs
```

Tests cover validator rejection cases, manifest/artifact fetch, SHA-256 and
schema mismatch handling, stale revisions, corrupt-active repair, revision
write ordering (`previous` → `history` → `active`), KV error handling,
screen-wire TLS record parsing/request-layout derivation, fresh
workspace/project request building, placeholder expansion, direct-probe CLI
option validation, TLS cipher-order mapping, SSE finish/error inspection and
compressed response decoding.

`verify-live.mjs` can also be run locally:

```bash
node tools/screen-shape/verify-live.mjs \
  --manifest artifacts/manifest.json \
  --tls-profile artifacts/tls-profile/manifest.json
```

The verifier makes one direct connection per invocation. CI invokes it once
per serial probe child job until one returns HTTP 200.

## License

MIT for this repository's tooling. Captured official request material is
derived from MIT-licensed `anomalyco/opencode`; see
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) and
[`LICENSE.opencode`](LICENSE.opencode).
