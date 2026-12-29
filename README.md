# opencode-screen-probe

Public probing and artifact pipeline for the official OpenCode free-tier
screening request shape.

This repository only contains:

- a capture harness that runs a pinned official `anomalyco/opencode` CLI
  checkout against a local mock OpenAI-compatible endpoint;
- a sanitizer/validator that turns the captured request into a versioned shape
  artifact;
- a GitHub Actions workflow that derives the shape for the latest stable
  official tag and publishes it to `artifacts/`;
- a scheduled Cloudflare Cron Worker that pulls the published artifact into a
  KV namespace.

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

The vertex request is fully rendered from official code; dynamic values are
normalized to placeholders and filled at request time:

| Placeholder | Meaning |
| --- | --- |
| `{{oc_date}}` | Current UTC date in `Www Mmm DD YYYY` format |
| `{{oc_session_id}}` | Official-format session ID (`ses_` + 12 hex + 14 base62) |
| `{{oc_project_id}}` | 40-hex project ID |
| `{{oc_trace_id}}` | 32-hex trace ID |
| `{{oc_span_id}}` | 16-hex span ID |
| `{{oc_parent_span_id}}` | 16-hex parent span ID for `b3` |

Transport headers (`Host`, `Content-Length`, `Connection`,
`Accept-Encoding`) are rebuilt by the runtime and are not stored in the shape.
The source-run `User-Agent` (`opencode/local/local/cli`) is normalized to the
release form `opencode/latest/<version>/cli`.

The validator enforces a strict allowlist: fixed endpoint, `Bearer public`,
official User-Agent shape, streaming usage, at least one tool, message roles,
known placeholders only, header count/no CRLF, no unknown body keys, and a
512 KiB size cap.

## Local derivation

Requirements: Node.js >= 22.5, Git, and Bun 1.4.4 (the pinned official version).

```bash
git clone --depth 1 --branch v2.6.7 https://github.com/anomalyco/opencode.git official
(cd official && bun install --frozen-lockfile --ignore-scripts --production)

node tools/screen-shape/derive.mjs \
  --official-dir official \
  --bun "$(command -v bun)" \
  --tag v2.6.7 \
  --generated-at 2026-12-29T05:46:13.481Z \
  --out out/shape.json

node tools/screen-shape/validate-cli.mjs out/shape.json
node tools/screen-shape/publish.mjs \
  --shape out/shape.json \
  --artifacts artifacts \
  --repo Hi0721yep/opencode-screen-probe
```

`derive.mjs` starts a local raw TCP server on `127.0.0.1`, configures the
official CLI through `OPENCODE_CONFIG_CONTENT` with an isolated temporary
`HOME` and workspace, runs `opencode run --format json ...`, records the exact
first `POST /inference/openai/v1/chat/completions` request, returns a minimal
SSE completion, replaces local temp paths/date/IDs with placeholders, validates
the result, and exits non-zero on any sanitization leak or validation error.
Outbound network is blocked through a closed local proxy so the capture cannot
accidentally hit the real upstream.

`publish.mjs` never rewrites an existing immutable shape file, bumps
`manifest.revision` only when the artifact content changes, and leaves the
manifest untouched when the derived bytes match the already-published artifact.

## GitHub Actions

`.github/workflows/derive-screen-shape.yml` runs every 30 minutes and on manual
`workflow_dispatch` (optional stable tag input):

1. resolves the latest stable official `vX.Y.Z` tag (or uses the dispatch
   input);
2. fetches that exact tag/commit and installs its pinned dependencies;
3. derives from the official code with a deterministic `generatedAt` reused
   when the published manifest already targets the same tag;
4. validates, publishes, and commits `artifacts/` only when something changed.

No secrets are required; `GITHUB_TOKEN` with `contents: write` is used only to
commit artifact updates back to this repository.

## Cron Worker

`cron-worker/` is a scheduled Worker with no public HTTP route (all requests
return 404). Every 30 minutes it:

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
write ordering (`previous` → `history` → `active`), and KV error handling.

## License

MIT for this repository's tooling. Captured official request material is
derived from MIT-licensed `anomalyco/opencode`; see
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) and
[`LICENSE.opencode`](LICENSE.opencode).
