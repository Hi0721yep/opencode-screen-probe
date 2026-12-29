# Third-party notices

The generated shape artifacts in `artifacts/` and the output of
`tools/screen-shape/derive.mjs` are derived by executing the official
`anomalyco/opencode` CLI and capturing the request it renders. Captured prompt
text, tool definitions, model metadata and header shapes originate from
`anomalyco/opencode`, which is distributed under the MIT License.

- Repository: https://github.com/anomalyco/opencode
- License: MIT
- License text: [`LICENSE.opencode`](LICENSE.opencode)

Each shape artifact records the exact upstream tag and commit under
`source.tag` and `source.commit`.
