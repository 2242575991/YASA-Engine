# Guard-aware JavaScript and TypeScript SSRF analysis

`taint_flow_js_ssrf_guard` reports user-controlled outbound HTTP destinations
without a recognized URL validation guard (CWE-918). Enable it explicitly with
the `taint-flow-js-ssrf-guard` pack or its checker ID. Existing JavaScript packs
are unchanged.

```sh
node -r ./node_modules/tsx/dist/cjs/index.cjs src/main.ts ./application \
  --language javascript \
  --checkerPackIds taint-flow-js-ssrf-guard \
  --ruleConfigFile resource/example-rule-config/rule_config_js_ssrf_guard.json
```

Use `--language typescript` for TypeScript projects. Built-in sources and sinks
also work without the example rule file. Additional sources can be configured
through the existing `TaintSource`, `FuncCallArgTaintSource` and
`FuncCallReturnValueTaintSource` rule mechanisms, using the `JS_INPUT` tag.

## Sources and destinations

Default sources include `req.query`, `req.params`, `req.body`, `req.headers`,
`req.url`, Egg/Koa `ctx` request fields, `this.ctx` request fields,
`process.argv` and `process.env`. These use the existing taint engine, including
source locations, propagation traces and finding deduplication. A destination
must carry source taint to produce a finding.

The example configuration and built-in fallback both cover these 19 calls:

| Client     | Outbound calls                                                                   |
| ---------- | -------------------------------------------------------------------------------- |
| Fetch      | `fetch`, `globalThis.fetch`                                                      |
| Axios      | `axios`, `axios.get`, `axios.post`, `axios.put`, `axios.delete`, `axios.request` |
| Node HTTP  | `http.get`, `http.request`, `https.get`, `https.request`                         |
| Got        | `got`, `got.get`, `got.post`                                                     |
| Undici     | `undici.request`, `undici.fetch`                                                 |
| Superagent | `superagent.get`, `superagent.post`                                              |

The checker examines destination arguments and destination fields in literal
request options, including `url`, `baseURL`, `baseUrl`, `prefixUrl`, `origin`,
`host` and `hostname`. Axios configuration `baseURL` and Node HTTP configuration
host overrides are checked separately from a validated first argument.
An Axios request body's taint does not make a fixed destination an SSRF finding.
Unknown spreads, computed option keys, mutations and unresolved options stay
conservative. Stable options variables can be resolved to preceding definitions.

## Recognized validation

The checker reads the parsed UAST. It does not search source text for strings
that look like validation. Proofs must dominate the request on the current
control-flow path, refer to the same value, and survive intervening assignments.

An exact origin check includes both host and protocol:

```js
const u = req.query.url
const parsed = new URL(u)
if (parsed.origin !== 'https://api.example.com') return
await fetch(u)
```

A strict hostname allowlist also needs an HTTP/HTTPS protocol check:

```js
const ALLOWED_HOSTS = new Set(['api.example.com', 'cdn.example.com'])
const u = req.query.url
const parsed = new URL(u)
if (!ALLOWED_HOSTS.has(parsed.hostname) || parsed.protocol !== 'https:') {
  throw new Error('Invalid destination')
}
await fetch(parsed.href)
```

Literal arrays with `.includes(parsed.hostname)` and exact hostname equality
are supported too. A hostname list must resolve to an array or Set of literal,
public hostnames. A string's `.includes`, an unresolved list or a list populated
from request data does not establish a strict allowlist. Positive guarded
branches and an accepted `else` branch can establish the same proof.

For IP targets, syntax validation alone is insufficient. A terminating
`ipaddr.isValid(parsed.hostname)` or `net.isIP(parsed.hostname)` check must be
combined with an HTTP/HTTPS protocol check and rejection of every range other
than `ipaddr.parse(parsed.hostname).range() === 'unicast'`. Conventional
`ipaddr`/`net` library globals and CommonJS imports are recognized; local shadows
without module evidence are rejected.

An explicit IPv4 denylist is also recognized when `net.isIP(hostname) === 4`
restricts the destination to canonical literal IPv4, and terminating checks
reject `0.`, `10.`, `127.`, `169.254.`, `192.168.` and every prefix from
`172.16.` through `172.31.`. This models RFC1918, loopback, unspecified IPv4 and
link-local/metadata exclusion. It does not classify every reserved allocation.
Private checks such as `127.`, `10.`, `169.254.169.254`, `::1` and `localhost`
alone are partial filters and retain a finding. IPv6 requires semantic range
validation rather than a few string prefixes.

A fixed public origin followed by encoded path segments is recognized directly
or through a stable variable:

```js
const id = req.params.id
await fetch(`https://api.example.com/items/${encodeURIComponent(id)}`)
```

The constant prefix must establish the complete origin and `/` before any
dynamic segment. Each dynamic segment must use the unshadowed
`encodeURIComponent`. Encoding the whole URL or its hostname does not qualify.

## Checks that retain findings

- Raw URL `startsWith('https://trusted.com')` and `includes('trusted.com')`.
- Validation after the request, validation of a different value, and logging
  without a terminating rejection.
- Hostname-only or protocol-only validation and incorrectly combined Boolean
  conditions.
- Reassigned URL variables, changed URL properties, mutated aliases and unknown
  mutation helpers receiving a URL object.
- Caught throws, guards in other functions, and guards that only execute inside
  a possibly empty loop.
- Arbitrary `baseURL` values and templates beginning with a user-controlled host.

## Scope and validation

This is a local guard recognizer layered on the existing interprocedural taint
engine. Guard proofs are not transferred across function boundaries. Complex
helpers, custom URL classes, dynamic imports, custom client instances, custom IP
validators and unresolved option construction can produce conservative findings.
It does not establish runtime DNS resolution, DNS rebinding protection,
redirect safety, proxy policy, custom connection behavior or complete handling
of arbitrary JavaScript side effects. Applications must enforce those policies
at the network boundary as well.

Run the focused suite without relying on a platform-specific Mocha launcher:

```sh
node -r ./node_modules/tsx/dist/cjs/index.cjs -e "const Mocha = require('mocha'); const mocha = new Mocha({timeout: 30000}); mocha.addFile('test/javascript/test-js-ssrf-guard-checker.ts'); mocha.run(failures => process.exitCode = failures ? 1 : 0);"
node ./node_modules/typescript/bin/tsc --noEmit
node ./node_modules/typescript/bin/tsc -p tsconfig.change-impact.json
```

The tests parse real JavaScript/TypeScript UAST, assert source-to-sink findings,
exercise all 19 outbound signatures and guard ordering/aliasing cases, and load
the checker through a real JavaScript analyzer file entrypoint. Fixtures are
analyzed statically and perform no outbound HTTP requests.
