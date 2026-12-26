import { afterEach, beforeEach, describe, it } from 'mocha'
import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import {
  inspectPathSink,
  JsPathTraversalGuards,
  parsePathSource,
  PATH_TRAVERSAL_SINKS,
} from '../../src/checker/taint/js/js-path-traversal-guards'

const Checker = require('../../src/checker/taint/js/js-path-traversal-guard-checker')
const Config = require('../../src/config')
const Rules = require('../../src/checker/common/rules-basic-handler')
const ResultManager = require('../../src/engine/analyzer/common/result-manager')
const { PrimitiveValue } = require('../../src/engine/analyzer/common/value/primitive')

const FILE = '/virtual/path-guard/handler.ts'
const HEADER = `const fs = require('node:fs'); const path = require('node:path');
const ROOT = '/srv/uploads';
function handle(req, res, entry) {
const name = req.query.file;
`
const RESOLVE = 'const resolved = path.resolve(ROOT, name);'
const BOUNDARY = 'resolved.startsWith(ROOT + path.sep)'
const READ = '/*sink*/fs.readFileSync(resolved);'

function fixture(body: string, header = HEADER): { source: string; offset: number } {
  const marked = `${header}${body}\n}`
  const offset = marked.indexOf('/*sink*/')
  assert.ok(offset >= 0, 'fixture must identify an exact call')
  return { source: marked.replace('/*sink*/', ''), offset }
}

function inspect(body: string, header = HEADER) {
  const { source, offset } = fixture(body, header)
  const parsed = parsePathSource(source)
  assert.strictEqual(
    (parsed as typeof parsed & { parseDiagnostics: unknown[] }).parseDiagnostics.length,
    0,
    'guard fixtures must be syntactically valid'
  )
  return inspectPathSink(parsed, offset)
}

const guardCases: Array<[string, string, boolean]> = [
  [
    'static switch filenames joined to a fixed root',
    `let selected; switch (name) {case 'report': selected = 'report.txt'; break; case 'image': selected = 'image.png'; break; default: return;} /*sink*/fs.readFileSync(path.join(ROOT, selected));`,
    true,
  ],
  [
    'switch choices with dot segments are not confined filenames',
    `let selected; switch (name) {case 'report': selected = 'report.txt'; break; case 'parent': selected = '..'; break; default: return;} /*sink*/fs.readFileSync(path.join(ROOT, selected));`,
    false,
  ],
  [
    'fixed root options in a stable variable',
    `const options = {root: ROOT}; /*sink*/res.sendFile(name, options);`,
    true,
  ],
  [
    'future options mutation cannot establish a fixed root',
    `const options = {root: ROOT}; /*sink*/res.sendFile(name, options); options.root = req.query.root;`,
    false,
  ],
  [
    'mutated path methods cannot establish canonicalization',
    `${RESOLVE} if (!${BOUNDARY}) return; ${READ} path.resolve = req.body.resolve;`,
    false,
  ],
  [
    'different path platforms do not share basename proofs',
    `const base = path.posix.basename(name); if (base === '.' || base === '..') return; /*sink*/fs.readFileSync(path.win32.join(ROOT, base));`,
    false,
  ],
  ['canonical boundary and return', `${RESOLVE} if (!${BOUNDARY}) return; ${READ}`, true],
  ['canonical boundary and throw', `${RESOLVE} if (!${BOUNDARY}) throw new Error('outside'); ${READ}`, true],
  ['literal separator boundary', `${RESOLVE} if (!resolved.startsWith(ROOT + '/')) return; ${READ}`, true],
  ['root equality or descendant', `${RESOLVE} if (resolved !== ROOT && !${BOUNDARY}) return; ${READ}`, true],
  ['positive branch', `${RESOLVE} if (${BOUNDARY}) { ${READ} }`, true],
  ['negative branch with else', `${RESOLVE} if (!${BOUNDARY}) log(); else { ${READ} }`, true],
  [
    'nested terminating branches',
    `${RESOLVE} if (!${BOUNDARY}) { if (name) return; else throw Error(); } ${READ}`,
    true,
  ],
  ['terminating return expression', `${RESOLVE} if (!${BOUNDARY}) return res.end(); ${READ}`, true],
  [
    'resolved alias preserves identity',
    `${RESOLVE} const alias = resolved; if (!alias.startsWith(ROOT + '/')) return; ${READ}`,
    true,
  ],
  [
    'root alias preserves identity',
    `const rootAlias = ROOT; const resolved = path.resolve(rootAlias, name); if (!${BOUNDARY}) return; ${READ}`,
    true,
  ],
  [
    'computed static root',
    `const base = path.resolve('/srv', 'uploads'); const resolved = path.resolve(base, name); if (!resolved.startsWith(base + path.sep)) return; ${READ}`,
    true,
  ],
  [
    'dirname static root',
    `const base = path.join(__dirname, 'uploads'); const resolved = path.resolve(base, name); if (!resolved.startsWith(base + '/')) return; ${READ}`,
    true,
  ],
  [
    'relative rejection of parent and absolute',
    `${RESOLVE} const rel = path.relative(ROOT, resolved); if (rel.startsWith('..') || path.isAbsolute(rel)) return; ${READ}`,
    true,
  ],
  [
    'positive relative conjunction',
    `${RESOLVE} const rel = path.relative(ROOT, resolved); if (!rel.startsWith('..') && !path.isAbsolute(rel)) { ${READ} }`,
    true,
  ],
  [
    'separate terminating relative checks',
    `${RESOLVE} const rel = path.relative(ROOT, resolved); if (rel.startsWith('..')) return; if (path.isAbsolute(rel)) throw Error(); ${READ}`,
    true,
  ],
  [
    'basename with dot-segment rejection',
    `const base = path.basename(name); if (base === '.' || base === '..') return; /*sink*/fs.readFileSync(path.join(ROOT, base));`,
    true,
  ],
  [
    'positive basename dot-segment rejection',
    `const base = path.basename(name); if (base !== '.' && base !== '..') { /*sink*/fs.readFileSync(path.join(ROOT, base)); }`,
    true,
  ],
  [
    'basename with dot-free filename regex',
    `const base = path.basename(name); if (!/^[a-zA-Z0-9_-]+$/.test(base)) return; /*sink*/fs.readFileSync(path.join(ROOT, base));`,
    true,
  ],
  [
    'basename with required leading alphanumeric regex',
    `const base = path.basename(name); if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]*$/.test(base)) return; /*sink*/fs.readFileSync(path.join(ROOT, base));`,
    true,
  ],
  [
    'dot-inclusive regex with explicit rejection',
    `const base = path.basename(name); if (!/^[a-zA-Z0-9._-]+$/.test(base) || base === '.' || base === '..') return; /*sink*/fs.readFileSync(path.join(ROOT, base));`,
    true,
  ],
  [
    'raw filename with strict regex',
    `if (!/^[a-zA-Z0-9_-]+$/.test(name)) return; /*sink*/fs.readFileSync(path.join(ROOT, name));`,
    true,
  ],
  [
    'static array allowlist',
    `const ALLOWED = ['report.txt', 'image.png']; if (!ALLOWED.includes(name)) return; /*sink*/fs.readFileSync(name);`,
    true,
  ],
  [
    'static Set allowlist',
    `const ALLOWED = new Set(['report.txt', 'image.png']); if (!ALLOWED.has(name)) return; /*sink*/fs.readFileSync(name);`,
    true,
  ],
  [
    'positive allowlist branch',
    `const ALLOWED = ['report.txt']; if (ALLOWED.includes(name)) { /*sink*/fs.readFileSync(name); }`,
    true,
  ],
  [
    'allowlist alias',
    `const ALLOWED = ['report.txt']; const alias = ALLOWED; if (!alias.includes(name)) throw Error(); /*sink*/fs.readFileSync(name);`,
    true,
  ],
  [
    'static switch map',
    `let selected; switch (name) { case 'report': selected = 'report.txt'; break; case 'image': selected = 'image.png'; break; default: return; } /*sink*/fs.readFileSync(selected);`,
    true,
  ],
  ['static literal is not an input path', `/*sink*/fs.readFileSync('/srv/static.txt');`, true],
  ['sendFile fixed root', `/*sink*/res.sendFile(name, { root: ROOT });`, true],
  ['download fixed root in second argument', `/*sink*/res.download(name, { root: ROOT });`, true],
  ['download fixed root after download filename', `/*sink*/res.download(name, 'download.txt', { root: ROOT });`, true],
  [
    'archive loop with local confinement',
    `for (const zipEntry of entries) { const resolved = path.resolve(ROOT, zipEntry.path); if (!${BOUNDARY}) return; /*sink*/fs.createWriteStream(resolved); }`,
    true,
  ],
  ['unguarded input', `/*sink*/fs.readFileSync(name);`, false],
  ['sibling prefix without separator', `${RESOLVE} if (!resolved.startsWith(ROOT)) return; ${READ}`, false],
  ['positive sibling prefix without separator', `${RESOLVE} if (resolved.startsWith(ROOT)) { ${READ} }`, false],
  ['normalize alone', `const resolved = path.normalize(name); ${READ}`, false],
  ['join alone', `const resolved = path.join(ROOT, name); ${READ}`, false],
  ['single replacement alone', `const resolved = name.replace('../', ''); ${READ}`, false],
  [
    'boundary check on uncanonicalized join',
    `const resolved = path.join(ROOT, name); if (!${BOUNDARY}) return; ${READ}`,
    false,
  ],
  ['boundary check on raw input', `const resolved = name; if (!${BOUNDARY}) return; ${READ}`, false],
  ['nonterminating rejection', `${RESOLVE} if (!${BOUNDARY}) log('rejected'); ${READ}`, false],
  [
    'only one rejection branch terminates',
    `${RESOLVE} if (!${BOUNDARY}) { if (req.query.reject) return; } ${READ}`,
    false,
  ],
  ['late check', `${RESOLVE} ${READ} if (!${BOUNDARY}) return;`, false],
  [
    'reassigned resolved value',
    `let resolved = path.resolve(ROOT, name); if (!${BOUNDARY}) return; resolved = req.query.other; ${READ}`,
    false,
  ],
  [
    'reassigned allowlisted input',
    `let candidate = name; const ALLOWED = ['report.txt']; if (!ALLOWED.includes(candidate)) return; candidate = req.query.other; /*sink*/fs.readFileSync(candidate);`,
    false,
  ],
  [
    'check applies to another value',
    `${RESOLVE} const other = path.resolve(ROOT, req.query.other); if (!other.startsWith(ROOT + '/')) return; ${READ}`,
    false,
  ],
  ['check applies to another root', `${RESOLVE} if (!resolved.startsWith('/srv/other/')) return; ${READ}`, false],
  [
    'dynamic root',
    `const base = req.query.root; const resolved = path.resolve(base, name); if (!resolved.startsWith(base + '/')) return; ${READ}`,
    false,
  ],
  [
    'relative root',
    `const base = 'uploads'; const resolved = path.resolve(base, name); if (!resolved.startsWith(base + '/')) return; ${READ}`,
    false,
  ],
  [
    'uncanonical root',
    `const base = '/srv/../uploads'; const resolved = path.resolve(base, name); if (!resolved.startsWith(base + '/')) return; ${READ}`,
    false,
  ],
  [
    'relative missing absolute check',
    `${RESOLVE} const rel = path.relative(ROOT, resolved); if (rel.startsWith('..')) return; ${READ}`,
    false,
  ],
  [
    'relative missing parent check',
    `${RESOLVE} const rel = path.relative(ROOT, resolved); if (path.isAbsolute(rel)) return; ${READ}`,
    false,
  ],
  [
    'relative wrong connective',
    `${RESOLVE} const rel = path.relative(ROOT, resolved); if (rel.startsWith('..') && path.isAbsolute(rel)) return; ${READ}`,
    false,
  ],
  [
    'relative wrong root',
    `${RESOLVE} const rel = path.relative('/srv/other', resolved); if (rel.startsWith('..') || path.isAbsolute(rel)) return; ${READ}`,
    false,
  ],
  [
    'basename without dot rejection',
    `const base = path.basename(name); /*sink*/fs.readFileSync(path.join(ROOT, base));`,
    false,
  ],
  [
    'basename rejects only one dot',
    `const base = path.basename(name); if (base === '.') return; /*sink*/fs.readFileSync(path.join(ROOT, base));`,
    false,
  ],
  [
    'basename without static root',
    `const base = path.basename(name); if (base === '.' || base === '..') return; /*sink*/fs.readFileSync(path.join(req.query.root, base));`,
    false,
  ],
  [
    'dot-inclusive regex still accepts parent segment',
    `const base = path.basename(name); if (!/^[a-zA-Z0-9._-]+$/.test(base)) return; /*sink*/fs.readFileSync(path.join(ROOT, base));`,
    false,
  ],
  [
    'unanchored filename regex',
    `const base = path.basename(name); if (!/[a-zA-Z0-9_-]+/.test(base)) return; /*sink*/fs.readFileSync(path.join(ROOT, base));`,
    false,
  ],
  [
    'stateful filename regex',
    `const base = path.basename(name); if (!/^[a-zA-Z0-9_-]+$/g.test(base)) return; /*sink*/fs.readFileSync(path.join(ROOT, base));`,
    false,
  ],
  [
    'dynamic allowlist',
    `const ALLOWED = req.body.files; if (!ALLOWED.includes(name)) return; /*sink*/fs.readFileSync(name);`,
    false,
  ],
  ['empty allowlist', `const ALLOWED = []; if (!ALLOWED.includes(name)) return; /*sink*/fs.readFileSync(name);`, false],
  [
    'allowlist includes parent segment',
    `const ALLOWED = ['..', 'report.txt']; if (!ALLOWED.includes(name)) return; /*sink*/fs.readFileSync(name);`,
    false,
  ],
  [
    'allowlist includes directory components',
    `const ALLOWED = ['nested/file.txt']; if (!ALLOWED.includes(name)) return; /*sink*/fs.readFileSync(name);`,
    false,
  ],
  [
    'allowlist mutated before check',
    `const ALLOWED = ['report.txt']; ALLOWED.push(name); if (!ALLOWED.includes(name)) return; /*sink*/fs.readFileSync(name);`,
    false,
  ],
  [
    'allowlist mutated through alias',
    `const ALLOWED = ['report.txt']; const alias = ALLOWED; alias.push(name); if (!ALLOWED.includes(name)) return; /*sink*/fs.readFileSync(name);`,
    false,
  ],
  [
    'Set constructor shadowed',
    `const Set = req.body.factory; const ALLOWED = new Set(['report.txt']); if (!ALLOWED.has(name)) return; /*sink*/fs.readFileSync(name);`,
    false,
  ],
  [
    'nonterminating allowlist check',
    `const ALLOWED = ['report.txt']; if (!ALLOWED.includes(name)) log(); /*sink*/fs.readFileSync(name);`,
    false,
  ],
  ['sendFile without root', `/*sink*/res.sendFile(name);`, false],
  ['sendFile dynamic root', `/*sink*/res.sendFile(name, { root: req.query.root });`, false],
  ['sendFile spread may replace root', `/*sink*/res.sendFile(name, { root: ROOT, ...req.body });`, false],
  ['download display filename is not a root', `/*sink*/res.download(name, ROOT);`, false],
  [
    'nested function guard does not dominate',
    `${RESOLVE} function validate() { if (!${BOUNDARY}) return; } ${READ}`,
    false,
  ],
  ['comment text cannot create a guard', `${RESOLVE} /* if (!${BOUNDARY}) return; */ ${READ}`, false],
  [
    'string text cannot create a guard',
    `${RESOLVE} const example = 'if (!resolved.startsWith(ROOT + path.sep)) return'; ${READ}`,
    false,
  ],
  [
    'shadowed value check does not escape block',
    `${RESOLVE} { const resolved = path.resolve(ROOT, name); if (!${BOUNDARY}) return; } ${READ}`,
    false,
  ],
  [
    'var reassignment escapes block',
    `var resolved = path.resolve(ROOT, name); if (!${BOUNDARY}) return; { var resolved = req.query.other; } ${READ}`,
    false,
  ],
  ['unknown callback after check loses proof', `${RESOLVE} if (!${BOUNDARY}) return; mutate(); ${READ}`, false],
  [
    'static switch with dynamic default',
    `let selected; switch (name) { case 'report': selected = 'report.txt'; break; default: selected = name; } /*sink*/fs.readFileSync(selected);`,
    false,
  ],
  [
    'archive path unguarded',
    `for (const zipEntry of entries) { const resolved = path.resolve(ROOT, zipEntry.path); /*sink*/fs.createWriteStream(resolved); }`,
    false,
  ],
  [
    'comma expression reassigns before sink',
    `let resolved = path.resolve(ROOT, name); if (!${BOUNDARY}) return; (resolved = name, /*sink*/fs.readFileSync(resolved));`,
    false,
  ],
  [
    'earlier call argument reassigns before sink',
    `let resolved = path.resolve(ROOT, name); if (!${BOUNDARY}) return; combine(resolved = name, /*sink*/fs.readFileSync(resolved));`,
    false,
  ],
  [
    'switch discriminant can invalidate a guard',
    `let resolved = path.resolve(ROOT, name); if (!${BOUNDARY}) return; switch (resolved = name) { default: break; } ${READ}`,
    false,
  ],
  [
    'switch lexical declaration cannot replace outer input',
    `let selected = name; switch (name) { case 'report': const selected = 'report.txt'; break; default: return; } /*sink*/fs.readFileSync(selected);`,
    false,
  ],
  [
    'exception scope cannot reuse a shadowed static filename',
    `const selected = 'safe.txt'; try { const selected = name; /*sink*/fs.readFileSync(selected); } catch (error) { log(error); }`,
    false,
  ],
  [
    'closure mutation invalidates a captured allowlist',
    `const ALLOWED = ['report.txt']; function add() { ALLOWED.push(name); } if (!ALLOWED.includes(name)) return; /*sink*/fs.readFileSync(name);`,
    false,
  ],
  [
    'later allowlist mutation invalidates membership proof',
    `const ALLOWED = ['report.txt']; if (!ALLOWED.includes(name)) return; /*sink*/fs.readFileSync(name); ALLOWED.push(req.query.other);`,
    false,
  ],
  [
    'escaped allowlist cannot prove membership',
    `const ALLOWED = ['report.txt']; register(ALLOWED); if (!ALLOWED.includes(name)) return; /*sink*/fs.readFileSync(name);`,
    false,
  ],
]

describe('JavaScript/TypeScript path traversal guard proofs', () => {
  for (const [label, body, guarded] of guardCases) {
    it(label, () => {
      const actual = inspect(body)
      assert.ok(actual.sink, 'fixture must resolve to a real file sink')
      assert.strictEqual(actual.guarded, guarded)
    })
  }

  it('accepts a static root that already ends in a separator', () => {
    assert.strictEqual(
      inspect(
        `${RESOLVE} if (!resolved.startsWith(ROOT)) return; ${READ}`,
        HEADER.replace("'/srv/uploads'", "'/srv/uploads/'")
      ).guarded,
      true
    )
  })

  it('resolves named imports and renamed filesystem sinks', () => {
    const header = `import { resolve as canonical } from 'node:path'; import { readFileSync as read } from 'node:fs'; const ROOT = '/srv/uploads'; function handle(req) { const name = req.query.file;`
    assert.deepStrictEqual(
      inspect(
        `const resolved = canonical(ROOT, name); if (!resolved.startsWith(ROOT + '/')) return; /*sink*/read(resolved);`,
        header
      ),
      { sink: 'fs.readFileSync', guarded: true }
    )
  })

  it('resolves promise-module imports', () => {
    const header = `import fs from 'node:fs/promises'; import * as path from 'node:path'; const ROOT = '/srv/uploads'; async function handle(req) { const name = req.query.file;`
    assert.deepStrictEqual(inspect(`${RESOLVE} if (!${BOUNDARY}) return; /*sink*/fs.readFile(resolved);`, header), {
      sink: 'fs.promises.readFile',
      guarded: true,
    })
  })

  it('does not trust a shadowed path parameter', () => {
    assert.strictEqual(
      inspect(
        `${RESOLVE} if (!${BOUNDARY}) return; ${READ}`,
        HEADER.replace('handle(req, res, entry)', 'handle(req, res, entry, path)')
      ).guarded,
      false
    )
  })

  it('does not trust a local path implementation', () => {
    assert.strictEqual(
      inspect(
        `${RESOLVE} if (!${BOUNDARY}) return; ${READ}`,
        HEADER.replace("require('node:path')", "require('./path')")
      ).guarded,
      false
    )
  })

  it('does not trust a hoisted path function', () => {
    assert.strictEqual(
      inspect(`${RESOLVE} if (!${BOUNDARY}) return; ${READ} function path() {}`, HEADER).guarded,
      false
    )
  })

  it('handles TypeScript declarations', () => {
    assert.strictEqual(
      inspect(
        `const resolved: string = path.resolve(ROOT, name as string); if (!${BOUNDARY}) throw new Error(); ${READ}`
      ).guarded,
      true
    )
  })

  it('keys cached decisions by column on the same line', () => {
    const { source, offset } = fixture(`${RESOLVE} if (!${BOUNDARY}) return; ${READ} fs.readFileSync(name);`)
    const file = parsePathSource(source)
    const safe = file.getLineAndCharacterOfPosition(offset)
    const unsafe = file.getLineAndCharacterOfPosition(source.lastIndexOf('fs.readFileSync'))
    const guards = new JsPathTraversalGuards()
    assert.strictEqual(guards.inspect(FILE, source, safe.line + 1, safe.character).guarded, true)
    assert.strictEqual(guards.inspect(FILE, source, unsafe.line + 1, unsafe.character).guarded, false)
  })

  it('invalidates cached source when content changes', () => {
    const { source, offset } = fixture(`${RESOLVE} if (!${BOUNDARY}) return; ${READ}`)
    const point = parsePathSource(source).getLineAndCharacterOfPosition(offset)
    const guards = new JsPathTraversalGuards()
    assert.strictEqual(guards.inspect(FILE, source, point.line + 1, point.character).guarded, true)
    assert.strictEqual(
      guards.inspect(FILE, source.replace(BOUNDARY, 'true'.padEnd(BOUNDARY.length)), point.line + 1, point.character)
        .guarded,
      false
    )
    guards.clear()
  })

  it('rejects unknown locations and malformed source', () => {
    const guards = new JsPathTraversalGuards()
    assert.strictEqual(guards.inspect(FILE, 'fs.readFileSync(name)', 99, 0).guarded, false)
    const { source, offset } = fixture(`${RESOLVE} if (!${BOUNDARY}) return; ${READ} const = ;`)
    assert.strictEqual(inspectPathSink(parsePathSource(source), offset).guarded, false)
  })
})

function uastName(name: string, line = 1, column = 1): any {
  const loc = { sourcefile: FILE, start: { line, column }, end: { line, column: column + name.length } }
  const pieces = name.split('.')
  let node: any = { type: 'Identifier', name: pieces.shift(), loc, _meta: {} }
  for (const piece of pieces)
    node = {
      type: 'MemberAccess',
      object: node,
      property: { type: 'Identifier', name: piece, loc, _meta: {} },
      computed: false,
      loc,
      _meta: {},
    }
  return node
}

function sinkCall(name: string, line = 10, column = 1): any {
  const callee = uastName(name, line, column)
  return {
    type: 'CallExpression',
    callee,
    arguments: [],
    loc: callee.loc,
    _meta: { nodehash: `${name}:${line}:${column}` },
  }
}

function sourceValue(checker: any, name = 'req.query.file'): any {
  const value = new PrimitiveValue('', name, name, 'string')
  checker.triggerAtMemberAccess({}, null, uastName(name), null, { res: value })
  return value
}

function findings(checker: any): any[] {
  return checker.resultManager.getFindings().taintflow ?? []
}

function emit(checker: any, name: string, value: any, line = 10, analyzer: any = {}, column = 0): void {
  checker.triggerAtFunctionCallBefore(
    analyzer,
    null,
    sinkCall(name, line, column + 1),
    { callstack: [{ vtype: 'fclos', ast: { node: { loc: uastName('handle').loc } } }] },
    { fclos: { vtype: 'fclos' }, callInfo: { callArgs: { args: [{ index: 0, value, kind: 'positional' }] } } }
  )
}

describe('path traversal checker registration, source hooks and real findings', () => {
  let previous: Record<string, unknown>
  let preprocessReady: boolean
  beforeEach(() => {
    previous = { ...Config }
    preprocessReady = Rules.getPreprocessReady()
    Config.analyzer = 'JavaScriptAnalyzer'
    Config.language = 'javascript'
    Config.entryPointMode = 'BOTH'
    Config.ruleConfigFile = undefined
    Rules.setPreprocessReady(true)
  })
  afterEach(() => {
    for (const key of Object.keys(Config)) if (!(key in previous)) delete Config[key]
    Object.assign(Config, previous)
    Rules.setPreprocessReady(preprocessReady)
  })

  for (const sink of PATH_TRAVERSAL_SINKS) {
    it(`reports tainted path at ${sink} using built-in fallback`, () => {
      const checker = new Checker(new ResultManager())
      const value = sourceValue(checker)
      emit(checker, sink, value)
      const actual = findings(checker)
      assert.strictEqual(actual.length, 1)
      assert.strictEqual(actual[0].type, 'taint_flow_js_path_traversal_guard')
      assert.strictEqual(actual[0].trace[0].tag, 'SOURCE: ')
      assert.strictEqual(actual[0].trace.at(-1).tag, 'SINK: ')
      assert.ok(actual[0].ruleName.includes('CWE-22'))
    })
  }

  for (const name of [
    'req.query.file',
    'req.params.file',
    'req.body.file',
    'ctx.request.query.file',
    'process.argv',
    'process.env.FILE',
    'entry.path',
    'zipEntry.fileName',
    'archiveEntry.name',
  ]) {
    it(`marks built-in source ${name}`, () => {
      const checker = new Checker(new ResultManager())
      assert.strictEqual(sourceValue(checker, name).taint.isTaintedRec, true)
    })
  }

  it('does not infer archive input from an ordinary object name', () => {
    const checker = new Checker(new ResultManager())
    assert.strictEqual(sourceValue(checker, 'document.name').taint.isTaintedRec, false)
  })

  it('honors ONLY_CUSTOM entrypoint source policy', () => {
    Config.entryPointMode = 'ONLY_CUSTOM'
    const checker = new Checker(new ResultManager())
    assert.strictEqual(sourceValue(checker).taint.isTaintedRec, false)
  })

  it('does not report an untainted static path', () => {
    const checker = new Checker(new ResultManager())
    emit(checker, 'fs.readFile', new PrimitiveValue('', 'static', 'static', 'string'))
    assert.strictEqual(findings(checker).length, 0)
  })

  it('has no finding count cap', () => {
    const checker = new Checker(new ResultManager())
    const value = sourceValue(checker)
    for (let index = 0; index < 64; index++) emit(checker, 'fs.writeFileSync', value, 10 + index)
    assert.strictEqual(findings(checker).length, 64)
  })

  it('suppresses a proven guard using original in-memory source without removing taint', () => {
    const checker = new Checker(new ResultManager())
    const value = sourceValue(checker)
    const { source, offset } = fixture(`${RESOLVE} if (!${BOUNDARY}) return; ${READ}`)
    const point = parsePathSource(source).getLineAndCharacterOfPosition(offset)
    emit(
      checker,
      'fs.readFileSync',
      value,
      point.line + 1,
      { sourceCodeCache: new Map([[FILE, source.split('\n')]]) },
      point.character
    )
    assert.strictEqual(findings(checker).length, 0)
    assert.strictEqual(value.taint.isTaintedRec, true)
  })

  it('reports a sibling-prefix check through the same output path', () => {
    const checker = new Checker(new ResultManager())
    const { source, offset } = fixture(`${RESOLVE} if (!resolved.startsWith(ROOT)) return; ${READ}`)
    const point = parsePathSource(source).getLineAndCharacterOfPosition(offset)
    emit(
      checker,
      'fs.readFileSync',
      sourceValue(checker),
      point.line + 1,
      { sourceCodeCache: new Map([[FILE, source]]) },
      point.character
    )
    assert.strictEqual(findings(checker).length, 1)
  })

  it('resolves renamed sink imports in the finding hook', () => {
    const checker = new Checker(new ResultManager())
    const { source, offset } = fixture(
      '/*sink*/read(name);',
      HEADER.replace("const fs = require('node:fs');", "const { readFileSync: read } = require('node:fs');")
    )
    const point = parsePathSource(source).getLineAndCharacterOfPosition(offset)
    emit(
      checker,
      'read',
      sourceValue(checker),
      point.line + 1,
      { sourceCodeCache: new Map([[FILE, source]]) },
      point.character
    )
    assert.strictEqual(findings(checker).length, 1)
  })

  it('preserves configured source and custom sink rules', () => {
    const checker = new Checker(new ResultManager())
    checker.checkerRuleConfigContent.sinks.FuncCallTaintSink.unshift({
      fsig: 'storage.read',
      args: ['0'],
      attribute: 'CWE-22',
    })
    emit(checker, 'storage.read', sourceValue(checker))
    assert.strictEqual(findings(checker).length, 1)
  })

  it('does not produce findings for another analyzer language', () => {
    const checker = new Checker(new ResultManager())
    const value = sourceValue(checker)
    Config.analyzer = 'JavaAnalyzer'
    emit(checker, 'fs.readFile', value)
    assert.strictEqual(findings(checker).length, 0)
  })

  it('keeps example rules and built-in fallback aligned', () => {
    const rules = JSON.parse(
      fs.readFileSync(
        path.join(__dirname, '../../resource/example-rule-config/rule_config_js_path_traversal_guard.json'),
        'utf8'
      )
    )
    assert.deepStrictEqual(rules[0].sinks.FuncCallTaintSink, Checker.pathTraversalSinkRules())
  })

  it('registers only the explicit checker and pack at the required anchors', () => {
    const checkers = JSON.parse(
      fs.readFileSync(path.join(__dirname, '../../resource/checker/checker-config.json'), 'utf8')
    )
    const packs = JSON.parse(
      fs.readFileSync(path.join(__dirname, '../../resource/checker/checker-pack-config.json'), 'utf8')
    )
    const checkerIndex = checkers.findIndex((item: any) => item.checkerId === 'taint_flow_js_path_traversal_guard')
    const packIndex = packs.findIndex((item: any) => item.checkerPackId === 'taint-flow-js-path-traversal-guard')
    assert.strictEqual(checkers[checkerIndex - 1].checkerId, 'sync.Once.Do-builtIn')
    assert.strictEqual(packs[packIndex - 1].checkerPackId, 'taint-flow-python-inner')
    assert.ok(
      packs
        .filter((item: any) => item.checkerIds.includes('taint_flow_js_path_traversal_guard'))
        .every((item: any) => item.checkerPackId === 'taint-flow-js-path-traversal-guard')
    )
  })

  const parserCases: Array<[string, string, boolean]> = [
    ['direct CLI input', 'fs.readFileSync(name);', true],
    ['uncanonical join', 'fs.readFileSync(path.join(ROOT, name));', true],
    ['normalize alone', 'fs.readFileSync(path.normalize(name));', true],
    ['single replacement', "fs.readFileSync(name.replace('../', ''));", true],
    ['sibling prefix check', `${RESOLVE} if (resolved.startsWith(ROOT)) fs.readFileSync(resolved);`, true],
    ['canonical confinement', `${RESOLVE} if (resolved.startsWith(ROOT + path.sep)) fs.readFileSync(resolved);`, false],
    [
      'relative confinement',
      `${RESOLVE} const rel = path.relative(ROOT, resolved); if (!rel.startsWith('..') && !path.isAbsolute(rel)) fs.readFileSync(resolved);`,
      false,
    ],
    [
      'strict basename filename',
      'const base = path.basename(name); if (/^[a-zA-Z0-9_-]+$/.test(base)) fs.readFileSync(path.join(ROOT, base));',
      false,
    ],
    [
      'dot-inclusive basename regex',
      'const base = path.basename(name); if (/^[a-zA-Z0-9._-]+$/.test(base)) fs.readFileSync(path.join(ROOT, base));',
      true,
    ],
    [
      'static filename allowlist',
      "const allowed = ['report.txt']; if (allowed.includes(name)) fs.readFileSync(name);",
      false,
    ],
    ['sendFile without root', 'const res = {}; res.sendFile(name);', true],
    ['sendFile with fixed root', 'const res = {}; res.sendFile(name, { root: ROOT });', false],
    ['archive entry path', 'const entry = {}; fs.createWriteStream(path.join(ROOT, entry.path));', true],
    [
      'reassigned value after confinement',
      `let resolved = path.resolve(ROOT, name); if (resolved.startsWith(ROOT + path.sep)) { resolved = name; fs.readFileSync(resolved); }`,
      true,
    ],
    [
      'TypeScript annotated confinement',
      `const resolved: string = path.resolve(ROOT, name as string); if (resolved.startsWith(ROOT + path.sep)) fs.readFileSync(resolved);`,
      false,
    ],
    [
      'HTTP handler input',
      'function handle(req, res) { res.sendFile(req.query.file); } module.exports = handle;',
      true,
    ],
    [
      'HTTP handler terminating confinement',
      `function handle(req) { const resolved = path.resolve(ROOT, req.query.file); if (!resolved.startsWith(ROOT + path.sep)) return; fs.readFileSync(resolved); } module.exports = handle;`,
      false,
    ],
    [
      'archive entry filename',
      'const zipEntry = {}; fs.writeFileSync(path.join(ROOT, zipEntry.fileName), data);',
      true,
    ],
  ]
  for (const [label, body, report] of parserCases)
    it(`real JavaScript parser and analyzer: ${label}`, async function () {
      this.timeout(60000)
      const Analyzer = require('../../src/engine/analyzer/javascript/common/js-analyzer')
      Config.checkerIds = ['taint_flow_js_path_traversal_guard']
      Config.checkerPackIds = []
      Config.ruleConfigFile = ''
      Config.entryPointMode = 'SELF_COLLECT'
      Config.reportDir = path.join(process.cwd(), 'report/path-traversal-guard')
      const analyzer = new Analyzer({
        ...Config,
        checkers: { taint_flow_js_path_traversal_guard: true },
        mode: { intra: true },
        sanity: true,
      })
      const result = await analyzer.analyzeSingleFile(
        `const fs = require('fs'); const path = require('path'); const ROOT = '/srv/uploads'; const name = process.argv[2]; ${body}`,
        FILE
      )
      assert.ok(result && typeof result === 'object', 'analysis must complete successfully')
      assert.strictEqual((result.taintflow ?? []).length > 0, report)
      for (const finding of result.taintflow ?? []) {
        assert.strictEqual(finding.trace[0].tag, 'SOURCE: ')
        assert.strictEqual(finding.trace.at(-1).tag, 'SINK: ')
      }
    })

  it('loads the opt-in pack and example rules through the real checker manager', async function () {
    this.timeout(60000)
    const Analyzer = require('../../src/engine/analyzer/javascript/common/js-analyzer')
    Config.checkerIds = []
    Config.checkerPackIds = ['taint-flow-js-path-traversal-guard']
    Config.ruleConfigFile = path.join(
      __dirname,
      '../../resource/example-rule-config/rule_config_js_path_traversal_guard.json'
    )
    Config.entryPointMode = 'SELF_COLLECT'
    Config.reportDir = path.join(process.cwd(), 'report/path-traversal-guard')
    const analyzer = new Analyzer({
      ...Config,
      checkers: { taint_flow_js_path_traversal_guard: true, callgraph: true },
      mode: { intra: true },
      sanity: true,
    })
    const result = await analyzer.analyzeSingleFile("const fs = require('fs'); fs.readFileSync(process.argv[2]);", FILE)
    assert.ok(result && (result.taintflow ?? []).length > 0)
  })
})
