import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { afterEach, describe, it } from 'mocha'
import { TypeScriptAliasResolver } from '../../src/engine/analyzer/javascript/egg/tsconfig-alias-resolver'

const EggCommon = require('../../src/engine/analyzer/javascript/egg/egg-common')

const tempDirs: string[] = []

function makeTempProject(tsconfig: Record<string, unknown>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-egg-alias-guard-'))
  tempDirs.push(dir)
  fs.writeFileSync(path.join(dir, 'tsconfig.json'), JSON.stringify(tsconfig), 'utf8')
  return dir
}

describe('TypeScriptAliasResolver overlap/POSIX guards and Egg refreshCtx own-property safety', () => {
  afterEach(() => {
    while (tempDirs.length > 0) {
      fs.rmSync(tempDirs.pop()!, { recursive: true, force: true })
    }
  })

  it('does not false-match overlapping prefix and suffix around wildcard in TypeScriptAliasResolver', () => {
    const root = makeTempProject({
      compilerOptions: {
        baseUrl: './',
        paths: {
          '@app/*/_index': ['src/nested/*/_index.ts'],
          '@app/*': ['src/*'],
        },
      },
    })
    const resolver = TypeScriptAliasResolver.load(root)
    assert.ok(resolver)

    const directTarget = path.join(root, 'src', '_index.ts')
    const nestedTarget = path.join(root, 'src', 'nested', '_index.ts')
    const modules = new Map<string, unknown>([
      [directTarget, {}],
      [nestedTarget, {}],
    ])

    // '@app/_index' has length 11 < '@app/'.length (5) + '/_index'.length (7) = 12,
    // so it must NOT match '@app/*/_index' and must instead fall through to '@app/*'.
    assert.strictEqual(resolver!.resolveScannedModulePath('@app/_index', modules), directTarget)
  })

  it('matches POSIX-normalized module index keys when path.resolve produces platform separators', () => {
    const root = makeTempProject({
      compilerOptions: {
        baseUrl: './',
        paths: {
          '@svc/*': ['app/service/*'],
        },
      },
    })
    const resolver = TypeScriptAliasResolver.load(root)
    assert.ok(resolver)

    const posixKey = path.join(root, 'app', 'service', 'pay.ts').replace(/\\/g, '/')
    const modules = new Map<string, unknown>([[posixKey, { loaded: true }]])
    assert.strictEqual(resolver!.resolveScannedModulePath('@svc/pay', modules), posixKey)
  })

  it('preserves whitelisted Egg context namespaces and only deletes own properties in refreshCtx', () => {
    const proto = { inheritedHelper: () => 'ok' }
    const ctx = Object.create(proto)
    ctx.controller = { user: {} }
    ctx.service = { auth: {} }
    ctx.rpc = {}
    ctx.modules = {}
    ctx.common = {}
    ctx.requestTemp = 'ephemeral'

    EggCommon.refreshCtx(ctx)
    assert.strictEqual(ctx.requestTemp, undefined)
    assert.ok(ctx.controller)
    assert.ok(ctx.service)
    assert.strictEqual(typeof proto.inheritedHelper, 'function')
    assert.strictEqual(ctx.inheritedHelper(), 'ok')
  })

  it('safely ignores nullish and primitive values in refreshCtx', () => {
    assert.doesNotThrow(() => EggCommon.refreshCtx(null))
    assert.doesNotThrow(() => EggCommon.refreshCtx(undefined))
    assert.doesNotThrow(() => EggCommon.refreshCtx('not-an-object' as any))
  })

  it('rejects directory junction / symlink alias candidates escaping outside project root', () => {
    const root = makeTempProject({ compilerOptions: { baseUrl: './app' } })
    const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-egg-alias-outside-'))
    tempDirs.push(outside)
    fs.mkdirSync(path.join(root, 'app'), { recursive: true })
    fs.writeFileSync(path.join(outside, 'secret.ts'), 'export const x = 1', 'utf8')
    fs.symlinkSync(outside, path.join(root, 'app', 'linked'), 'junction')
    const resolver = TypeScriptAliasResolver.load(root)
    assert.ok(resolver)
    const modules = new Map<string, unknown>([[path.join(root, 'app', 'linked', 'secret.ts'), {}]])
    assert.strictEqual(resolver!.resolveScannedModulePath('linked/secret', modules), undefined)
  })
})
