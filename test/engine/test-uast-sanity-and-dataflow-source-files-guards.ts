import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'
import { collectProjectSourceFiles } from '../../src/dataflow/source-files'

const { sanityCheck } = require('../../src/engine/parser/uast-sanity')

describe('uast-sanity cycle/null-prototype guards and collectProjectSourceFiles symlink-cycle/extension guards', () => {
  it('handles Object.create(null) AST nodes and shadowed hasOwnProperty properties in sanityCheck without throwing', () => {
    const nullProtoChild = Object.create(null)
    nullProtoChild.type = 'Identifier'
    nullProtoChild.name = 'x'

    const shadowedNode: any = {
      type: 'ExpressionStatement',
      expression: nullProtoChild,
      hasOwnProperty: 'not-a-function',
      _meta: { nodehash: 'h1' },
    }

    assert.doesNotThrow(() => sanityCheck(shadowedNode))
    assert.doesNotThrow(() => sanityCheck('primitive-string' as any))
  })

  it('terminates cleanly on cyclic AST references other than .parent in sanityCheck', () => {
    const nodeA: any = { type: 'BlockStatement', body: [] }
    const nodeB: any = { type: 'ExpressionStatement', expression: nodeA }
    nodeA.body.push(nodeB)

    assert.doesNotThrow(() => sanityCheck(nodeA))
  })

  it('prevents infinite recursion on circular directory junctions/symlinks in collectProjectSourceFiles', () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-dataflow-src-'))
    try {
      const subDir = path.join(tmpRoot, 'sub')
      fs.mkdirSync(subDir, { recursive: true })
      fs.writeFileSync(path.join(subDir, 'app.ts'), 'export const a = 1\n', 'utf8')
      // Create a circular directory junction sub/loop -> tmpRoot
      fs.symlinkSync(tmpRoot, path.join(subDir, 'loop'), 'junction')

      const collected = collectProjectSourceFiles(tmpRoot)
      assert.strictEqual(collected.size, 1)
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true })
    }
  })

  it('collects .mjs/.cjs/.mts/.cts and uppercase extensions while skipping ignored directories', () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-dataflow-ext-'))
    try {
      fs.writeFileSync(path.join(tmpRoot, 'esm.mjs'), 'export default 1\n', 'utf8')
      fs.writeFileSync(path.join(tmpRoot, 'cjs.cjs'), 'module.exports = 1\n', 'utf8')
      fs.writeFileSync(path.join(tmpRoot, 'Upper.PY'), 'x = 1\n', 'utf8')
      fs.mkdirSync(path.join(tmpRoot, 'node_modules'), { recursive: true })
      fs.writeFileSync(path.join(tmpRoot, 'node_modules', 'dep.js'), 'ignored\n', 'utf8')

      const collected = collectProjectSourceFiles(tmpRoot)
      const basenames = [...collected.keys()].map((p) => path.basename(p)).sort()
      assert.deepStrictEqual(basenames, ['Upper.PY', 'cjs.cjs', 'esm.mjs'])
      assert.strictEqual(collectProjectSourceFiles('').size, 0)
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true })
    }
  })
})
