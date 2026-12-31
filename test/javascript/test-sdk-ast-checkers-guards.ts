import * as assert from 'assert'
import { describe, it } from 'mocha'

const ResultManager = require('../../src/engine/analyzer/common/result-manager')
const GetAstSourceCodeChecker = require('../../src/checker/sdk/get-ast-source-code-checker')
const GetFileAstChecker = require('../../src/checker/sdk/get-file-ast-checker')

describe('SDK AST checkers UUID, Windows path, cycle, and invalid JSON guards', function () {
  it('GetAstSourceCodeChecker handles malformed JSON, nullish args, and missing SourceLine gracefully', function () {
    const rm = new ResultManager()
    const checker = new GetAstSourceCodeChecker(rm)

    assert.doesNotThrow(() => {
      checker.handleInput(null as unknown as string[])
      checker.handleOutput()
    })

    checker.handleInput(['{malformed_json'])
    assert.doesNotThrow(() => checker.handleOutput())

    const validAst = {
      type: 'Identifier',
      name: 'demoVar',
      loc: { sourcefile: '/nonexistent/virtual.js', start: { line: 1, column: 0 }, end: { line: 1, column: 7 } },
    }
    checker.handleInput([JSON.stringify(validAst)])
    checker.handleOutput()

    const findings = rm.getFindings().interactive || []
    assert.strictEqual(findings.length, 3)
    assert.strictEqual(findings[0].output, 'error: invalid ast json input')
    assert.strictEqual(findings[1].output, 'error: invalid ast json input')
    assert.strictEqual(findings[2].output, 'demoVar')
  })

  it('GetFileAstChecker resolves modern { uuid } / non-symuuid entries, mixed Windows separators, and cyclic ASTs while preserving shared DAG nodes', function () {
    const rm = new ResultManager()
    const checker = new GetFileAstChecker(rm)

    const sharedLoc = { sourcefile: 'C:\\repo\\src\\app.js', start: { line: 1 }, end: { line: 5 } }
    const childA: Record<string, unknown> = { type: 'Identifier', name: 'alpha', loc: sharedLoc }
    const childB: Record<string, unknown> = { type: 'Identifier', name: 'beta', loc: sharedLoc }
    const compileUnit: Record<string, unknown> = {
      type: 'CompileUnit',
      body: [childA, childB],
      loc: sharedLoc,
    }
    // Non-`parent` circular back-reference + `parent` back-reference
    childA.parent = compileUnit
    childA.ownerRef = compileUnit

    const symbolTable = new Map<string, unknown>([['file-uuid-42', { ast: { node: compileUnit } }]])
    checker.triggerAtStartOfAnalyze(
      {
        fileManager: { 'C:\\repo\\src\\app.js': { uuid: 'file-uuid-42' } },
        symbolTable,
      },
      null,
      null,
      null,
      null
    )

    // Query with lowercase drive letter and forward slashes
    checker.handleInput(['c:/repo/src/app.js'])
    checker.handleOutput()

    const findings = rm.getFindings().interactive || []
    assert.strictEqual(findings.length, 1)
    const parsed = JSON.parse(findings[0].output)
    assert.strictEqual(parsed.type, 'CompileUnit')
    // Shared non-cyclic DAG node (`sharedLoc`) must be preserved on BOTH children!
    assert.deepStrictEqual(parsed.body[0].loc, sharedLoc)
    assert.deepStrictEqual(parsed.body[1].loc, sharedLoc)
    assert.strictEqual(parsed.body[0].ownerRef, undefined)
  })
})
