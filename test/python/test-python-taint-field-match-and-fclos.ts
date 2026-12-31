import * as assert from 'assert'
import { describe, it } from 'mocha'

const { PythonTaintAbstractChecker } = require('../../src/checker/taint/python/python-taint-abstract-checker')

function createCheckerWithRules(rules: any[]) {
  const recorded: Array<{ node: any; fclos: any; rule: any }> = []
  const checker = Object.create(PythonTaintAbstractChecker.prototype)
  checker.checkerRuleConfigContent = {
    sinks: {
      FuncCallTaintSink: rules,
    },
  }
  checker.getCheckerId = () => 'taint_flow_python_input'
  checker.desc = 'python taint test'
  checker.findArgsAndAddNewFinding = function (node: any, _callInfo: any, fclos: any, rule: any) {
    recorded.push({ node, fclos, rule })
    return true
  }
  return { checker, recorded }
}

function memberCallNode(propName = 'execute') {
  return {
    type: 'CallExpression',
    callee: {
      type: 'MemberAccess',
      object: { type: 'Identifier', name: 'cursor' },
      property: { type: 'Identifier', name: propName },
    },
  }
}

function bareCallNode(fnName = 'eval') {
  return {
    type: 'CallExpression',
    callee: {
      type: 'Identifier',
      name: fnName,
    },
  }
}

describe('PythonTaintAbstractChecker checkByFieldMatch and getObj guards', () => {
  describe('getObj closure resolution and cycle/type safety', () => {
    it('resolves simple sid when qid and _this are undefined', () => {
      const { checker } = createCheckerWithRules([])
      assert.strictEqual(checker.getObj({ sid: '<module>.db.cursor.execute' }), 'db.cursor.execute')
      assert.strictEqual(checker.getObj({ sid: 'raw_exec' }), 'raw_exec')
    })

    it('does not throw TypeError when sid is non-string', () => {
      const { checker } = createCheckerWithRules([])
      for (const badSid of [null, 42, true, {}, ['exec']]) {
        assert.strictEqual(checker.getObj({ sid: badSid }), undefined)
      }
    })

    it('falls back to string sid when qid is null or non-string and _this is undefined', () => {
      const { checker } = createCheckerWithRules([])
      assert.strictEqual(checker.getObj({ sid: '<app>.session.execute', qid: null }), 'session.execute')
      assert.strictEqual(checker.getObj({ sid: '<app>.client.run_query', qid: 123 }), 'client.run_query')
    })

    it('delegates to _this when _this resolves to a valid qid', () => {
      const { checker } = createCheckerWithRules([])
      const parent = { qid: '<pkg>.sqlalchemy.orm.Session.execute' }
      const wrapper = { _this: parent, sid: 'ignored_wrapper' }
      assert.strictEqual(checker.getObj(wrapper), 'sqlalchemy.orm.Session.execute')
    })

    it('falls back to own sid when _this has no usable qid or sid', () => {
      const { checker } = createCheckerWithRules([])
      const emptyThis = { vtype: 'object' }
      const boundMethod = { _this: emptyThis, sid: '<pkg>.cursor.executemany' }
      assert.strictEqual(checker.getObj(boundMethod), 'cursor.executemany')
    })

    it('terminates without stack overflow on 2-node and 3-node _this cycles', () => {
      const { checker } = createCheckerWithRules([])
      const a: any = { vtype: 'fclos' }
      const b: any = { vtype: 'fclos' }
      a._this = b
      b._this = a
      assert.strictEqual(checker.getObj(a), undefined)

      const c1: any = { sid: '<mod>.cyclic_client.send' }
      const c2: any = {}
      const c3: any = {}
      c1._this = c2
      c2._this = c3
      c3._this = c1
      assert.strictEqual(checker.getObj(c1), 'cyclic_client.send')
    })

    it('handles nullish and primitive fclos inputs safely', () => {
      const { checker } = createCheckerWithRules([])
      for (const bad of [undefined, null, '', 0, false]) {
        assert.strictEqual(checker.getObj(bad), undefined)
      }
    })
  })

  describe('checkByFieldMatch fregex and fsig matching', () => {
    it('matches fregex-only rules without fsig on MemberAccess calls', () => {
      const regexRule = {
        fregex: '.*\\.(execute|executemany)$',
        args: ['0'],
        attribute: 'PythonRegexSQLSink',
      }
      const { checker, recorded } = createCheckerWithRules([regexRule])
      const fclos = { qid: '<app>.db.cursor.execute(sql)' }
      checker.checkByFieldMatch(memberCallNode('execute'), fclos, undefined, undefined)
      assert.strictEqual(recorded.length, 1)
      assert.strictEqual(recorded[0].rule, regexRule)
    })

    it('matches fregex rules against normalized stripped callFull when qid has angle brackets', () => {
      const regexRule = {
        fregex: '^redis_client\\..*_command$',
        args: ['0'],
      }
      const { checker, recorded } = createCheckerWithRules([regexRule])
      const fclos = { qid: '<main>.redis_client.execute_command(cmd)' }
      checker.checkByFieldMatch(memberCallNode('execute_command'), fclos, undefined, undefined)
      assert.strictEqual(recorded.length, 1)
    })

    it('does not match fregex member rules on bare non-member identifier calls', () => {
      const regexRule = {
        fregex: '^execute$',
        args: ['0'],
      }
      const { checker, recorded } = createCheckerWithRules([regexRule])
      const fclos = { sid: 'execute' }
      checker.checkByFieldMatch(bareCallNode('execute'), fclos, undefined, undefined)
      assert.strictEqual(recorded.length, 0)
    })

    it('preserves exact and dotted-suffix fsig matching semantics', () => {
      const rules = [
        { fsig: 'cursor.execute', args: ['0'] },
        { fsig: 'eval', args: ['0'] },
      ]
      const { checker, recorded } = createCheckerWithRules(rules)

      checker.checkByFieldMatch(
        memberCallNode('execute'),
        { qid: '<pkg>.app.db.cursor.execute(query)' },
        undefined,
        undefined
      )
      assert.strictEqual(recorded.length, 1)
      assert.strictEqual(recorded[0].rule.fsig, 'cursor.execute')

      // Bare 'eval' must NOT suffix-match 'model.eval'
      checker.checkByFieldMatch(memberCallNode('eval'), { qid: '<pkg>.torch_model.eval()' }, undefined, undefined)
      assert.strictEqual(recorded.length, 1)

      // Exact bare 'eval' matches
      checker.checkByFieldMatch(bareCallNode('eval'), { sid: 'eval' }, undefined, undefined)
      assert.strictEqual(recorded.length, 2)
      assert.strictEqual(recorded[1].rule.fsig, 'eval')
    })

    it('ignores malformed nullish or empty rules gracefully', () => {
      const { checker, recorded } = createCheckerWithRules([
        null,
        undefined,
        {},
        { fsig: '' },
        { fregex: '' },
        { fsig: 123 },
      ])
      checker.checkByFieldMatch(memberCallNode('execute'), { qid: 'db.cursor.execute' }, undefined, undefined)
      assert.strictEqual(recorded.length, 0)
    })
  })

  describe('findArgsAndAddNewFinding ruleName formatting for fregex sinks', () => {
    it('uses rule.fregex instead of literal "undefined" when rule.fsig is omitted', () => {
      const SanitizerChecker = require('../../src/checker/sanitizer/sanitizer-checker')
      const TaintOutputStrategy = require('../../src/checker/common/output/taint-output-strategy')

      const origFindTag = SanitizerChecker.findTagAndMatchedSanitizer
      const origIsNew = TaintOutputStrategy.isNewFinding
      try {
        SanitizerChecker.findTagAndMatchedSanitizer = () => [{ nd: { taint: {} }, matchedSanitizerTags: [] }]
        TaintOutputStrategy.isNewFinding = () => true

        const capturedFindings: any[] = []
        const checker = Object.create(PythonTaintAbstractChecker.prototype)
        checker.getCheckerId = () => 'taint_flow_python_input'
        checker.desc = 'desc'
        checker.buildTaintFinding = (
          _cid: any,
          _desc: any,
          _node: any,
          _nd: any,
          _fclos: any,
          _tag: any,
          ruleName: string
        ) => ({ ruleName })
        checker.resultManager = {
          newFinding(finding: any) {
            capturedFindings.push(finding)
          },
        }

        const callInfo = {
          callArgs: {
            args: [{ index: 0, value: { vtype: 'primitive' }, kind: 'positional' }],
          },
        }
        checker.findArgsAndAddNewFinding(
          memberCallNode('execute'),
          callInfo,
          { qid: 'db.cursor.execute' },
          { fregex: '.*\\.execute$', args: ['0'], attribute: 'PythonRegexSQLSink' },
          {}
        )
        assert.strictEqual(capturedFindings.length, 1)
        assert.strictEqual(capturedFindings[0].ruleName, '.*\\.execute$\nSINK Attribute: PythonRegexSQLSink')
        assert.ok(!capturedFindings[0].ruleName.includes('undefined'))
      } finally {
        SanitizerChecker.findTagAndMatchedSanitizer = origFindTag
        TaintOutputStrategy.isNewFinding = origIsNew
      }
    })
  })
})
