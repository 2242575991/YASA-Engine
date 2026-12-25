import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { afterEach, beforeEach, describe, it } from 'mocha'
import {
  ElNode,
  JavaElGuardProof,
  isStrictIdentifierRegex,
  javaMethod,
  javaName,
} from '../../src/checker/taint/java/java-el-guards'

const Checker = require('../../src/checker/taint/java/java-el-injection-checker')
const { JAVA_EL_CHECKER_ID, JAVA_EL_RULES } = Checker
const Config = require('../../src/config')
const Rules = require('../../src/checker/common/rules-basic-handler')
const ResultManager = require('../../src/engine/analyzer/common/result-manager')
const { PrimitiveValue } = require('../../src/engine/analyzer/common/value/primitive')
const SourceUtil = require('../../src/checker/taint/common-kit/source-util')
const { parseSingleFile } = require('../../src/engine/parser/java/java-ast-builder')

const SOURCE = path.resolve(__dirname, '../../report/java-el-unit/Demo.java')
const IMPORTS = `
import org.springframework.expression.ExpressionParser;
import org.springframework.expression.Expression;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.SimpleEvaluationContext;
import org.springframework.expression.spel.support.StandardEvaluationContext;
import org.apache.commons.jexl3.JexlBuilder;
import org.apache.commons.jexl3.JexlEngine;
import org.apache.commons.jexl3.JexlExpression;
import org.apache.commons.jexl3.JexlScript;
import org.apache.commons.jexl3.introspection.JexlSandbox;
import org.mvel2.MVEL;
import ognl.Ognl;
import jakarta.el.ExpressionFactory;
import jakarta.el.ValueExpression;
import jakarta.el.ELProcessor;
import java.util.Set;
import java.util.regex.Pattern;
`

function walk(node: ElNode, visit: (node: ElNode) => void): void {
  visit(node)
  for (const [key, value] of Object.entries(node)) {
    if (['parent', 'loc', '_meta'].includes(key)) continue
    for (const child of Array.isArray(value) ? value : [value]) {
      if (child && typeof child === 'object' && typeof child.type === 'string') walk(child, visit)
    }
  }
}

function parse(body: string, imports = IMPORTS): { method: ElNode; calls: ElNode[] } {
  const unit = parseSingleFile(
    `${imports}\nclass Demo { void run(String expr, String other, Object unknownCtx, ExpressionParser parser, ExpressionFactory factory, ELProcessor processor) {\n${body}\n} }`,
    { sourcefile: SOURCE, filePath: SOURCE }
  ) as ElNode
  let method: ElNode | undefined
  const calls: ElNode[] = []
  walk(unit, (node) => {
    for (const [key, value] of Object.entries(node)) {
      if (['parent', 'loc', '_meta'].includes(key)) continue
      for (const child of Array.isArray(value) ? value : [value]) {
        if (child && typeof child === 'object' && typeof child.type === 'string') child.parent = node
      }
    }
    if (node.type === 'FunctionDefinition') method = node
    if (node.type === 'CallExpression') calls.push(node)
  })
  assert.ok(method, 'Java fixture must parse to a method')
  return { method, calls }
}

function value(name: string): any {
  return new PrimitiveValue('', name, name, 'string')
}

/** Executes actual checker hooks and finding construction on parser-produced Java ASTs.
 * Library return values deliberately start clean: expression-origin propagation must work. */
function scan(
  body: string,
  options: { clean?: boolean; imports?: string; legacy?: boolean; taintReturns?: boolean; cloneReturns?: boolean } = {}
): any[] {
  const { method } = parse(body, options.imports)
  const checker = new Checker(new ResultManager())
  const scope = { vtype: 'fclos', qid: 'Demo.run', ast: { node: method } }
  const state = { callstack: [scope], callsites: [] }
  const variables = new Map<string, any>()
  for (const param of method.parameters ?? []) variables.set(javaName(param.id), value(javaName(param.id)))
  if (!options.clean) {
    SourceUtil.markTaintSource(variables.get('expr'), { path: method.parameters![0].id, kind: 'JAVA_INPUT' })
    SourceUtil.markTaintSource(variables.get('other'), { path: method.parameters![1].id, kind: 'JAVA_INPUT' })
  }

  const execute = (node: ElNode | undefined): any => {
    if (!node) return undefined
    if (node.type === 'Identifier') return variables.get(node.name ?? '') ?? value(node.name ?? '')
    if (node.type === 'Literal') return value(String(node.value))
    if (node.type === 'VariableDeclaration') {
      const result = execute(node.init)
      variables.set(javaName(node.id), result ?? value(javaName(node.id)))
      return result
    }
    if (node.type === 'AssignmentExpression') {
      const result = execute(node.right)
      variables.set(javaName(node.left), result)
      return result
    }
    if (node.type === 'CallExpression') {
      const receiver = execute(node.callee?.object)
      const args = (node.arguments ?? []).map(execute)
      const owner = new JavaElGuardProof(node, scope).owner(node.callee?.object)
      const fclos = {
        vtype: 'fclos',
        qid: owner ? `${owner}.${javaMethod(node)}` : `demo.Unknown.${javaMethod(node)}`,
        getThisObj: () => receiver,
      }
      const info: any = options.legacy
        ? { fclos, argvalues: args }
        : {
            fclos,
            callInfo: {
              callArgs: {
                receiver,
                args: args.map((argument, index) => ({
                  index,
                  value: argument,
                  node: node.arguments![index],
                  kind: 'positional',
                })),
              },
            },
          }
      checker.triggerAtFunctionCallBefore(undefined, scope, node, state, info)
      const result = value(`${javaMethod(node)}-result`)
      if (options.taintReturns) {
        for (const donor of [receiver, ...args]) {
          if (donor?.taint?.isTaintedRec) result.taint.mergeTracesFrom(donor.taint)
        }
      }
      checker.triggerAtFunctionCallAfter(undefined, scope, node, state, { ...info, ret: result })
      return options.cloneReturns ? require('../../src/util/clone-util').lodashCloneWithTag(result) : result
    }
    if (node.type === 'NewExpression') {
      for (const arg of node.arguments ?? []) execute(arg)
      return value(`new-${javaName(node.callee)}`)
    }
    if (node.type === 'IfStatement') {
      execute(node.test)
      execute(node.consequent)
      execute(node.alternative)
      return undefined
    }
    if (['WhileStatement', 'ForStatement', 'RangeStatement'].includes(node.type ?? '')) {
      execute(node.test)
      for (const statement of Array.isArray(node.body) ? node.body : node.body ? [node.body] : []) execute(statement)
      return undefined
    }
    if (node.type === 'ScopedStatement' || node.type === 'FunctionDefinition') {
      for (const statement of Array.isArray(node.body) ? node.body : node.body ? [node.body] : []) execute(statement)
      return undefined
    }
    if (node.type === 'BinaryExpression') {
      execute(node.left)
      execute(node.right)
      return variables.get('expr')
    }
    if (node.argument) execute(node.argument)
    return value('ordinary-value')
  }
  execute(method)
  return checker.resultManager.getFindings().taintflow ?? []
}

describe('Java EL injection checker', () => {
  let saved: Record<string, unknown>
  let preprocessReady: boolean
  beforeEach(() => {
    saved = { analyzer: Config.analyzer, language: Config.language, entryPointMode: Config.entryPointMode }
    preprocessReady = Rules.getPreprocessReady()
    Config.analyzer = 'JavaAnalyzer'
    Config.language = 'java'
    Config.entryPointMode = 'ONLY_CUSTOM'
    Rules.setPreprocessReady(true)
  })
  afterEach(() => {
    Object.assign(Config, saved)
    Rules.setPreprocessReady(preprocessReady)
  })

  const vulnerable: Array<[string, string]> = [
    ['SpEL default context', 'parser.parseExpression(expr).getValue();'],
    ['SpEL explicit standard context', 'parser.parseExpression(expr).getValue(new StandardEvaluationContext());'],
    ['SpEL unknown context', 'parser.parseExpression(expr).getValue(unknownCtx);'],
    ['SpEL setValue', 'parser.parseExpression(expr).setValue(new StandardEvaluationContext(), other);'],
    [
      'SpEL concrete parser and stored expression',
      'SpelExpressionParser p = new SpelExpressionParser(); Expression e = p.parseExpression(expr); e.getValue();',
    ],
    [
      'SpEL reassigned context',
      'Object ctx = SimpleEvaluationContext.forReadOnlyDataBinding().build(); ctx = new StandardEvaluationContext(); parser.parseExpression(expr).getValue(ctx);',
    ],
    [
      'SpEL conditional unsafe context',
      'Object ctx = SimpleEvaluationContext.forReadOnlyDataBinding().build(); if (other != null) ctx = new StandardEvaluationContext(); parser.parseExpression(expr).getValue(ctx);',
    ],
    [
      'SpEL no context despite safe local',
      'Object ctx = SimpleEvaluationContext.forReadOnlyDataBinding().build(); parser.parseExpression(expr).getValue();',
    ],
    ['OGNL getValue', 'Ognl.getValue(expr, unknownCtx);'],
    ['OGNL setValue', 'Ognl.setValue(expr, unknownCtx, other);'],
    ['OGNL parseExpression boundary', 'Ognl.parseExpression(expr);'],
    ['MVEL eval', 'MVEL.eval(expr);'],
    ['MVEL evalToBoolean', 'MVEL.evalToBoolean(expr);'],
    ['MVEL evalToString', 'MVEL.evalToString(expr);'],
    ['MVEL compiled expression', 'Object compiled = MVEL.compileExpression(expr); MVEL.executeExpression(compiled);'],
    [
      'JEXL unsandboxed expression',
      'JexlEngine engine = new JexlBuilder().create(); engine.createExpression(expr).evaluate(unknownCtx);',
    ],
    [
      'JEXL unsandboxed script',
      'JexlEngine engine = new JexlBuilder().create(); JexlScript script = engine.createScript(expr); script.execute(unknownCtx);',
    ],
    [
      'JEXL permissive sandbox',
      'JexlEngine engine = new JexlBuilder().sandbox(new JexlSandbox(true)).create(); engine.createExpression(expr).evaluate(unknownCtx);',
    ],
    [
      'JEXL unknown sandbox policy',
      'JexlEngine engine = new JexlBuilder().sandbox(new JexlSandbox(other != null)).create(); engine.createExpression(expr).evaluate(unknownCtx);',
    ],
    [
      'JEXL wrong engine sandbox',
      'JexlEngine safe = new JexlBuilder().sandbox(new JexlSandbox(false)).create(); JexlEngine engine = new JexlBuilder().create(); engine.createExpression(expr).evaluate(unknownCtx);',
    ],
    [
      'JEXL reassigned engine',
      'JexlEngine engine = new JexlBuilder().sandbox(new JexlSandbox(false)).create(); engine = new JexlBuilder().create(); engine.createExpression(expr).evaluate(unknownCtx);',
    ],
    [
      'Jakarta ValueExpression',
      'ValueExpression e = factory.createValueExpression(unknownCtx, expr, String.class); e.getValue(unknownCtx);',
    ],
    [
      'Javax ValueExpression',
      'javax.el.ExpressionFactory f = new javax.el.ExpressionFactory(); javax.el.ValueExpression e = f.createValueExpression(unknownCtx, expr, String.class); e.getValue(unknownCtx);',
    ],
    ['Jakarta ELProcessor', 'processor.eval(expr);'],
    ['Javax ELProcessor', 'javax.el.ELProcessor p = new javax.el.ELProcessor(); p.eval(expr);'],
    ['wrong variable guard', 'if (!other.matches("^[a-zA-Z0-9_]+$")) return; MVEL.eval(expr);'],
    ['guard after evaluation', 'MVEL.eval(expr); if (!expr.matches("^[a-zA-Z0-9_]+$")) return;'],
    [
      'guard after parsing',
      'Expression e = parser.parseExpression(expr); if (!expr.matches("^[a-zA-Z0-9_]+$")) return; e.getValue();',
    ],
    ['nonterminating guard', 'if (!expr.matches("^[a-zA-Z0-9_]+$")) System.out.println(expr); MVEL.eval(expr);'],
    ['ignored regex result', 'expr.matches("^[a-zA-Z0-9_]+$"); MVEL.eval(expr);'],
    ['unanchored regex', 'if (!expr.matches("[a-zA-Z0-9_]+")) return; MVEL.eval(expr);'],
    ['permissive regex', 'if (!expr.matches("^.*$")) return; MVEL.eval(expr);'],
    ['regex alternation', 'if (!expr.matches("^[a-zA-Z0-9_]+$|.*")) return; MVEL.eval(expr);'],
    ['guarded input reassigned', 'if (!expr.matches("^[a-zA-Z0-9_]+$")) return; expr = other; MVEL.eval(expr);'],
    ['allowlist containing input', 'if (!Set.of(expr, "name").contains(expr)) return; MVEL.eval(expr);'],
    ['allowlist wrong variable', 'if (!Set.of("name", "age").contains(other)) return; MVEL.eval(expr);'],
    [
      'allowlist replaced with unknown',
      'Set allowed = Set.of("name", "age"); allowed = unknownCtx; if (!allowed.contains(expr)) return; MVEL.eval(expr);',
    ],
    [
      'variable binding followed by tainted expression',
      'StandardEvaluationContext ctx = new StandardEvaluationContext(); ctx.setVariable("data", expr); parser.parseExpression(expr).getValue(ctx);',
    ],
    [
      'guard in optional branch',
      'if (other != null) { if (!expr.matches("^[a-zA-Z0-9_]+$")) return; } MVEL.eval(expr);',
    ],
    ['guard in loop', 'while (other != null) { if (!expr.matches("^[a-zA-Z0-9_]+$")) return; } MVEL.eval(expr);'],
    [
      'caught rejecting exception',
      'try { if (!expr.matches("^[a-zA-Z0-9_]+$")) throw new IllegalArgumentException(); } catch (Exception e) {} MVEL.eval(expr);',
    ],
    [
      'one returning path in rejecting branch',
      'if (!expr.matches("^[a-zA-Z0-9_]+$")) { if (other != null) return; } MVEL.eval(expr);',
    ],
    [
      'compound check with input reassignment',
      'if (expr.matches("^[a-zA-Z0-9_]+$") && (expr = other) != null) MVEL.eval(expr);',
    ],
    [
      'loop-carried input reassignment',
      'if (!expr.matches("^[a-zA-Z0-9_]+$")) return; while (other != null) { MVEL.eval(expr); expr = other; }',
    ],
    [
      'permissive sandbox replaces restrictive sandbox',
      'JexlEngine engine = new JexlBuilder().sandbox(new JexlSandbox(false)).sandbox(new JexlSandbox(true)).create(); engine.createExpression(expr).evaluate(unknownCtx);',
    ],
    [
      'unproven SimpleEvaluationContext helper',
      'Object ctx = makeSimpleEvaluationContext(); parser.parseExpression(expr).getValue(ctx);',
    ],
  ]
  for (const [name, source] of vulnerable) {
    it(`reports ${name}`, () => {
      const findings = scan(source)
      assert.ok(findings.length > 0, `${name} must report`)
      assert.strictEqual(findings[0].type, JAVA_EL_CHECKER_ID)
      assert.ok(findings[0].ruleName.includes('CWE-917'))
    })
  }

  const safe: Array<[string, string]> = [
    [
      'SpEL read-only data binding',
      'Object ctx = SimpleEvaluationContext.forReadOnlyDataBinding().build(); parser.parseExpression(expr).getValue(ctx);',
    ],
    [
      'SpEL read-write data binding',
      'Object ctx = SimpleEvaluationContext.forReadWriteDataBinding().build(); parser.parseExpression(expr).setValue(ctx, other);',
    ],
    ['SpEL explicit simple constructor', 'parser.parseExpression(expr).getValue(new SimpleEvaluationContext());'],
    [
      'SpEL context alias',
      'Object ctx = SimpleEvaluationContext.forReadOnlyDataBinding().build(); Object alias = ctx; parser.parseExpression(expr).getValue(alias);',
    ],
    [
      'SpEL inline simple context',
      'parser.parseExpression(expr).getValue(SimpleEvaluationContext.forReadOnlyDataBinding().build());',
    ],
    [
      'JEXL allowlist-only engine',
      'JexlEngine engine = new JexlBuilder().sandbox(new JexlSandbox(false)).create(); engine.createExpression(expr).evaluate(unknownCtx);',
    ],
    [
      'JEXL allowlist-only script',
      'JexlEngine engine = new JexlBuilder().sandbox(new JexlSandbox(false)).create(); engine.createScript(expr).execute(unknownCtx);',
    ],
    [
      'JEXL safe engine alias',
      'JexlEngine engine = new JexlBuilder().sandbox(new JexlSandbox(false)).create(); JexlEngine alias = engine; alias.createExpression(expr).evaluate(unknownCtx);',
    ],
    ['terminating String.matches guard', 'if (!expr.matches("^[a-zA-Z0-9_]+$")) return; MVEL.eval(expr);'],
    [
      'terminating Pattern.matches guard',
      'if (!Pattern.matches("^[a-zA-Z0-9_.]+$", expr)) throw new IllegalArgumentException(); MVEL.eval(expr);',
    ],
    ['constant set guard', 'if (!Set.of("name", "age").contains(expr)) return; Ognl.getValue(expr, unknownCtx);'],
    [
      'named constant set guard',
      'Set allowed = Set.of("name", "age"); if (!allowed.contains(expr)) return; processor.eval(expr);',
    ],
    ['positive guarded branch', 'if (expr.matches("^[a-zA-Z0-9_]+$")) { MVEL.eval(expr); }'],
    [
      'guarded else branch',
      'if (!expr.matches("^[a-zA-Z0-9_]+$")) { System.out.println(other); } else { MVEL.eval(expr); }',
    ],
    ['validated SpEL parse', 'if (!expr.matches("^[a-zA-Z0-9_]+$")) return; parser.parseExpression(expr).getValue();'],
    [
      'validated JEXL parse',
      'if (!expr.matches("^[a-zA-Z0-9_]+$")) return; JexlEngine engine = new JexlBuilder().create(); engine.createExpression(expr).evaluate(unknownCtx);',
    ],
    [
      'validated MVEL compilation',
      'if (!expr.matches("^[a-zA-Z0-9_]+$")) return; Object c = MVEL.compileExpression(expr); MVEL.executeExpression(c);',
    ],
    [
      'constant expression with tainted bindings',
      'StandardEvaluationContext ctx = new StandardEvaluationContext(); ctx.setVariable("data", expr); parser.parseExpression("name").getValue(ctx);',
    ],
    [
      'constant expression with tainted setValue value',
      'parser.parseExpression("name").setValue(new StandardEvaluationContext(), expr);',
    ],
    ['SpEL parsing without evaluation', 'parser.parseExpression(expr);'],
    ['JEXL parsing without evaluation', 'JexlEngine engine = new JexlBuilder().create(); engine.createScript(expr);'],
    ['MVEL compilation without evaluation', 'MVEL.compileExpression(expr);'],
    [
      'validated value snapshot survives later input reassignment',
      'if (!expr.matches("^[a-zA-Z0-9_]+$")) return; Expression e = parser.parseExpression(expr); expr = other; e.getValue();',
    ],
    ['ordinary same-name method', 'unknownCtx.eval(expr);'],
    ['ordinary same-name parser', 'Object p = unknownCtx; p.parseExpression(expr).getValue();'],
  ]
  for (const [name, source] of safe) {
    it(`suppresses ${name}`, () => assert.strictEqual(scan(source).length, 0, name))
  }

  it('does not report an untainted expression', () =>
    assert.strictEqual(scan('MVEL.eval(expr);', { clean: true }).length, 0))
  it('supports legacy call payloads', () => assert.ok(scan('MVEL.eval(expr);', { legacy: true }).length > 0))
  it('invalidates a restrictive builder when an alias changes its sandbox', () => {
    assert.ok(
      scan(
        'JexlBuilder builder = new JexlBuilder().sandbox(new JexlSandbox(false)); JexlBuilder alias = builder; alias.sandbox(new JexlSandbox(true)); JexlEngine engine = builder.create(); engine.createExpression(expr).evaluate(unknownCtx);'
      ).length > 0
    )
  })
  it('proves a String.matches guard on a locally declared input string', () => {
    const { calls } = parse(
      'String input = requestInput(); if (!input.matches("^[a-zA-Z0-9_]+$")) return; MVEL.eval(input);'
    )
    const sink = calls.find((node) => javaMethod(node) === 'eval')!
    assert.strictEqual(new JavaElGuardProof(sink).isValidated(sink.arguments?.[0]), true)
  })
  it('does not use context type names mentioned in comments', () =>
    assert.ok(scan('/* SimpleEvaluationContext */ parser.parseExpression(expr).getValue(unknownCtx);').length > 0))
  it('preserves SOURCE and SINK trace boundaries', () => {
    const finding = scan('Object c = MVEL.compileExpression(expr); MVEL.executeExpression(c);')[0]
    assert.ok(finding.trace.some((step: any) => step.tag === 'SOURCE: '))
    assert.ok(finding.trace.some((step: any) => step.tag === 'SINK: '))
  })
  it('does not clear the original taint after a safe use', () => {
    assert.strictEqual(
      scan('parser.parseExpression(expr).getValue(new SimpleEvaluationContext()); MVEL.eval(expr);').length,
      1
    )
  })
  it('preserves compiled origins through symbolic value cloning', () => {
    assert.ok(
      scan('Object compiled = MVEL.compileExpression(expr); MVEL.executeExpression(compiled);', { cloneReturns: true })
        .length > 0
    )
  })
  it('preserves a sandbox proof through symbolic value cloning', () => {
    assert.strictEqual(
      scan(
        'JexlEngine engine = new JexlBuilder().sandbox(new JexlSandbox(false)).create(); engine.createExpression(expr).evaluate(unknownCtx);',
        { cloneReturns: true }
      ).length,
      0
    )
  })
  it('treats the two-argument ValueExpression overload as literal data', () => {
    assert.strictEqual(
      scan('ValueExpression e = factory.createValueExpression(expr, String.class); e.getValue(unknownCtx);', {
        taintReturns: true,
      }).length,
      0
    )
  })
  it('does not cap the number of independent EL findings', () => {
    assert.strictEqual(scan(Array.from({ length: 36 }, () => 'MVEL.eval(expr);').join('\n')).length, 36)
  })

  for (const regex of ['^[a-zA-Z0-9_.]+$', '^[A-Za-z0-9_]+$']) {
    it(`accepts strict identifier regex ${regex}`, () => assert.strictEqual(isStrictIdentifierRegex(regex), true))
  }
  for (const regex of ['^.*$', '[a-z]+', '^[^a-z]+$', '^[a-z()]+$', '^[a-z]+$|.*', '^[-z]+$', '^[]+$', '^[a-z\\s]+$']) {
    it(`rejects unsafe identifier regex ${regex}`, () => assert.strictEqual(isStrictIdentifierRegex(regex), false))
  }

  it('registers the checker at the required zero-conflict anchor', () => {
    const configs = JSON.parse(
      fs.readFileSync(path.resolve(__dirname, '../../resource/checker/checker-config.json'), 'utf8')
    )
    const index = configs.findIndex((entry: any) => entry.checkerId === JAVA_EL_CHECKER_ID)
    assert.strictEqual(configs[index - 1].checkerId, 'taint_flow_python_django_input')
  })
  it('registers only the explicit EL pack at the required anchor', () => {
    const packs = JSON.parse(
      fs.readFileSync(path.resolve(__dirname, '../../resource/checker/checker-pack-config.json'), 'utf8')
    )
    const index = packs.findIndex((entry: any) => entry.checkerPackId === 'taint-flow-java-el-injection')
    assert.strictEqual(packs[index - 1].checkerPackId, 'taint-flow-nodejs-cli')
    assert.ok(packs[index].checkerIds.includes(JAVA_EL_CHECKER_ID))
    assert.ok(
      packs
        .filter((entry: any) => entry.checkerPackId !== 'taint-flow-java-el-injection')
        .every((entry: any) => !entry.checkerIds.includes(JAVA_EL_CHECKER_ID))
    )
  })
  it('keeps the example rules identical to built-in fallback coverage', () => {
    const example = JSON.parse(
      fs.readFileSync(
        path.resolve(__dirname, '../../resource/example-rule-config/rule_config_java_el_injection.json'),
        'utf8'
      )
    )[0]
    const actual = [...example.sinks.FuncCallTaintSink, ...example.sinks.ObjectTaintFuncCallSink]
    const key = (rule: any) => `${rule.calleeType}.${rule.fsig}`
    assert.deepStrictEqual(
      actual.sort((a, b) => key(a).localeCompare(key(b))),
      [...JAVA_EL_RULES].sort((a, b) => key(a).localeCompare(key(b)))
    )
  })

  it('runs the opt-in pack through the full Java scanner and SARIF writer', async function () {
    this.timeout(30000)
    const { execute } = require('../../src/interface/starter')
    const reportRoot = path.resolve(__dirname, '../../report')
    fs.mkdirSync(reportRoot, { recursive: true })
    const root = fs.mkdtempSync(path.join(reportRoot, 'java-el-scanner-'))
    const sourceDir = path.join(root, 'source')
    const outputDir = path.join(root, 'output')
    fs.mkdirSync(sourceDir)
    const source = `${IMPORTS}
public class Demo {
  public static void main(String[] args) {
    String expr = args[0];
    MVEL.eval(expr); // report: direct MVEL
    Object compiled = MVEL.compileExpression(expr);
    MVEL.executeExpression(compiled); // report: compiled MVEL
    ExpressionParser parser = new SpelExpressionParser();
    parser.parseExpression(expr).getValue(); // report: default SpEL
    parser.parseExpression(expr).getValue(SimpleEvaluationContext.forReadOnlyDataBinding().build()); // safe: simple SpEL
    JexlEngine unsafeEngine = new JexlBuilder().create();
    unsafeEngine.createExpression(expr).evaluate(null); // report: JEXL
    JexlEngine safeEngine = new JexlBuilder().sandbox(new JexlSandbox(false)).create();
    safeEngine.createExpression(expr).evaluate(null); // safe: sandboxed JEXL
    Ognl.getValue(expr, null); // report: OGNL
    ELProcessor processor = new ELProcessor();
    processor.eval(expr); // report: Jakarta EL
    if (!Pattern.matches("^[a-zA-Z0-9_.]+$", expr)) return;
    MVEL.eval(expr); // safe: identifier guard
    parser.parseExpression(expr).getValue(); // safe: validated SpEL
  }
}`
    fs.writeFileSync(path.join(sourceDir, 'Demo.java'), source)
    // execute mutates process-wide configuration; restore it even when a scanner assertion fails.
    const previousConfig = { ...Config }
    try {
      Config.ruleConfigFile = undefined
      Config.checkerIds = []
      Config.checkerPackIds = []
      await execute(
        null,
        [
          sourceDir,
          '--analyzer',
          'JavaAnalyzer',
          '--checkerPackIds',
          'taint-flow-java-el-injection',
          '--entrypointMode',
          'BOTH',
          '--report',
          outputDir,
        ],
        () => {}
      )
      const sarif = JSON.parse(fs.readFileSync(path.join(outputDir, 'report.sarif'), 'utf8'))
      const findings = sarif.runs.flatMap((run: any) => run.results ?? [])
      const actualLines = new Set(
        findings.map((finding: any) => finding.locations[0].physicalLocation.region.startLine)
      )
      const expectedLines = source
        .split('\n')
        .flatMap((line, index) => (line.includes('// report:') ? [index + 1] : []))
      assert.deepStrictEqual(
        [...actualLines].sort((a: any, b: any) => a - b),
        expectedLines
      )
      assert.ok(findings.every((finding: any) => finding.message.text.includes('CWE-917')))
    } finally {
      for (const key of Object.keys(Config)) if (!(key in previousConfig)) delete Config[key]
      Object.assign(Config, previousConfig)
      fs.rmSync(root, { recursive: true, force: true })
    }
  })
})
