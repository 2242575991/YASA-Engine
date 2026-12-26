import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { execFileSync } from 'child_process'
import { describe, it } from 'mocha'
import {
  analyzeJavaDeserGuards,
  isRejectingJavaFilter,
  javaDeserName,
  javaDeserRuleConfig,
  type DeserNode,
} from '../../src/checker/taint/java/java-deser-guards'

const { parseSingleFile } = require('../../src/engine/parser/java/java-ast-builder')
const JavaDeserGuardChecker = require('../../src/checker/taint/java/java-deser-guard-checker')
const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler')
const { PrimitiveValue } = require('../../src/engine/analyzer/common/value/primitive')
const { ObjectValue } = require('../../src/engine/analyzer/common/value/object')
const IntroduceTaint = require('../../src/checker/taint/common-kit/source-util')

const FILE = path.join(__dirname, 'DeserGuardFixture.java')
const OIS = 'ObjectInputStream ois = new ObjectInputStream(in);'
const FILTER = 'ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.example.dto.*;!*"));'
const XS = 'XStream xs = new XStream();'
const DENY = 'xs.addPermission(NoTypePermission.NONE);'
const ALLOW = 'xs.allowTypes(new Class[]{Dto.class});'
const IMPORTS = `import java.io.*; import java.util.*; import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor; import org.yaml.snakeyaml.constructor.Constructor;
import com.thoughtworks.xstream.XStream; import com.thoughtworks.xstream.security.*;
import com.alibaba.fastjson.JSON; import com.alibaba.fastjson.parser.ParserConfig;
import com.alibaba.fastjson.parser.Feature; import com.caucho.hessian.io.*;
import com.esotericsoftware.kryo.Kryo;`

function walk(node: DeserNode, visitor: (node: DeserNode) => void): void {
  visitor(node)
  for (const [key, value] of Object.entries(node)) {
    if (['parent', '_meta', 'loc'].includes(key)) continue
    for (const child of Array.isArray(value) ? value : [value]) {
      if (child && typeof child === 'object' && typeof child.type === 'string') {
        child.parent = node
        walk(child, visitor)
      }
    }
  }
}

function fixture(body: string, extra = ''): { root: DeserNode; fn: DeserNode; calls: DeserNode[] } {
  const root = parseSingleFile(
    `${IMPORTS} ${extra} class Demo { void test(InputStream in, String text, boolean flag) { ${body} } }`,
    { sourcefile: FILE }
  )
  let fn: DeserNode | undefined
  walk(root, (node) => {
    if (node.type === 'FunctionDefinition' && javaDeserName(node.id) === 'test') fn = node
  })
  assert.ok(fn, 'Java parser must return the fixture function')
  const calls: DeserNode[] = []
  walk(fn!, (node) => {
    if (node.type === 'CallExpression') calls.push(node)
  })
  return { root, fn: fn!, calls }
}

function inspect(body: string, method: string, extra = '') {
  const parsed = fixture(body, extra)
  const call = parsed.calls.filter((node) => javaDeserName(node.callee?.property) === method).pop()
  assert.ok(call, `fixture must contain ${method}`)
  const decision = analyzeJavaDeserGuards(parsed.fn, parsed.root).get(call!)
  assert.ok(decision, `analysis must visit ${method}`)
  return { ...parsed, call: call!, decision: decision! }
}

describe('Java deserialization rejecting filter syntax', () => {
  const cases: Array<[string, boolean]> = [
    ['com.example.dto.*;!*', true],
    ['com.example.Dto;!*', true],
    ['maxdepth=10;maxrefs=100;com.example.dto.**;!*', true],
    [' com.example.dto.* ; !* ; ', true],
    ['!*', true],
    ['*', false],
    ['com.example.dto.*', false],
    ['*;!*', false],
    ['**;!*', false],
    ['*/*;!*', false],
    ['!*;com.example.Dto', false],
    ['', false],
  ]
  for (const [pattern, expected] of cases)
    it(`treats ${JSON.stringify(pattern)} as ${expected ? 'rejecting' : 'unproven'}`, () =>
      assert.strictEqual(isRejectingJavaFilter(pattern), expected))
})

describe('ObjectInputStream guard ordering and identity', () => {
  const cases: Array<[string, string, boolean]> = [
    ['plain stream', `${OIS} ois.readObject();`, false],
    ['inline allocation', 'new ObjectInputStream(in).readObject();', false],
    ['filter before read', `${OIS} ${FILTER} ois.readObject();`, true],
    ['filter after read', `${OIS} ois.readObject(); ${FILTER}`, false],
    [
      'filter on another stream',
      `${OIS} ObjectInputStream other = new ObjectInputStream(in); other.setObjectInputFilter(ObjectInputFilter.Config.createFilter("Dto;!*")); ois.readObject();`,
      false,
    ],
    ['reassignment after hardening', `${OIS} ${FILTER} ois = new ObjectInputStream(in); ois.readObject();`, false],
    [
      'restrictive filter through local variable',
      `${OIS} ObjectInputFilter filter = ObjectInputFilter.Config.createFilter("Dto;!*"); ois.setObjectInputFilter(filter); ois.readObject();`,
      true,
    ],
    [
      'filter pattern through local constant',
      `${OIS} String pattern = "Dto;!*"; ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter(pattern)); ois.readObject();`,
      true,
    ],
    [
      'permissive filter',
      `${OIS} ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("*")); ois.readObject();`,
      false,
    ],
    [
      'universal allow before reject',
      `${OIS} ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("*;!*")); ois.readObject();`,
      false,
    ],
    ['null filter resets proof', `${OIS} ${FILTER} ois.setObjectInputFilter(null); ois.readObject();`, false],
    [
      'changing a pattern cannot harden an already created permissive filter',
      `${OIS} String pattern = "*"; ObjectInputFilter filter = ObjectInputFilter.Config.createFilter(pattern); pattern = "Dto;!*"; ois.setObjectInputFilter(filter); ois.readObject();`,
      false,
    ],
    [
      'changing a pattern cannot weaken an already created rejecting filter',
      `${OIS} String pattern = "Dto;!*"; ObjectInputFilter filter = ObjectInputFilter.Config.createFilter(pattern); pattern = "*"; ois.setObjectInputFilter(filter); ois.readObject();`,
      true,
    ],
    ['alias of hardened object', `${OIS} ${FILTER} ObjectInputStream alias = ois; alias.readObject();`, true],
    [
      'alias hardens original object',
      `${OIS} ObjectInputStream alias = ois; alias.setObjectInputFilter(ObjectInputFilter.Config.createFilter("Dto;!*")); ois.readObject();`,
      true,
    ],
    [
      'alias survives original reassignment',
      `${OIS} ${FILTER} ObjectInputStream alias = ois; ois = new ObjectInputStream(in); alias.readObject();`,
      true,
    ],
    ['one conditional guard does not dominate', `${OIS} if (flag) { ${FILTER} } ois.readObject();`, false],
    [
      'both branches harden the same object',
      `${OIS} if (flag) { ${FILTER} } else { ${FILTER} } ois.readObject();`,
      true,
    ],
    [
      'conditional reassignment invalidates proof',
      `${OIS} ${FILTER} if (flag) ois = new ObjectInputStream(in); ois.readObject();`,
      false,
    ],
    ['guard within same branch', `${OIS} if (flag) { ${FILTER} ois.readObject(); }`, true],
    ['loop guard may never run', `${OIS} while (flag) { ${FILTER} } ois.readObject();`, false],
    [
      'shadowed stream does not harden outer variable',
      `${OIS} { ObjectInputStream ois = new ObjectInputStream(in); ${FILTER} } ois.readObject();`,
      false,
    ],
    ['unknown helper invalidates hardening', `${OIS} ${FILTER} configure(ois); ois.readObject();`, false],
    [
      'reject-all lambda',
      `${OIS} ois.setObjectInputFilter(info -> ObjectInputFilter.Status.REJECTED); ois.readObject();`,
      true,
    ],
    [
      'explicit class allowlist lambda',
      `${OIS} ois.setObjectInputFilter(info -> info.serialClass() == Dto.class ? ObjectInputFilter.Status.ALLOWED : ObjectInputFilter.Status.REJECTED); ois.readObject();`,
      true,
    ],
    [
      'unconditional allow lambda',
      `${OIS} ois.setObjectInputFilter(info -> ObjectInputFilter.Status.ALLOWED); ois.readObject();`,
      false,
    ],
    [
      'irrelevant REJECTED token is insufficient',
      `${OIS} ois.setObjectInputFilter(info -> flag ? ObjectInputFilter.Status.ALLOWED : ObjectInputFilter.Status.REJECTED); ois.readObject();`,
      false,
    ],
    [
      'rejecting filter cannot suppress XMLDecoder',
      `XMLDecoder decoder = new XMLDecoder(in); ${OIS} ${FILTER} decoder.readObject();`,
      false,
    ],
  ]
  for (const [name, body, guarded] of cases)
    it(name, () => assert.strictEqual(inspect(body, 'readObject').decision.guarded, guarded))
  it('applies rejecting filters to readUnshared', () =>
    assert.strictEqual(inspect(`${OIS} ${FILTER} ois.readUnshared();`, 'readUnshared').decision.guarded, true))
  it('reports unfiltered readUnshared', () =>
    assert.strictEqual(inspect(`${OIS} ois.readUnshared();`, 'readUnshared').decision.guarded, false))
  it('does not trust an imported filter factory from an unrelated package', () =>
    assert.strictEqual(
      inspect(`${OIS} ${FILTER} ois.readObject();`, 'readObject', 'import app.ObjectInputFilter;').decision.guarded,
      false
    ))
})

describe('ObjectInputStream resolveClass allowlists', () => {
  const safe = `class RestrictedStream extends ObjectInputStream {
    RestrictedStream(InputStream in) { super(in); }
    protected Class<?> resolveClass(ObjectStreamClass desc) throws Exception {
      if (!Set.of("com.example.Dto").contains(desc.getName())) throw new InvalidClassException("denied");
      return super.resolveClass(desc);
    }
  }`
  it('suppresses a proven allowlisting subclass', () =>
    assert.strictEqual(
      inspect('RestrictedStream ois = new RestrictedStream(in); ois.readObject();', 'readObject', safe).decision
        .guarded,
      true
    ))
  it('retains native sink classification for subclasses', () =>
    assert.strictEqual(
      inspect('RestrictedStream ois = new RestrictedStream(in); ois.readObject();', 'readObject', safe).decision
        .receiverType,
      'ObjectInputStream'
    ))
  it('rejects an override that only delegates', () => {
    const unsafe =
      'class RestrictedStream extends ObjectInputStream { protected Class<?> resolveClass(ObjectStreamClass desc) throws Exception { return super.resolveClass(desc); } }'
    assert.strictEqual(
      inspect('RestrictedStream ois = new RestrictedStream(in); ois.readObject();', 'readObject', unsafe).decision
        .guarded,
      false
    )
  })
  it('does not treat a blacklist as an allowlist', () => {
    const blacklist = safe.replace('if (!Set.of', 'if (Set.of')
    assert.strictEqual(
      inspect('RestrictedStream ois = new RestrictedStream(in); ois.readObject();', 'readObject', blacklist).decision
        .guarded,
      false
    )
  })
  it('does not accept a check with no rejecting branch', () => {
    const ineffective = safe.replace('throw new InvalidClassException("denied")', 'System.out.println("denied")')
    assert.strictEqual(
      inspect('RestrictedStream ois = new RestrictedStream(in); ois.readObject();', 'readObject', ineffective).decision
        .guarded,
      false
    )
  })
  it('does not accept an overload as the serialization override', () => {
    const overload = safe.replace('ObjectStreamClass desc', 'CustomDescriptor desc')
    assert.strictEqual(
      inspect('RestrictedStream ois = new RestrictedStream(in); ois.readObject();', 'readObject', overload).decision
        .guarded,
      false
    )
  })
  it('supports an immutable allowlist field in its declaring class', () => {
    const field = safe
      .replace(
        'RestrictedStream(InputStream',
        'private static final Set<String> ALLOWED = Set.of("com.example.Dto"); RestrictedStream(InputStream'
      )
      .replace('Set.of("com.example.Dto").contains', 'ALLOWED.contains')
    assert.strictEqual(
      inspect('RestrictedStream ois = new RestrictedStream(in); ois.readObject();', 'readObject', field).decision
        .guarded,
      true
    )
  })
  it('does not borrow a same-named allowlist field from another class', () => {
    const field =
      safe.replace('Set.of("com.example.Dto").contains', 'ALLOWED.contains') +
      ' class Other { static final Set<String> ALLOWED = Set.of("com.example.Dto"); }'
    assert.strictEqual(
      inspect('RestrictedStream ois = new RestrictedStream(in); ois.readObject();', 'readObject', field).decision
        .guarded,
      false
    )
  })
  it('supports a restrictive anonymous override', () => {
    const body = `ObjectInputStream ois = new ObjectInputStream(in) {
      protected Class<?> resolveClass(ObjectStreamClass desc) throws Exception {
        if (!Set.of("com.example.Dto").contains(desc.getName())) throw new InvalidClassException("denied");
        return super.resolveClass(desc);
      }
    }; ois.readObject();`
    assert.strictEqual(inspect(body, 'readObject').decision.guarded, true)
  })
})

describe('SnakeYAML constructor proofs', () => {
  for (const method of ['load', 'loadAll', 'loadAs']) {
    const args = method === 'loadAs' ? 'text, Dto.class' : 'text'
    it(`suppresses SafeConstructor ${method}`, () =>
      assert.strictEqual(
        inspect(`Yaml yaml = new Yaml(new SafeConstructor(new LoaderOptions())); yaml.${method}(${args});`, method)
          .decision.guarded,
        true
      ))
    it(`keeps default ${method}`, () =>
      assert.strictEqual(inspect(`Yaml yaml = new Yaml(); yaml.${method}(${args});`, method).decision.guarded, false))
    it(`keeps unsafe Constructor ${method}`, () =>
      assert.strictEqual(
        inspect(`Yaml yaml = new Yaml(new Constructor(Dto.class)); yaml.${method}(${args});`, method).decision.guarded,
        false
      ))
  }
  it('supports an inline safe Yaml allocation', () =>
    assert.strictEqual(inspect('new Yaml(new SafeConstructor()).load(text);', 'load').decision.guarded, true))
  it('invalidates safety on parser reassignment', () =>
    assert.strictEqual(
      inspect('Yaml yaml = new Yaml(new SafeConstructor()); yaml = new Yaml(); yaml.load(text);', 'load').decision
        .guarded,
      false
    ))
  it('does not trust a class name containing SafeConstructor', () =>
    assert.strictEqual(
      inspect('Yaml yaml = new Yaml(new UnsafeSafeConstructor()); yaml.load(text);', 'load').decision.guarded,
      false
    ))
  it('does not trust an unrelated qualified SafeConstructor', () =>
    assert.strictEqual(
      inspect('Yaml yaml = new Yaml(new app.SafeConstructor()); yaml.load(text);', 'load').decision.guarded,
      false
    ))
  it('does not carry constructor safety from the first loop iteration', () =>
    assert.strictEqual(
      inspect(
        'Yaml yaml = new Yaml(new SafeConstructor()); while (flag) { yaml.load(text); yaml = new Yaml(); }',
        'load'
      ).decision.guarded,
      false
    ))
  it('does not carry constructor safety across switch branches', () =>
    assert.strictEqual(
      inspect(
        'Yaml yaml = new Yaml(new SafeConstructor()); switch (text) { case "a": yaml = new Yaml(); break; default: yaml = new Yaml(new SafeConstructor()); } yaml.load(text);',
        'load'
      ).decision.guarded,
      false
    ))
  it('does not carry constructor safety into an exception handler', () =>
    assert.strictEqual(
      inspect(
        'Yaml yaml = new Yaml(new SafeConstructor()); try { yaml = new Yaml(); configure(); } catch (Exception e) { yaml.load(text); }',
        'load'
      ).decision.guarded,
      false
    ))
})

describe('XStream deny-all plus explicit allowlist', () => {
  const cases: Array<[string, string, boolean]> = [
    ['default permissions', `${XS} xs.fromXML(text);`, false],
    ['deny and class allowlist', `${XS} ${DENY} ${ALLOW} xs.fromXML(text);`, true],
    ['setupDefaultSecurity and allowlist', `${XS} XStream.setupDefaultSecurity(xs); ${ALLOW} xs.fromXML(text);`, true],
    [
      'restrictive wildcard allowlist',
      `${XS} ${DENY} xs.allowTypesByWildcard(new String[]{"com.example.dto.**"}); xs.fromXML(text);`,
      true,
    ],
    ['deny without allowlist', `${XS} ${DENY} xs.fromXML(text);`, false],
    ['allowlist without deny', `${XS} ${ALLOW} xs.fromXML(text);`, false],
    ['late security setup', `${XS} xs.fromXML(text); ${DENY} ${ALLOW}`, false],
    [
      'permission on another instance',
      `${XS} XStream other = new XStream(); other.addPermission(NoTypePermission.NONE); ${ALLOW} xs.fromXML(text);`,
      false,
    ],
    [
      'allowlist on another instance',
      `${XS} ${DENY} XStream other = new XStream(); other.allowTypes(new Class[]{Dto.class}); xs.fromXML(text);`,
      false,
    ],
    ['ANY permission', `${XS} xs.addPermission(AnyTypePermission.ANY); ${ALLOW} xs.fromXML(text);`, false],
    ['ANY after hardening', `${XS} ${DENY} ${ALLOW} xs.addPermission(AnyTypePermission.ANY); xs.fromXML(text);`, false],
    ['reassignment after hardening', `${XS} ${DENY} ${ALLOW} xs = new XStream(); xs.fromXML(text);`, false],
    ['conditional permission', `${XS} if (flag) { ${DENY} } ${ALLOW} xs.fromXML(text);`, false],
    [
      'universal wildcard permission',
      `${XS} ${DENY} xs.allowTypesByWildcard(new String[]{"**"}); xs.fromXML(text);`,
      false,
    ],
    ['Object class permission', `${XS} ${DENY} xs.allowTypes(new Class[]{Object.class}); xs.fromXML(text);`, false],
    [
      'allowTypeHierarchy broadens permissions',
      `${XS} ${DENY} ${ALLOW} xs.allowTypeHierarchy(Object.class); xs.fromXML(text);`,
      false,
    ],
    [
      'aliases share instance hardening',
      `${XS} XStream alias = xs; alias.addPermission(NoTypePermission.NONE); ${ALLOW} xs.fromXML(text);`,
      true,
    ],
    ['reset after allowlist clears it', `${XS} ${ALLOW} ${DENY} xs.fromXML(text);`, false],
    [
      'local explicit class array',
      `${XS} ${DENY} Class[] types = new Class[]{Dto.class}; xs.allowTypes(types); xs.fromXML(text);`,
      true,
    ],
    [
      'mutation invalidates local class array',
      `${XS} ${DENY} Class[] types = new Class[]{Dto.class}; int i = 0; types[i] = Object.class; xs.allowTypes(types); xs.fromXML(text);`,
      false,
    ],
    [
      'escaping class array is unproven',
      `${XS} ${DENY} Class[] types = new Class[]{Dto.class}; configure(types); xs.allowTypes(types); xs.fromXML(text);`,
      false,
    ],
  ]
  for (const [name, body, guarded] of cases)
    it(name, () => assert.strictEqual(inspect(body, 'fromXML').decision.guarded, guarded))
})

describe('Fastjson requires unsafe polymorphic parsing evidence', () => {
  it('recognizes autoType in a combined feature mask', () =>
    assert.strictEqual(
      inspect(
        'JSON.parseObject(text, Dto.class, Feature.SupportAutoType.mask | Feature.OrderedField.mask);',
        'parseObject'
      ).decision.unsafeFastjson,
      true
    ))
  it('treats unknown global autoType enablement as possibly enabled', () =>
    assert.strictEqual(
      inspect('ParserConfig.getGlobalInstance().setAutoTypeSupport(flag); JSON.parse(text);', 'parse').decision
        .unsafeFastjson,
      true
    ))
  const cases: Array<[string, string, string, boolean]> = [
    ['concrete DTO target', 'JSON.parseObject(text, Dto.class);', 'parseObject', false],
    ['plain parse without autoType evidence', 'JSON.parse(text);', 'parse', false],
    ['SupportAutoType argument', 'JSON.parseObject(text, Object.class, Feature.SupportAutoType);', 'parseObject', true],
    ['unsafe Object target', 'JSON.parseObject(text, Object.class);', 'parseObject', true],
    ['dynamic class target', 'JSON.parseObject(text, Class.forName(text));', 'parseObject', true],
    [
      'global autoType before parse',
      'ParserConfig.getGlobalInstance().setAutoTypeSupport(true); JSON.parse(text);',
      'parse',
      true,
    ],
    [
      'global autoType after parse',
      'JSON.parse(text); ParserConfig.getGlobalInstance().setAutoTypeSupport(true);',
      'parse',
      false,
    ],
    [
      'local enabled ParserConfig passed in',
      'ParserConfig cfg = new ParserConfig(); cfg.setAutoTypeSupport(true); JSON.parseObject(text, Dto.class, cfg);',
      'parseObject',
      true,
    ],
    [
      'different ParserConfig does not affect parse',
      'ParserConfig cfg = new ParserConfig(); cfg.setAutoTypeSupport(true); JSON.parseObject(text, Dto.class);',
      'parseObject',
      false,
    ],
    [
      'global autoType disabled before parse',
      'ParserConfig.getGlobalInstance().setAutoTypeSupport(true); ParserConfig.getGlobalInstance().setAutoTypeSupport(false); JSON.parse(text);',
      'parse',
      false,
    ],
    [
      'possible branch autoType remains unsafe',
      'if (flag) ParserConfig.getGlobalInstance().setAutoTypeSupport(true); JSON.parse(text);',
      'parse',
      true,
    ],
  ]
  for (const [name, body, method, unsafe] of cases)
    it(name, () => assert.strictEqual(inspect(body, method).decision.unsafeFastjson, unsafe))
})

describe('Opt-in rules and actual taint sink dispatch', () => {
  it('example configuration matches the built-in fallback', () => {
    const example = JSON.parse(
      fs.readFileSync(
        path.join(__dirname, '../../resource/example-rule-config/rule_config_java_deser_guard.json'),
        'utf8'
      )
    )
    assert.deepStrictEqual(example, [javaDeserRuleConfig()])
  })
  it('registers exactly after the required checker anchor', () => {
    const configs = JSON.parse(
      fs.readFileSync(path.join(__dirname, '../../resource/checker/checker-config.json'), 'utf8')
    )
    const index = configs.findIndex((entry: any) => entry.checkerId === 'get_ast_source_code')
    assert.strictEqual(configs[index + 1].checkerId, 'taint_flow_java_deser_guard')
  })
  it('registers a separate pack after the required pack anchor', () => {
    const packs = JSON.parse(
      fs.readFileSync(path.join(__dirname, '../../resource/checker/checker-pack-config.json'), 'utf8')
    )
    const index = packs.findIndex((entry: any) => entry.checkerPackId === 'callchain-python')
    assert.strictEqual(packs[index + 1].checkerPackId, 'taint-flow-java-deser-guard')
    for (const entry of packs.filter((entry: any) => entry.checkerPackId !== 'taint-flow-java-deser-guard'))
      assert.ok(!entry.checkerIds.includes('taint_flow_java_deser_guard'))
  })
  it('creates independent fallback rule objects', () => {
    const left = javaDeserRuleConfig()
    left.sinks.FuncCallTaintSink[0].args.push('1')
    assert.deepStrictEqual(javaDeserRuleConfig().sinks.FuncCallTaintSink[0].args, ['0'])
  })

  function dispatch(body: string, method: string, tainted = true): number {
    const parsed = inspect(body, method)
    const findings: unknown[] = []
    const checker = new JavaDeserGuardChecker({
      newFinding: (finding: unknown) => findings.push(finding),
      getFindings: () => ({}),
    })
    checker.buildTaintFinding = (checkerId: string, _desc: unknown, node: DeserNode) => ({
      checkerId,
      node,
      ruleName: method,
    })
    const receiver = new ObjectValue('', {
      sid: 'receiver',
      _meta: { type: { definiteType: { type: 'Identifier', name: parsed.decision.receiverType } } },
    })
    const argument = new PrimitiveValue('', 'text', 'text', 'string')
    const ready = BasicRuleHandler.getPreprocessReady()
    try {
      BasicRuleHandler.setPreprocessReady(true)
      if (tainted) {
        IntroduceTaint.markTaintSource(receiver, { path: parsed.fn.parameters[0], kind: 'JAVA_INPUT' })
        IntroduceTaint.markTaintSource(argument, { path: parsed.fn.parameters[1], kind: 'JAVA_INPUT' })
      }
      const fclos = {
        vtype: 'fclos',
        object: receiver,
        property: parsed.call.callee.property,
        rtype: receiver.rtype,
        sid: method,
        getThisObj: () => receiver,
      }
      const args = (parsed.call.arguments || []).map((node: DeserNode, index: number) => ({
        node,
        index,
        kind: 'positional',
        value: argument,
      }))
      checker.triggerAtFunctionCallBefore(
        { loadAllSink: () => [] },
        { ast: { node: parsed.fn, fdef: parsed.fn } },
        parsed.call,
        { callstack: [], callsites: [] },
        { fclos, callInfo: { callArgs: { receiver, args } } }
      )
    } finally {
      BasicRuleHandler.setPreprocessReady(ready)
    }
    return findings.length
  }
  const unsafeSinks: Array<[string, string]> = [
    [`${OIS} ois.readObject();`, 'readObject'],
    [`${OIS} ois.readUnshared();`, 'readUnshared'],
    ['XMLDecoder d = new XMLDecoder(in); d.readObject();', 'readObject'],
    ['HessianInput d = new HessianInput(in); d.readObject();', 'readObject'],
    ['Hessian2Input d = new Hessian2Input(in); d.readObject();', 'readObject'],
    ['Yaml y = new Yaml(); y.load(text);', 'load'],
    ['Yaml y = new Yaml(); y.loadAll(text);', 'loadAll'],
    ['Yaml y = new Yaml(); y.loadAs(text, Dto.class);', 'loadAs'],
    [`${XS} xs.fromXML(text);`, 'fromXML'],
    ['Kryo k = new Kryo(); k.readClassAndObject(in);', 'readClassAndObject'],
    ['Kryo k = new Kryo(); k.readObject(in, Dto.class);', 'readObject'],
    ['Kryo k = new Kryo(); k.readObjectOrNull(in, Dto.class);', 'readObjectOrNull'],
    ['JSON.parseObject(text, Object.class);', 'parseObject'],
    ['ParserConfig.getGlobalInstance().setAutoTypeSupport(true); JSON.parse(text);', 'parse'],
  ]
  for (const [body, method] of unsafeSinks) {
    it(`emits a taint finding for ${body}`, () => assert.strictEqual(dispatch(body, method), 1))
    it(`requires taint for ${body}`, () => assert.strictEqual(dispatch(body, method, false), 0))
  }
  for (const [body, method] of [
    [`${OIS} ${FILTER} ois.readObject();`, 'readObject'],
    ['Yaml y = new Yaml(new SafeConstructor()); y.load(text);', 'load'],
    [`${XS} ${DENY} ${ALLOW} xs.fromXML(text);`, 'fromXML'],
    ['JSON.parseObject(text, Dto.class);', 'parseObject'],
  ])
    it(`suppresses only proven-safe tainted use: ${body}`, () => assert.strictEqual(dispatch(body, method), 0))
})

describe('Java deserialization CLI and SARIF integration', () => {
  it('uses fallback sinks, reports unsafe input, and suppresses hardened counterparts', function () {
    this.timeout(60000)
    const repo = path.resolve(__dirname, '../..')
    const report = path.join(repo, 'report')
    fs.mkdirSync(report, { recursive: true })
    const directory = fs.mkdtempSync(path.join(report, 'java-deser-guard-'))
    const cases: Array<[string, string, boolean]> = [
      ['nativeUnsafe', `${OIS} ois.readObject();`, true],
      ['nativeSafe', `${OIS} ${FILTER} ois.readObject();`, false],
      ['nativeInline', 'new ObjectInputStream(in).readObject();', true],
      ['unsharedUnsafe', `${OIS} ois.readUnshared();`, true],
      ['unsharedSafe', `${OIS} ${FILTER} ois.readUnshared();`, false],
      ['nativeLate', `${OIS} ois.readObject(); ${FILTER}`, true],
      ['nativeReassigned', `${OIS} ${FILTER} ois = new ObjectInputStream(in); ois.readObject();`, true],
      [
        'nativeOther',
        `${OIS} ObjectInputStream other = new ObjectInputStream(in); other.setObjectInputFilter(ObjectInputFilter.Config.createFilter("Dto;!*")); ois.readObject();`,
        true,
      ],
      ['xmlUnsafe', 'XMLDecoder decoder = new XMLDecoder(in); decoder.readObject();', true],
      ['yamlUnsafe', 'Yaml yaml = new Yaml(); yaml.load(text);', true],
      ['yamlSafe', 'Yaml yaml = new Yaml(new SafeConstructor()); yaml.load(text);', false],
      ['yamlAllUnsafe', 'Yaml yaml = new Yaml(); yaml.loadAll(text);', true],
      ['yamlAsUnsafe', 'Yaml yaml = new Yaml(new Constructor(Demo.class)); yaml.loadAs(text, Demo.class);', true],
      ['xstreamUnsafe', `${XS} xs.fromXML(text);`, true],
      ['xstreamSafe', `${XS} ${DENY} xs.allowTypes(new Class[]{Demo.class}); xs.fromXML(text);`, false],
      [
        'xstreamAny',
        `${XS} ${DENY} xs.allowTypes(new Class[]{Demo.class}); xs.addPermission(AnyTypePermission.ANY); xs.fromXML(text);`,
        true,
      ],
      ['hessianUnsafe', 'HessianInput h = new HessianInput(in); h.readObject();', true],
      ['hessian2Unsafe', 'Hessian2Input h = new Hessian2Input(in); h.readObject();', true],
      ['kryoUnsafe', 'Kryo k = new Kryo(); k.readClassAndObject(in);', true],
      ['jsonUnsafe', 'JSON.parseObject(text, Object.class, Feature.SupportAutoType);', true],
      ['jsonSafe', 'JSON.parseObject(text, Demo.class);', false],
    ]
    try {
      const source = path.join(directory, 'Demo.java')
      const header = `package demo; ${IMPORTS} import java.beans.XMLDecoder; public class Demo {`
      fs.writeFileSync(
        source,
        `${header}\n${cases.map(([name, body]) => `public void ${name}(InputStream in, String text) throws Exception { ${body} }`).join('\n')}\n}`
      )
      const ruleFile = path.join(directory, 'rules.json')
      // Intentionally omit sinks: the test must exercise the built-in fallback, including receiver taint.
      fs.writeFileSync(
        ruleFile,
        JSON.stringify([
          {
            checkerIds: ['taint_flow_java_deser_guard'],
            entrypoints: cases.map(([functionName]) => ({ packageName: 'demo.Demo', functionName, filePath: source })),
            sources: {
              TaintSource: ['in', 'text'].map((name) => ({
                path: name,
                scopeFile: 'all',
                scopeFunc: 'all',
                locStart: 'all',
                locEnd: 'all',
              })),
            },
          },
        ])
      )
      const output = execFileSync(
        process.execPath,
        [
          '-r',
          path.join(repo, 'node_modules/tsx/dist/cjs/index.cjs'),
          path.join(repo, 'src/main.ts'),
          directory,
          '--language',
          'java',
          '--analyzer',
          'JavaAnalyzer',
          '--checkerPackIds',
          'taint-flow-java-deser-guard',
          '--ruleConfigFile',
          ruleFile,
          '--entrypointMode',
          'ONLY_CUSTOM',
          '--report',
          path.join(directory, 'output'),
        ],
        { cwd: repo, encoding: 'utf8', timeout: 55000, maxBuffer: 8 * 1024 * 1024 }
      )
      assert.ok(!/Error occurred|Error occured|TypeError/.test(output), output)
      const sarif = JSON.parse(fs.readFileSync(path.join(directory, 'output/report.sarif'), 'utf8'))
      const results = sarif.runs.flatMap((run: any) => run.results || [])
      const actualLines = results
        .map((result: any) => result.locations[0].physicalLocation.region.startLine)
        .sort((a: number, b: number) => a - b)
      const expectedLines = cases.flatMap(([, , unsafe], index) =>
        unsafe ? [index + header.split('\n').length + 1] : []
      )
      assert.deepStrictEqual(actualLines, expectedLines)
      assert.ok(results.every((result: any) => result.sinkInfo.sinkAttribute.includes('CWE-502')))
      assert.ok(results.every((result: any) => result.codeFlows?.[0]?.threadFlows?.[0]?.locations?.length >= 2))
    } finally {
      const relative = path.relative(report, directory)
      assert.ok(relative && !relative.startsWith('..') && !path.isAbsolute(relative))
      fs.rmSync(directory, { recursive: true, force: true })
    }
  })
})
