import assert from 'assert'
import fs from 'fs'
import path from 'path'
import { spawnSync } from 'child_process'
import { before, describe, it } from 'mocha'
import {
  classifyJavaCommandSink,
  isGuardedJavaCommand,
  isShellExecutable,
  strictCommandRegex,
  type CommandNode,
} from '../../src/checker/taint/java/java-cmd-injection-guards'

const { Parser, LanguageType } = require('@ant-yasa/uast-parser-java-js')
const Checker = require('../../src/checker/taint/java/java-cmd-injection-guard-checker')
const ID = 'taint_flow_java_cmd_injection_guard'
const ROOT = path.resolve(__dirname, '../..')
const RULE_FILE = path.join(ROOT, 'resource/example-rule-config/rule_config_java_cmd_injection_guard.json')
const IMPORTS = 'import java.util.*; import java.util.regex.Pattern; import org.apache.commons.exec.CommandLine;'

function parse(body: string, members = '', imports = IMPORTS, parameters = 'String arg, String other'): CommandNode[] {
  const root = new Parser().parse(
    `${imports} class Demo { ${members} void run(${parameters}) throws Exception { ${body} } }`,
    { language: LanguageType.LANG_JAVA, sourcefile: 'Demo.java' }
  )
  const nodes: CommandNode[] = []
  const visit = (node: any, parent?: CommandNode): void => {
    if (!node || typeof node !== 'object') return
    if (Array.isArray(node)) {
      node.forEach((child) => visit(child, parent))
      return
    }
    if (!node.type) return
    node.parent = parent
    nodes.push(node)
    for (const [key, child] of Object.entries(node)) if (!['parent', 'loc', '_meta'].includes(key)) visit(child, node)
  }
  visit(root)
  return nodes
}

function guarded(body: string, members = '', imports = IMPORTS, parameters?: string): boolean {
  const sinks = parse(body, members, imports, parameters).filter((node) => classifyJavaCommandSink(node))
  assert.ok(sinks.length, `No sink recognized in ${body}`)
  const node = sinks[sinks.length - 1]
  return isGuardedJavaCommand(node, classifyJavaCommandSink(node)!)
}

type Vector = { name: string; emit: (arg: string) => string }
const vectors: Vector[] = [
  { name: 'ProcessBuilder varargs', emit: (arg) => `new ProcessBuilder("/usr/bin/git", "show", ${arg});` },
  {
    name: 'ProcessBuilder String[]',
    emit: (arg) => `new ProcessBuilder(new String[]{"/usr/bin/git", "show", ${arg}});`,
  },
  {
    name: 'ProcessBuilder Arrays.asList',
    emit: (arg) => `new ProcessBuilder(Arrays.asList("/usr/bin/git", "show", ${arg}));`,
  },
  { name: 'ProcessBuilder List.of', emit: (arg) => `new ProcessBuilder(List.of("/usr/bin/git", "show", ${arg}));` },
  {
    name: 'Runtime String[]',
    emit: (arg) => `Runtime.getRuntime().exec(new String[]{"/usr/bin/git", "show", ${arg}});`,
  },
  {
    name: 'Runtime String[] + envp',
    emit: (arg) => `Runtime.getRuntime().exec(new String[]{"/usr/bin/git", "show", ${arg}}, null);`,
  },
  {
    name: 'Runtime String[] + envp + dir',
    emit: (arg) => `Runtime.getRuntime().exec(new String[]{"/usr/bin/git", "show", ${arg}}, null, null);`,
  },
  {
    name: 'ProcessBuilder.command varargs',
    emit: (arg) => `ProcessBuilder b = new ProcessBuilder(); b.command("/usr/bin/git", "show", ${arg});`,
  },
  {
    name: 'ProcessBuilder.command List',
    emit: (arg) => `ProcessBuilder b = new ProcessBuilder(); b.command(Arrays.asList("/usr/bin/git", "show", ${arg}));`,
  },
]
const guards = [
  { name: 'unguarded operand', before: '', arg: 'arg', safe: false },
  {
    name: 'Set.of rejecting guard',
    before: 'if (!Set.of("info", "status").contains(arg)) return;',
    arg: 'arg',
    safe: true,
  },
  {
    name: 'Arrays.asList rejecting guard',
    before: 'if (!Arrays.asList("info", "status").contains(arg)) throw new IllegalArgumentException();',
    arg: 'arg',
    safe: true,
  },
  { name: 'numeric regex', before: 'if (!arg.matches("^[0-9]+$")) return;', arg: 'arg', safe: true },
  {
    name: 'non-option word regex',
    before: 'if (!arg.matches("^[a-zA-Z0-9][a-zA-Z0-9._-]*$")) return;',
    arg: 'arg',
    safe: true,
  },
  {
    name: 'regex still permits options',
    before: 'if (!arg.matches("^[a-zA-Z0-9._-]+$")) return;',
    arg: 'arg',
    safe: false,
  },
  { name: 'Integer parsed result', before: '', arg: 'Integer.toString(Integer.parseInt(arg))', safe: true },
  { name: 'Long parsed result', before: '', arg: 'Long.toString(Long.parseLong(arg))', safe: true },
  { name: 'UUID canonical result', before: '', arg: 'UUID.fromString(arg).toString()', safe: true },
  { name: 'discarded parsed result', before: 'Integer.parseInt(arg);', arg: 'arg', safe: false },
  { name: 'blacklist replacement', before: '', arg: 'arg.replace(";", "")', safe: false },
  {
    name: 'non-terminating rejection',
    before: 'if (!arg.matches("^[0-9]+$")) System.out.println("invalid");',
    arg: 'arg',
    safe: false,
  },
  {
    name: 'reassignment after validation',
    before: 'if (!arg.matches("^[0-9]+$")) return; arg = other;',
    arg: 'arg',
    safe: false,
  },
  { name: 'positive guarded branch', before: 'if (arg.matches("^[0-9]+$")) {', after: '}', arg: 'arg', safe: true },
  { name: 'late rejection', before: '', after: 'if (!arg.matches("^[0-9]+$")) return;', arg: 'arg', safe: false },
  { name: 'fully constant operand', before: '', arg: '"status"', safe: true },
]

describe('Java command guard proofs on real parsed Java', () => {
  for (const vector of vectors)
    for (const guard of guards) {
      it(`${vector.name}: ${guard.name}`, () => {
        assert.strictEqual(guarded(`${guard.before} ${vector.emit(guard.arg)} ${guard.after ?? ''}`), guard.safe)
      })
    }

  const edges: Array<[string, string, boolean, string?, string?, string?]> = [
    [
      'regex with explicit option boundary',
      'if (!arg.matches("^[a-zA-Z0-9._-]+$")) return; new ProcessBuilder("/usr/bin/git", "--", arg);',
      true,
    ],
    [
      'regex and explicit leading-dash rejection',
      'if (!arg.matches("^[a-zA-Z0-9._-]+$")) return; if (arg.startsWith("-")) return; new ProcessBuilder("/usr/bin/git", arg);',
      true,
    ],
    [
      'option boundary after operand is too late',
      'if (!arg.matches("^[a-zA-Z0-9._-]+$")) return; new ProcessBuilder("/usr/bin/git", arg, "--");',
      false,
    ],
    ['numeric conversion via concatenation', 'new ProcessBuilder("/usr/bin/git", "" + Integer.parseInt(arg));', true],
    ['constant unsafe option prefix', 'new ProcessBuilder("/usr/bin/git", "--" + Integer.parseInt(arg));', false],
    [
      'Pattern.matches guard',
      'if (!Pattern.matches("^[0-9]+$", arg)) return; new ProcessBuilder("/usr/bin/git", arg);',
      true,
    ],
    [
      'valid check on another value',
      'if (!other.matches("^[0-9]+$")) return; new ProcessBuilder("/usr/bin/git", arg);',
      false,
    ],
    ['success branch returns', 'if (arg.matches("^[0-9]+$")) return; new ProcessBuilder("/usr/bin/git", arg);', false],
    [
      'boolean false comparison',
      'if (arg.matches("^[0-9]+$") == false) return; new ProcessBuilder("/usr/bin/git", arg);',
      true,
    ],
    [
      'positive conjunction protects both operands',
      'if (arg.matches("^[0-9]+$") && other.matches("^[0-9]+$")) new ProcessBuilder("/usr/bin/git", arg, other);',
      true,
    ],
    [
      'disjunctive rejection protects both operands',
      'if (!arg.matches("^[0-9]+$") || !other.matches("^[0-9]+$")) return; new ProcessBuilder("/usr/bin/git", arg, other);',
      true,
    ],
    [
      'permissive disjunction',
      'if (arg.matches("^[0-9]+$") || other.equals("ok")) new ProcessBuilder("/usr/bin/git", arg);',
      false,
    ],
    [
      'partial rejection conjunction',
      'if (!arg.matches("^[0-9]+$") && other.equals("ok")) return; new ProcessBuilder("/usr/bin/git", arg);',
      false,
    ],
    [
      'guard assignment side effect',
      'if (!arg.matches("^[0-9]+$") || (arg = other) == null) return; new ProcessBuilder("/usr/bin/git", arg);',
      false,
    ],
    [
      'both branches explicitly validate',
      'if (other.equals("x")) { if (!arg.matches("^[0-9]+$")) return; } else { if (!arg.matches("^[0-9]+$")) return; } new ProcessBuilder("/usr/bin/git", arg);',
      true,
    ],
    [
      'one branch fails to validate',
      'if (other.equals("x")) { if (!arg.matches("^[0-9]+$")) return; } new ProcessBuilder("/usr/bin/git", arg);',
      false,
    ],
    [
      'allowlisted executable',
      'if (!Set.of("/usr/bin/git", "/usr/bin/convert").contains(arg)) return; new ProcessBuilder(arg, "status");',
      true,
    ],
    [
      'regex cannot choose an executable',
      'if (!arg.matches("^[0-9]+$")) return; new ProcessBuilder(arg, "status");',
      false,
    ],
    [
      'constant map with default executable',
      'String exe = Map.of("git", "/usr/bin/git").getOrDefault(arg, "/usr/bin/convert"); new ProcessBuilder(exe, "status");',
      true,
    ],
    [
      'constant map with explicit fallback',
      'String exe = Map.of("git", "/usr/bin/git").get(arg); if (exe == null) exe = "/usr/bin/convert"; new ProcessBuilder(exe, "status");',
      true,
    ],
    [
      'constant map with missing-key rejection',
      'String exe = Map.of("git", "/usr/bin/git").get(arg); if (exe == null) return; new ProcessBuilder(exe, "status");',
      true,
    ],
    [
      'map fallback remains tainted',
      'String exe = Map.of("git", "/usr/bin/git").getOrDefault(arg, other); new ProcessBuilder(exe, "status");',
      false,
    ],
    [
      'unknown map',
      'Map<String,String> tools = getTools(); String exe = tools.get(arg); new ProcessBuilder(exe, "status");',
      false,
    ],
    [
      'switch rejects default',
      'switch (arg) { case "info": break; case "status": break; default: return; } new ProcessBuilder("/usr/bin/git", arg);',
      true,
    ],
    [
      'switch default falls through',
      'switch (arg) { case "info": break; default: break; } new ProcessBuilder("/usr/bin/git", arg);',
      false,
    ],
    ['switch without default', 'switch (arg) { case "info": break; } new ProcessBuilder("/usr/bin/git", arg);', false],
    [
      'switch picks constant executable',
      'String exe; switch (arg) { case "git": exe = "/usr/bin/git"; break; default: exe = "/usr/bin/convert"; } new ProcessBuilder(exe, "status");',
      true,
    ],
    [
      'enum name result',
      'new ProcessBuilder("/usr/bin/git", Tool.valueOf(arg).name());',
      true,
      'enum Tool { INFO, STATUS }',
    ],
    [
      'Enum.valueOf class overload',
      'new ProcessBuilder("/usr/bin/git", Enum.valueOf(Tool.class, arg).name());',
      true,
      'enum Tool { INFO, STATUS }',
    ],
    [
      'discarded enum result',
      'Tool.valueOf(arg); new ProcessBuilder("/usr/bin/git", arg);',
      false,
      'enum Tool { INFO, STATUS }',
    ],
    [
      'enum impostor',
      'new ProcessBuilder("/usr/bin/git", Tool.valueOf(arg).name());',
      false,
      'class Tool { static Tool valueOf(String x) { return null; } String name() { return "x"; } }',
    ],
    [
      'final immutable field allowlist',
      'if (!OK.contains(arg)) return; new ProcessBuilder("/usr/bin/git", arg);',
      true,
      'static final Set<String> OK = Set.of("info", "status");',
    ],
    [
      'mutable field is not a static allowlist',
      'if (!OK.contains(arg)) return; new ProcessBuilder("/usr/bin/git", arg);',
      false,
      'static Set<String> OK = Set.of("info", "status");',
    ],
    [
      'mutable Arrays.asList field',
      'if (!OK.contains(arg)) return; new ProcessBuilder("/usr/bin/git", arg);',
      false,
      'static final List<String> OK = Arrays.asList("info", "status");',
    ],
    [
      'mutated local allowlist',
      'List<String> ok = Arrays.asList("info"); ok.set(0, arg); if (!ok.contains(arg)) return; new ProcessBuilder("/usr/bin/git", arg);',
      false,
    ],
    [
      'aliased mutable allowlist',
      'List<String> ok = Arrays.asList("info"); List<String> alias = ok; alias.set(0, arg); if (!ok.contains(arg)) return; new ProcessBuilder("/usr/bin/git", arg);',
      false,
    ],
    [
      'captured array value validated later',
      'String[] argv = new String[]{"/usr/bin/git",arg}; if (!arg.matches("^[0-9]+$")) return; Runtime.getRuntime().exec(argv);',
      true,
    ],
    [
      'array element overwritten after guard',
      'if (!arg.matches("^[0-9]+$")) return; String[] argv = new String[]{"/usr/bin/git",arg}; argv[1] = other; Runtime.getRuntime().exec(argv);',
      false,
    ],
    [
      'array alias overwritten',
      'if (!arg.matches("^[0-9]+$")) return; String[] argv = new String[]{"/usr/bin/git",arg}; String[] alias=argv; alias[0]=other; Runtime.getRuntime().exec(argv);',
      false,
    ],
    [
      'unknown call can mutate argv',
      'if (!arg.matches("^[0-9]+$")) return; String[] argv = new String[]{"/usr/bin/git",arg}; mutate(argv); Runtime.getRuntime().exec(argv);',
      false,
    ],
    [
      'unrelated matches method can mutate argv',
      'if (!arg.matches("^[0-9]+$")) return; String[] argv = new String[]{"/usr/bin/git",arg}; mutator.matches(argv); Runtime.getRuntime().exec(argv);',
      false,
    ],
    [
      'array captures pre-validation value after reassign',
      'String[] argv = new String[]{"/usr/bin/git",arg}; arg = other; if (!arg.matches("^[0-9]+$")) return; Runtime.getRuntime().exec(argv);',
      false,
    ],
    [
      'immutable string alias shares validation',
      'String alias = arg; if (!alias.matches("^[0-9]+$")) return; new ProcessBuilder("/usr/bin/git", arg);',
      true,
    ],
    [
      'loop-carried reassignment',
      'if (!arg.matches("^[0-9]+$")) return; while (ready()) { new ProcessBuilder("/usr/bin/git",arg); arg=other; }',
      false,
    ],
    [
      'loop check cannot dominate zero-iteration exit',
      'while (ready()) { if (!arg.matches("^[0-9]+$")) return; } new ProcessBuilder("/usr/bin/git",arg);',
      false,
    ],
    [
      'caught guard failure',
      'try { if (!arg.matches("^[0-9]+$")) throw new IllegalArgumentException(); } catch (Exception e) {} new ProcessBuilder("/usr/bin/git",arg);',
      false,
    ],
    [
      'finally reassigns operand',
      'if (!arg.matches("^[0-9]+$")) return; try {} finally { arg=other; } new ProcessBuilder("/usr/bin/git",arg);',
      false,
    ],
    [
      'shadowed Integer class',
      'new ProcessBuilder("/usr/bin/git", Integer.toString(Integer.parseInt(arg)));',
      false,
      'class Integer { static String parseInt(String x) { return x; } static String toString(String x) { return x; } }',
    ],
    [
      'imported Integer impostor',
      'new ProcessBuilder("/usr/bin/git", Integer.toString(Integer.parseInt(arg)));',
      false,
      '',
      'import evil.Integer;',
    ],
    [
      'custom matches method cannot validate',
      'if (!arg.matches("^[0-9]+$")) return; new ProcessBuilder("/usr/bin/git",arg);',
      false,
      '',
      IMPORTS,
      'Custom arg, String other',
    ],
    [
      'unguarded second operand',
      'if (!arg.matches("^[0-9]+$")) return; new ProcessBuilder("/usr/bin/git",arg,other);',
      false,
    ],
    [
      'non-command environment argument',
      'Runtime.getRuntime().exec(new String[]{"/usr/bin/git", "status"}, new String[]{arg});',
      true,
    ],
  ]
  for (const [name, body, expected, members, imports, parameters] of edges)
    it(name, () => assert.strictEqual(guarded(body, members, imports, parameters), expected))

  for (const suffix of ['', ', null', ', null, null'])
    for (const expression of ['arg', '"tool " + arg', 'Integer.toString(Integer.parseInt(arg))']) {
      it(`never suppresses scalar Runtime.exec(${expression}${suffix})`, () =>
        assert.strictEqual(
          guarded(`if (!arg.matches("^[0-9]+$")) return; Runtime.getRuntime().exec(${expression}${suffix});`),
          false
        ))
    }
  for (const [executable, flag] of [
    ['sh', '-c'],
    ['/bin/sh', '-c'],
    ['bash', '-c'],
    ['/bin/bash', '-c'],
    ['cmd', '/c'],
    ['cmd.exe', '/c'],
    ['powershell', '-Command'],
    ['powershell.exe', '-Command'],
    ['pwsh', '-Command'],
    ['C:\\Windows\\System32\\cmd.exe', '/c'],
  ]) {
    it(`never suppresses ${executable} ${flag} with validated script input`, () =>
      assert.strictEqual(
        guarded(
          `if (!arg.matches("^[0-9]+$")) return; new ProcessBuilder(${JSON.stringify(executable)}, ${JSON.stringify(flag)}, arg);`
        ),
        false
      ))
  }
  for (const body of [
    'CommandLine.parse(arg);',
    'CommandLine.parse("tool " + arg);',
    'CommandLine c = new CommandLine("tool"); c.addArgument(arg, false);',
  ]) {
    it(`Commons Exec remains reportable: ${body}`, () =>
      assert.strictEqual(guarded(`if (!arg.matches("^[0-9]+$")) return; ${body}`), false))
  }
})

describe('Java command sink identities and rule parity', () => {
  for (const [name, body, members, imports] of [
    ['unrelated exec', 'obj.exec(arg);', '', IMPORTS],
    ['unrelated command', 'obj.command(arg);', '', IMPORTS],
    ['unrelated parse', 'Parser.parse(arg);', '', IMPORTS],
    ['quoted Commons argument', 'CommandLine c = new CommandLine("tool"); c.addArgument(arg, true);', '', IMPORTS],
    ['ProcessBuilder getter', 'ProcessBuilder b = new ProcessBuilder(); b.command();', '', IMPORTS],
    ['Runtime shadow', 'Runtime.getRuntime().exec(arg);', 'class Runtime {}', IMPORTS],
    ['ProcessBuilder shadow', 'new ProcessBuilder(arg);', 'class ProcessBuilder {}', IMPORTS],
    ['CommandLine import shadow', 'CommandLine.parse(arg);', '', 'import custom.CommandLine;'],
  ])
    it(`excludes ${name}`, () => {
      const sinks = parse(body, members, imports).filter((node) => classifyJavaCommandSink(node))
      assert.strictEqual(sinks.filter((node) => node.arguments?.length).length, 0)
    })

  it('recognizes fully qualified names without imports', () => {
    const sinks = parse(
      'java.lang.Runtime.getRuntime().exec(arg); new java.lang.ProcessBuilder(arg); org.apache.commons.exec.CommandLine.parse(arg);',
      '',
      ''
    )
      .map((node) => classifyJavaCommandSink(node))
      .filter(Boolean)
    assert.deepStrictEqual(sinks, ['runtime', 'builder-init', 'commons-parse'])
  })
  it('recognizes a typed Runtime parameter', () => {
    const sinks = parse('runtime.exec(arg);', '', IMPORTS, 'Runtime runtime, String arg')
      .map((node) => classifyJavaCommandSink(node))
      .filter(Boolean)
    assert.deepStrictEqual(sinks, ['runtime'])
  })
  it('recognizes resolved receiver type evidence', () => {
    const call = parse('receiver.exec(arg);').find(
      (node) => node.type === 'CallExpression' && node.callee?.property?.name === 'exec'
    )!
    assert.strictEqual(classifyJavaCommandSink(call, ['java.lang.Runtime.exec']), 'runtime')
    assert.strictEqual(classifyJavaCommandSink(call, ['custom.java.lang.Runtime.exec']), undefined)
  })
  it('keeps fallback and example sinks identical', () => {
    assert.deepStrictEqual(
      JSON.parse(fs.readFileSync(RULE_FILE, 'utf8'))[0].sinks.FuncCallTaintSink,
      Checker.JAVA_COMMAND_FALLBACK_SINKS
    )
  })
  it('registers directly after the required Go anchor', () => {
    const entries = JSON.parse(fs.readFileSync(path.join(ROOT, 'resource/checker/checker-config.json'), 'utf8'))
    assert.strictEqual(
      entries[entries.findIndex((entry: any) => entry.checkerId === ID) - 1].checkerId,
      'taint_flow_go_input'
    )
  })
  for (const pattern of [
    '.*',
    '^[a-zA-Z0-9._-]+',
    '[0-9]+$',
    '^.*$',
    '^[0-9]+$|.*',
    '^[a-z/]+$',
    '^\\w+\\s*$',
    '^[a-z;]+$',
    '(?i)^[a-z]+$',
  ])
    it(`rejects weak regex ${pattern}`, () => assert.strictEqual(strictCommandRegex(pattern), undefined))
  it('recognizes shell paths and case variations', () => {
    for (const executable of ['/BIN/SH', 'C:\\Windows\\System32\\CMD.EXE', 'PowerShell', 'pwsh.exe'])
      assert.ok(isShellExecutable(executable))
    for (const executable of ['/usr/bin/git', '/usr/bin/convert', 'command-helper'])
      assert.ok(!isShellExecutable(executable))
  })
})

type CliCase = { name: string; body: string; unsafe: boolean; members?: string }
const cliCases: CliCase[] = [
  ...vectors.map((vector, i) => ({ name: `RawVector${i}`, body: vector.emit('arg'), unsafe: true })),
  ...vectors.slice(0, 5).map((vector, i) => ({
    name: `SafeVector${i}`,
    body: `if (!arg.matches("^[0-9]+$")) return; ${vector.emit('arg')}`,
    unsafe: false,
  })),
  ...['', ', null', ', null, null'].map((suffix, i) => ({
    name: `Scalar${i}`,
    body: `if (!arg.matches("^[0-9]+$")) return; Runtime.getRuntime().exec(arg${suffix});`,
    unsafe: true,
  })),
  ...[
    ['sh', '-c'],
    ['/bin/sh', '-c'],
    ['bash', '-c'],
    ['cmd', '/c'],
    ['cmd.exe', '/c'],
    ['powershell', '-Command'],
  ].map(([exe, flag], i) => ({
    name: `Shell${i}`,
    body: `if (!arg.matches("^[0-9]+$")) return; new ProcessBuilder("${exe}", "${flag}",arg);`,
    unsafe: true,
  })),
  { name: 'TaintedExecutable', body: 'new ProcessBuilder(arg,"status");', unsafe: true },
  { name: 'CommonsParse', body: 'if (!arg.matches("^[0-9]+$")) return; CommandLine.parse(arg);', unsafe: true },
  { name: 'CommonsArgument', body: 'CommandLine c = new CommandLine("tool"); c.addArgument(arg,false);', unsafe: true },
  { name: 'WeakBlacklist', body: 'new ProcessBuilder("/usr/bin/git",arg.replace(";",""));', unsafe: true },
  {
    name: 'LateGuard',
    body: 'new ProcessBuilder("/usr/bin/git",arg); if (!arg.matches("^[0-9]+$")) return;',
    unsafe: true,
  },
  {
    name: 'Reassigned',
    body: 'if (!arg.matches("^[0-9]+$")) return; arg=other; new ProcessBuilder("/usr/bin/git",arg);',
    unsafe: true,
  },
  {
    name: 'Nonterminating',
    body: 'if (!arg.matches("^[0-9]+$")) System.out.println("invalid"); new ProcessBuilder("/usr/bin/git",arg);',
    unsafe: true,
  },
  {
    name: 'FlagInjection',
    body: 'if (!arg.matches("^[a-zA-Z0-9._-]+$")) return; new ProcessBuilder("/usr/bin/git",arg);',
    unsafe: true,
  },
  { name: 'DiscardedParse', body: 'Integer.parseInt(arg); new ProcessBuilder("/usr/bin/git",arg);', unsafe: true },
  { name: 'Literal', body: 'new ProcessBuilder("/usr/bin/git","status");', unsafe: false },
  {
    name: 'Numeric',
    body: 'new ProcessBuilder("/usr/bin/git",Integer.toString(Integer.parseInt(arg)));',
    unsafe: false,
  },
  { name: 'CanonicalUuid', body: 'new ProcessBuilder("/usr/bin/git",UUID.fromString(arg).toString());', unsafe: false },
  {
    name: 'Allowlist',
    body: 'if (!Set.of("info","status").contains(arg)) return; new ProcessBuilder("/usr/bin/git",arg);',
    unsafe: false,
  },
  {
    name: 'OptionBoundary',
    body: 'if (!arg.matches("^[a-zA-Z0-9._-]+$")) return; new ProcessBuilder("/usr/bin/git","--",arg);',
    unsafe: false,
  },
  {
    name: 'ConstantMap',
    body: 'String exe=Map.of("git","/usr/bin/git").getOrDefault(arg,"/usr/bin/convert"); new ProcessBuilder(exe,"status");',
    unsafe: false,
  },
  {
    name: 'Switch',
    body: 'switch(arg) { case "info": break; case "status": break; default: return; } new ProcessBuilder("/usr/bin/git",arg);',
    unsafe: false,
  },
  // Locally declared Java enums are covered by the real-parser AST unit matrix above;
  // upstream JavaAnalyzer's base callgraph collector hangs on Java enum declarations even
  // under taint_flow_java_input, so the CLI suite exercises Arrays.asList allowlists here.
  {
    name: 'ArraysAllowlist',
    body: 'if (!Arrays.asList("info","status").contains(arg)) return; new ProcessBuilder("/usr/bin/git",arg);',
    unsafe: false,
  },
  { name: 'QuotedCommons', body: 'CommandLine c=new CommandLine("tool"); c.addArgument(arg,true);', unsafe: false },
  {
    name: 'EnvOnly',
    body: 'Runtime.getRuntime().exec(new String[]{"/usr/bin/git","status"},new String[]{arg});',
    unsafe: false,
  },
  {
    name: 'UnrelatedExec',
    body: 'Fake f=new Fake(); f.exec(arg);',
    members: 'static class Fake { void exec(String arg) {} }',
    unsafe: false,
  },
]

describe('Java command checker real CLI and SARIF 2.1.0', function () {
  this.timeout(180000)
  let artifacts: string
  let fixtures: string
  const reports = new Map<string, any>()

  before(() => {
    const parent = path.join(ROOT, 'logs/pr35-validation-artifacts')
    fs.mkdirSync(parent, { recursive: true })
    artifacts = fs.mkdtempSync(path.join(parent, 'suite-'))
    fixtures = path.join(artifacts, 'fixtures')
    fs.mkdirSync(fixtures)
    for (const test of cliCases)
      fs.writeFileSync(
        path.join(fixtures, `${test.name}.java`),
        `${IMPORTS}\npublic class ${test.name} { ${test.members ?? ''}\n public static void main(String[] args) throws Exception {\n String arg=args[0]; String other=args[1];\n ${test.body}\n }\n}\n`
      )
    fs.writeFileSync(
      path.join(fixtures, 'WebCases.java'),
      `import org.springframework.web.bind.annotation.*;
@RestController public class WebCases {
 @GetMapping("/unsafe") public void unsafe(@RequestParam String arg) throws Exception {
  new ProcessBuilder("/usr/bin/git",arg);
 }
 @GetMapping("/safe") public void safe(@RequestParam String arg) throws Exception {
  if (!arg.matches("^[0-9]+$")) return;
  new ProcessBuilder("/usr/bin/git",arg);
 }
}`
    )
  })

  for (const analyzer of ['JavaAnalyzer', 'SpringAnalyzer'])
    for (const configured of [false, true]) {
      const label = `${analyzer}-${configured ? 'configured' : 'fallback'}`
      describe(label, () => {
        let report: any
        let results: any[]
        before(() => {
          const reportDir = path.join(artifacts, label)
          const args = [
            '-r',
            path.join(ROOT, 'node_modules/tsx/dist/cjs/index.cjs'),
            path.join(ROOT, 'src/main.ts'),
            fixtures,
            '--language',
            'java',
            '--analyzer',
            analyzer,
            '--checkerIds',
            ID,
            '--entrypointMode',
            'SELF_COLLECT',
            '--report',
            reportDir,
            '--intermediate-dir',
            path.join(artifacts, `${label}-cache`),
          ]
          if (configured) args.push('--ruleConfigFile', RULE_FILE)
          const processResult = spawnSync(process.execPath, args, {
            cwd: ROOT,
            encoding: 'utf8',
            timeout: 150000,
            maxBuffer: 16 * 1024 * 1024,
            windowsHide: true,
          })
          fs.writeFileSync(
            path.join(artifacts, `${label}.log`),
            `${processResult.stdout ?? ''}\n${processResult.stderr ?? ''}`
          )
          assert.ifError(processResult.error)
          assert.strictEqual(
            processResult.status,
            0,
            (processResult.stderr ?? '') + (processResult.stdout ?? '').slice(-4000)
          )
          report = JSON.parse(fs.readFileSync(path.join(reportDir, 'report.sarif'), 'utf8'))
          results = report.runs.flatMap((run: any) => run.results ?? [])
          reports.set(label, report)
        })
        it('produces SARIF 2.1.0 using the exact opt-in checker ID', () => {
          assert.strictEqual(report.version, '2.1.0')
          assert.ok(results.length)
          for (const result of results) {
            assert.strictEqual(result.sinkInfo.checkerId, ID)
            assert.strictEqual(result.sinkInfo.cwe, 'CWE-78')
            assert.match(result.message.text, /CWE-78/)
          }
        })
        for (const test of cliCases)
          it(`${test.unsafe ? 'reports' : 'suppresses'} ${test.name}`, () => {
            const matching = results.filter(
              (result) =>
                path.basename(result.locations[0].physicalLocation.artifactLocation.uri.replace(/\\/g, '/')) ===
                `${test.name}.java`
            )
            assert.strictEqual(
              matching.length > 0,
              test.unsafe,
              `${test.name}: ${JSON.stringify(matching.map((result) => result.sinkInfo))}`
            )
          })
        it('discovers Spring HTTP parameter sources and guards', () => {
          const matching = results.filter((result) =>
            result.locations[0].physicalLocation.artifactLocation.uri.endsWith('WebCases.java')
          )
          assert.ok(matching.length, 'Spring source was not discovered')
          assert.ok(
            matching.every((result) => result.locations[0].physicalLocation.region.startLine === 4),
            'safe Spring handler was reported'
          )
        })
        it('keeps physical locations and SOURCE-to-SINK evidence', () => {
          for (const result of results) {
            const physical = result.locations[0].physicalLocation
            assert.ok(physical.region.startLine > 0)
            assert.ok(physical.artifactLocation.uri.endsWith('.java'))
            const locations = result.codeFlows[0].threadFlows[0].locations
            assert.ok(locations.length >= 2)
            assert.match(locations[0].location.physicalLocation.region.snippet.text, /SOURCE:/)
            assert.match(locations[locations.length - 1].location.physicalLocation.region.snippet.text, /SINK:/)
            for (const location of locations) assert.ok(location.location.physicalLocation.region.startLine > 0)
          }
        })
      })
    }

  describe('configured/fallback parity after CLI runs', () => {
    for (const analyzer of ['JavaAnalyzer', 'SpringAnalyzer'])
      it(`${analyzer}: exact result parity`, () => {
        const signature = (report: any) =>
          report.runs
            .flatMap((run: any) => run.results)
            .map((result: any) =>
              JSON.stringify({
                location: result.locations[0].physicalLocation,
                sink: result.sinkInfo,
                entrypoint: result.entrypoint,
                trace: result.codeFlows,
              })
            )
            .sort()
        assert.deepStrictEqual(
          signature(reports.get(`${analyzer}-configured`)),
          signature(reports.get(`${analyzer}-fallback`))
        )
      })
  })
})
