import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { spawnSync } from 'child_process'
import { before, describe, it } from 'mocha'
import {
  JavaPathGuardIndex,
  strictJavaFilenameRegex,
  walkJavaPathAst,
  type JavaPathNode,
} from '../../src/checker/taint/java/java-path-traversal-guards'

const { Parser, LanguageType } = require('@ant-yasa/uast-parser-java-js')
const root = path.resolve(__dirname, '../..')
const checkerId = 'taint_flow_java_path_traversal_guard'
const examplePath = path.join(root, 'resource/example-rule-config/rule_config_java_path_traversal_guard.json')
const example = JSON.parse(fs.readFileSync(examplePath, 'utf8'))[0]
const imports = `
import java.nio.file.Path; import java.nio.file.Paths; import java.nio.file.Files;
import java.io.File; import java.io.FileInputStream; import java.io.FileOutputStream;
import java.io.FileReader; import java.io.FileWriter; import java.io.RandomAccessFile;
import java.util.Set; import java.util.Map; import java.util.UUID;
import org.apache.commons.io.FilenameUtils;
import org.springframework.core.io.FileSystemResource; import org.springframework.core.io.UrlResource;
import org.springframework.web.bind.annotation.GetMapping;
`
const parser = new Parser()
const base = 'Path base = Paths.get("/srv/data");'
const resolved = 'Path p = base.resolve(user).toAbsolutePath().normalize();'
const containsPath = 'p.startsWith(base.toAbsolutePath().normalize())'
const reject = `if (!${containsPath}) throw new SecurityException();`
const canonical =
  'File baseFile = new File("/srv/data"); String b = baseFile.getCanonicalPath(); String p = new File(baseFile, user).getCanonicalPath();'
const basename = 'String p = FilenameUtils.getName(user);'
const regex = 'p.matches("^[a-zA-Z0-9._-]+$")'

interface GuardCase {
  name: string
  body: string
  safe: boolean
  sink?: string
  fields?: string
  extra?: string
}

function parse(body: string, fields = '', extra = '', customImports = imports): JavaPathNode {
  return parser.parse(
    `${customImports} class GuardFixture { ${fields}
    void check(String user, String other, boolean flag) throws Exception { ${body} }
    ${extra} }`,
    { language: LanguageType.LANG_JAVA, sourcefile: 'GuardFixture.java' }
  )
}

function calls(ast: JavaPathNode, method: string): JavaPathNode[] {
  const found: JavaPathNode[] = []
  walkJavaPathAst(ast, (node) => {
    if (
      ['CallExpression', 'NewExpression'].includes(node.type) &&
      (node.callee?.property?.name || node.callee?.name) === method
    )
      found.push(node)
  })
  return found
}

function prove(test: GuardCase): void {
  const sink = test.sink || 'Files.readString(p);'
  const ast = parse(`${test.body} ${sink}`, test.fields, test.extra)
  const index = new JavaPathGuardIndex(ast)
  const method = sink.startsWith('new ') ? 'FileInputStream' : 'readString'
  const sites = calls(ast, method)
  assert.ok(sites.length, 'The real Java parser must produce the requested sink')
  assert.strictEqual(index.safeArguments(sites[sites.length - 1]).has(0), test.safe, test.name)
}

const cases: GuardCase[] = [
  { name: 'normalized absolute containment throws', body: `${base}${resolved}${reject}`, safe: true },
  { name: 'normalized containment returns', body: `${base}${resolved}if (!${containsPath}) return;`, safe: true },
  { name: 'positive branch else rejects', body: `${base}${resolved}if (${containsPath}) {} else return;`, safe: true },
  {
    name: 'nested terminating block',
    body: `${base}${resolved}if (!${containsPath}) { log(); { throw new SecurityException(); } }`,
    safe: true,
  },
  {
    name: 'both invalid subbranches terminate',
    body: `${base}${resolved}if (!${containsPath}) { if(flag) return; else throw new SecurityException(); }`,
    safe: true,
  },
  {
    name: 'real path containment',
    body: `${base}Path p=base.resolve(user).toRealPath(); if(!p.startsWith(base.toRealPath())) return;`,
    safe: true,
  },
  {
    name: 'mixed canonicalization remains component bounded',
    body: `${base}Path p=base.resolve(user).toRealPath(); if(!p.startsWith(base.toAbsolutePath().normalize())) return;`,
    safe: true,
  },
  {
    name: 'normalize before absolute',
    body: `${base}Path p=base.resolve(user).normalize().toAbsolutePath();${reject}`,
    safe: true,
  },
  {
    name: 'trusted absolute root alias',
    body: `${base}Path root=base.toAbsolutePath().normalize(); Path p=root.resolve(user).normalize().toAbsolutePath(); if(!p.startsWith(root))return;`,
    safe: true,
  },
  {
    name: 'checked target alias',
    body: `${base}${resolved}Path checked=p; if(!checked.startsWith(base.toAbsolutePath().normalize())) return;`,
    safe: true,
  },
  {
    name: 'original alias survives target reassignment',
    body: `${base}${resolved}Path saved=p;${reject}p=Paths.get(other);`,
    sink: 'Files.readString(saved);',
    safe: true,
  },
  {
    name: 'final class root',
    fields: 'private final Path base = Paths.get("/srv/data");',
    body: `${resolved}${reject}`,
    safe: true,
  },
  {
    name: 'explicit this root',
    fields: 'private final Path base = Paths.get("/srv/data");',
    body: `Path p=this.base.resolve(user).toAbsolutePath().normalize(); if(!p.startsWith(this.base.toAbsolutePath().normalize())) return;`,
    safe: true,
  },
  {
    name: 'mutable field cannot establish root trust',
    fields: 'private Path base = Paths.get("/srv/data");',
    body: `${resolved}${reject}`,
    safe: false,
  },
  { name: 'untrusted root is rejected', body: `Path base=Paths.get(other);${resolved}${reject}`, safe: false },
  { name: 'no path guard', body: `${base}${resolved}`, safe: false },
  {
    name: 'relative path missing absolute conversion',
    body: `${base}Path p=base.resolve(user).normalize(); if(!p.startsWith(base.normalize())) return;`,
    safe: false,
  },
  {
    name: 'absolute path missing normalization',
    body: `${base}Path p=base.resolve(user).toAbsolutePath(); if(!p.startsWith(base.toAbsolutePath())) return;`,
    safe: false,
  },
  {
    name: 'root missing normalization',
    body: `${base}${resolved}if(!p.startsWith(base.toAbsolutePath())) return;`,
    safe: false,
  },
  { name: 'root is string overload', body: `${base}${resolved}if(!p.startsWith("/srv/data")) return;`, safe: false },
  {
    name: 'positive early exit permits invalid path',
    body: `${base}${resolved}if(${containsPath})return;`,
    safe: false,
  },
  { name: 'nonterminating logging check', body: `${base}${resolved}if(!${containsPath})log();`, safe: false },
  {
    name: 'conditional exit is insufficient',
    body: `${base}${resolved}if(!${containsPath}) { if(flag) return; }`,
    safe: false,
  },
  { name: 'guard in optional branch', body: `${base}${resolved}if(flag){${reject}}`, safe: false },
  { name: 'guard invalidated by reassignment', body: `${base}${resolved}${reject}p=Paths.get(other);`, safe: false },
  {
    name: 'guard invalidated by resolve after check',
    body: `${base}${resolved}${reject}p=p.resolve(other);`,
    safe: false,
  },
  {
    name: 'checking another path',
    body: `${base}${resolved}Path q=base.resolve(other).toAbsolutePath().normalize(); if(!q.startsWith(base.toAbsolutePath().normalize()))return;`,
    safe: false,
  },
  { name: 'check happens after first sink', body: `${base}${resolved}Files.readString(p);${reject}`, safe: true },
  {
    name: 'guard disjunction allows unchecked path',
    body: `${base}${resolved}if(!(${containsPath} || flag))return;`,
    safe: false,
  },
  {
    name: 'guard conjunction proves containment',
    body: `${base}${resolved}if(!(${containsPath} && flag))return;`,
    safe: true,
  },
  {
    name: 'failure disjunction rejects every invalid path',
    body: `${base}${resolved}if(!${containsPath} || flag)return;`,
    safe: true,
  },
  {
    name: 'failure conjunction may permit invalid path',
    body: `${base}${resolved}if(!${containsPath} && flag)return;`,
    safe: false,
  },
  { name: 'double negation', body: `${base}${resolved}if(!!${containsPath}){}else return;`, safe: true },
  { name: 'empty invalid branch', body: `${base}${resolved}if(!${containsPath}){}`, safe: false },
  {
    name: 'caught containment rejection',
    body: `${base}${resolved}try{${reject}}catch(Exception e){log();}`,
    safe: false,
  },
  { name: 'catch also terminates', body: `${base}${resolved}try{${reject}}catch(Exception e){return;}`, safe: true },
  {
    name: 'finally replaces checked path',
    body: `${base}${resolved}try{${reject}}finally{p=Paths.get(other);}`,
    safe: false,
  },
  {
    name: 'loop guard does not dominate after loop',
    body: `${base}${resolved}while(flag){${reject}break;}`,
    safe: false,
  },
  {
    name: 'scope shadowing cannot replace outer proof target',
    body: `${base}${resolved}{Path p=Paths.get(other); if(!p.startsWith(base.toAbsolutePath().normalize()))return;}`,
    safe: false,
  },
  { name: 'inner guard on outer target survives block', body: `${base}${resolved}{${reject}}`, safe: true },
  {
    name: 'canonical string boundary separator',
    body: `${canonical}if(!p.startsWith(b + File.separator))return;`,
    sink: 'new FileInputStream(p);',
    safe: true,
  },
  {
    name: 'canonical string boundary FQN separator',
    body: `${canonical}if(!p.startsWith(b + java.io.File.separator))throw new SecurityException();`,
    sink: 'new FileInputStream(p);',
    safe: true,
  },
  {
    name: 'canonical boundary prefix alias',
    body: `${canonical}String prefix=b+File.separator;if(!p.startsWith(prefix))return;`,
    sink: 'new FileInputStream(p);',
    safe: true,
  },
  {
    name: 'canonical sibling prefix is unsafe',
    body: `${canonical}if(!p.startsWith(b))return;`,
    sink: 'new FileInputStream(p);',
    safe: false,
  },
  {
    name: 'absolute string sibling prefix is unsafe',
    body: 'String p=new File(user).getAbsolutePath();if(!p.startsWith("/srv/data"))return;',
    sink: 'new FileInputStream(p);',
    safe: false,
  },
  {
    name: 'canonical target but noncanonical root',
    body: 'String b="/srv/data";String p=new File(user).getCanonicalPath();if(!p.startsWith(b+File.separator))return;',
    sink: 'new FileInputStream(p);',
    safe: false,
  },
  {
    name: 'canonical root but noncanonical target',
    body: 'String b=new File("/srv/data").getCanonicalPath();String p=new File(user).getPath();if(!p.startsWith(b+File.separator))return;',
    sink: 'new FileInputStream(p);',
    safe: false,
  },
  {
    name: 'boundary character alone is insufficient',
    body: `${canonical}if(!p.startsWith(File.separator))return;`,
    sink: 'new FileInputStream(p);',
    safe: false,
  },
  {
    name: 'canonical guard targets another variable',
    body: `${canonical}String q=new File(other).getCanonicalPath();if(!q.startsWith(b+File.separator))return;`,
    sink: 'new FileInputStream(p);',
    safe: false,
  },
  {
    name: 'canonical target reassigned',
    body: `${canonical}if(!p.startsWith(b+File.separator))return;p=other;`,
    sink: 'new FileInputStream(p);',
    safe: false,
  },
  {
    name: 'basename strict regex plus dot rejection',
    body: `${basename}if(!${regex} || p.contains(".."))return;`,
    sink: 'new FileInputStream(p);',
    safe: true,
  },
  {
    name: 'basename with dot free whitelist',
    body: `${basename}if(!p.matches("^[a-zA-Z0-9_-]+$"))return;`,
    sink: 'new FileInputStream(p);',
    safe: true,
  },
  {
    name: 'sequential basename checks',
    body: `${basename}if(!${regex})return;if(p.contains(".."))throw new SecurityException();`,
    sink: 'new FileInputStream(p);',
    safe: true,
  },
  {
    name: 'Path getFileName plus strict guard',
    body: 'String p=Paths.get(user).getFileName().toString();if(!p.matches("^[a-zA-Z0-9_-]+$"))return;',
    sink: 'new FileInputStream(p);',
    safe: true,
  },
  { name: 'basename only is insufficient', body: basename, sink: 'new FileInputStream(p);', safe: false },
  {
    name: 'dot permitting regex alone is insufficient',
    body: `${basename}if(!${regex})return;`,
    sink: 'new FileInputStream(p);',
    safe: false,
  },
  {
    name: 'dot rejection alone is insufficient',
    body: `${basename}if(p.contains(".."))return;`,
    sink: 'new FileInputStream(p);',
    safe: false,
  },
  {
    name: 'raw regex without basename proof',
    body: 'String p=user;if(!p.matches("^[a-zA-Z0-9_-]+$"))return;',
    sink: 'new FileInputStream(p);',
    safe: false,
  },
  {
    name: 'broad regex accepts separator',
    body: `${basename}if(!p.matches("^.+$"))return;`,
    sink: 'new FileInputStream(p);',
    safe: false,
  },
  {
    name: 'unanchored regex not proved',
    body: `${basename}if(!p.matches("[a-zA-Z0-9_-]+"))return;`,
    sink: 'new FileInputStream(p);',
    safe: false,
  },
  {
    name: 'nullable whitelist not proved',
    body: `${basename}if(!p.matches("^[a-zA-Z0-9_-]*$"))return;`,
    sink: 'new FileInputStream(p);',
    safe: false,
  },
  {
    name: 'weak replace blacklist',
    body: 'String p=user.replace("..", "");',
    sink: 'new FileInputStream(p);',
    safe: false,
  },
  {
    name: 'raw contains blacklist',
    body: 'String p=user;if(p.contains(".."))return;',
    sink: 'new FileInputStream(p);',
    safe: false,
  },
  {
    name: 'URL decoding after filename check',
    body: `${basename}if(!${regex} || p.contains(".."))return;p=URLDecoder.decode(other,"UTF-8");`,
    sink: 'new FileInputStream(p);',
    safe: false,
  },
  {
    name: 'checked filename reassigned',
    body: `${basename}if(!${regex} || p.contains(".."))return;p=other;`,
    sink: 'new FileInputStream(p);',
    safe: false,
  },
  {
    name: 'filename facts checked on wrong alias',
    body: `${basename}String q=FilenameUtils.getName(other);if(!q.matches("^[a-zA-Z0-9_-]+$"))return;`,
    sink: 'new FileInputStream(p);',
    safe: false,
  },
  {
    name: 'immutable static set permits exact names',
    body: `${basename}if(!Set.of("one.txt","two.txt").contains(p))return;`,
    sink: 'new FileInputStream(p);',
    safe: true,
  },
  {
    name: 'immutable set alias',
    body: `${basename}Set<String> names=Set.of("one.txt","two.txt");if(!names.contains(p))return;`,
    sink: 'new FileInputStream(p);',
    safe: true,
  },
  {
    name: 'dynamic set is not an allowlist',
    body: `${basename}if(!Set.of(other).contains(p))return;`,
    sink: 'new FileInputStream(p);',
    safe: false,
  },
  {
    name: 'unsafe set member prevents proof',
    body: `${basename}if(!Set.of("one.txt","../two.txt").contains(p))return;`,
    sink: 'new FileInputStream(p);',
    safe: false,
  },
  {
    name: 'map selection produces static filename',
    body: 'String p=Map.of("one","one.txt","two","two.txt").get(user);',
    sink: 'new FileInputStream(p);',
    safe: true,
  },
  {
    name: 'map containing unsafe destination',
    body: 'String p=Map.of("one","../one.txt").get(user);',
    sink: 'new FileInputStream(p);',
    safe: false,
  },
  {
    name: 'map containing dynamic destination',
    body: 'String p=Map.of("one",other).get(user);',
    sink: 'new FileInputStream(p);',
    safe: false,
  },
  {
    name: 'UUID derived filename',
    body: 'String p=UUID.fromString(user).toString();',
    sink: 'new FileInputStream(p);',
    safe: true,
  },
  {
    name: 'integer derived filename',
    body: 'String p=Integer.toString(Integer.parseInt(user));',
    sink: 'new FileInputStream(p);',
    safe: true,
  },
  {
    name: 'long derived filename',
    body: 'String p=Long.toString(Long.parseLong(user));',
    sink: 'new FileInputStream(p);',
    safe: true,
  },
  {
    name: 'successful UUID validator constrains same input',
    body: 'String p=FilenameUtils.getName(user);UUID.fromString(p);',
    sink: 'new FileInputStream(p);',
    safe: true,
  },
  {
    name: 'successful integer validator constrains same input',
    body: 'String p=FilenameUtils.getName(user);Integer.parseInt(p);',
    sink: 'new FileInputStream(p);',
    safe: true,
  },
  {
    name: 'caught UUID parsing failure',
    body: 'String p=FilenameUtils.getName(user);try{UUID.fromString(p);}catch(Exception e){}',
    sink: 'new FileInputStream(p);',
    safe: false,
  },
  {
    name: 'optional parser call cannot prove input safe',
    body: 'String p=FilenameUtils.getName(user);if(flag)Integer.parseInt(p);',
    sink: 'new FileInputStream(p);',
    safe: false,
  },
  {
    name: 'short circuit parser may be skipped',
    body: 'String p=FilenameUtils.getName(user);if(flag || Integer.parseInt(p)>0)log();',
    sink: 'new FileInputStream(p);',
    safe: false,
  },
  {
    name: 'enum name from known constants',
    extra: 'enum Names { ONE, TWO }',
    body: 'String p=Names.valueOf(user).name();',
    sink: 'new FileInputStream(p);',
    safe: true,
  },
  {
    name: 'arbitrary valueOf method has no proof',
    body: 'String p=Unknown.valueOf(user).name();',
    sink: 'new FileInputStream(p);',
    safe: false,
  },
  {
    name: 'switch exact names with rejecting default',
    body: `${basename}switch(p){case "one.txt":break;case "two.txt":break;default:return;}`,
    sink: 'new FileInputStream(p);',
    safe: true,
  },
  {
    name: 'switch without default',
    body: `${basename}switch(p){case "one.txt":break;}`,
    sink: 'new FileInputStream(p);',
    safe: false,
  },
  {
    name: 'switch default permits unchecked name',
    body: `${basename}switch(p){case "one.txt":break;default:break;}`,
    sink: 'new FileInputStream(p);',
    safe: false,
  },
  {
    name: 'switch has unsafe case name',
    body: `${basename}switch(p){case "../one.txt":break;default:return;}`,
    sink: 'new FileInputStream(p);',
    safe: false,
  },
  {
    name: 'switch rejects default through throw',
    body: `${basename}switch(p){case "one.txt":break;default:throw new SecurityException();}`,
    sink: 'new FileInputStream(p);',
    safe: true,
  },
  {
    name: 'switch case reassigns input',
    body: `${basename}switch(p){case "one.txt":p=other;break;default:return;}`,
    sink: 'new FileInputStream(p);',
    safe: false,
  },
  {
    name: 'safe filename resolved against constant root',
    body: `${base}String leaf=FilenameUtils.getName(user);if(!leaf.matches("^[a-zA-Z0-9_-]+$"))return;Path p=base.resolve(leaf);`,
    safe: true,
  },
  {
    name: 'safe filename does not authorize untrusted parent',
    body: 'Path base=Paths.get(other);String leaf=FilenameUtils.getName(user);if(!leaf.matches("^[a-zA-Z0-9_-]+$"))return;Path p=base.resolve(leaf);',
    safe: false,
  },
  { name: 'static literal path', body: 'Path p=Paths.get("/srv/data/readme.txt");', safe: true },
  {
    name: 'conditional safe filename alternatives',
    body: 'String p=flag?UUID.fromString(user).toString():Integer.toString(Integer.parseInt(other));',
    sink: 'new FileInputStream(p);',
    safe: true,
  },
  {
    name: 'conditional unchecked alternative',
    body: 'String p=flag?UUID.fromString(user).toString():other;',
    sink: 'new FileInputStream(p);',
    safe: false,
  },
]

const sinks = [
  { name: 'readAllBytes', code: 'Files.readAllBytes(p);' },
  { name: 'readString', code: 'Files.readString(p);' },
  { name: 'readAllLines', code: 'Files.readAllLines(p);' },
  { name: 'newInputStream', code: 'Files.newInputStream(p);' },
  { name: 'newOutputStream', code: 'Files.newOutputStream(p);' },
  { name: 'write', code: 'Files.write(p, new byte[0]);' },
  { name: 'writeString', code: 'Files.writeString(p, "data");' },
  { name: 'copy', code: 'Files.copy(p, Paths.get("/srv/copy"));' },
  { name: 'move', code: 'Files.move(p, Paths.get("/srv/move"));' },
  { name: 'delete', code: 'Files.delete(p);' },
  { name: 'deleteIfExists', code: 'Files.deleteIfExists(p);' },
  { name: 'FileInputStream', code: 'new FileInputStream(p.toFile());' },
  { name: 'FileOutputStream', code: 'new FileOutputStream(p.toFile());' },
  { name: 'FileReader', code: 'new FileReader(p.toFile());' },
  { name: 'FileWriter', code: 'new FileWriter(p.toFile());' },
  { name: 'RandomAccessFile', code: 'new RandomAccessFile(p.toFile(), "r");' },
  { name: 'FileSystemResource', code: 'new FileSystemResource(p);' },
  { name: 'UrlResource', code: 'new UrlResource(p.toUri());' },
]

describe('Java path traversal guard: real Java AST proofs', () => {
  for (const test of cases) it(test.name, () => prove(test))

  const variants = [
    { name: 'unguarded input', code: 'Path p=Paths.get(user);', safe: false },
    { name: 'dominating normalized containment', code: `${base}${resolved}${reject}`, safe: true },
    { name: 'reassigned after containment', code: `${base}${resolved}${reject}p=Paths.get(other);`, safe: false },
    { name: 'nonterminating containment', code: `${base}${resolved}if(!${containsPath})log();`, safe: false },
    {
      name: 'checking a different path',
      code: `${base}${resolved}Path q=Paths.get(other).toAbsolutePath().normalize();if(!q.startsWith(base.toAbsolutePath().normalize()))return;`,
      safe: false,
    },
  ]
  for (const sink of sinks) {
    for (const variant of variants) {
      it(`${sink.name}: ${variant.name}`, () => {
        const ast = parse(`${variant.code}${sink.code}`)
        const index = new JavaPathGuardIndex(ast)
        const site = calls(ast, sink.name).pop()!
        assert.ok(site)
        assert.strictEqual(index.safeArguments(site).has(0), variant.safe)
        assert.ok(index.sinkType(site), 'Imports must resolve the real file I/O type')
      })
    }
  }

  for (const method of ['copy', 'move']) {
    for (const guardedPosition of [0, 1]) {
      it(`${method}: proves only argument ${guardedPosition}`, () => {
        const args = guardedPosition === 0 ? 'p, Paths.get(other)' : 'Paths.get(other), p'
        const ast = parse(`${base}${resolved}${reject}Files.${method}(${args});`)
        const index = new JavaPathGuardIndex(ast)
        const site = calls(ast, method)[0]
        assert.strictEqual(index.safeArguments(site).has(guardedPosition), true)
        assert.strictEqual(index.safeArguments(site).has(1 - guardedPosition), false)
      })
    }
  }

  it('late check leaves the first access unproved and proves the later access', () => {
    const ast = parse(`${base}${resolved}Files.readString(p);${reject}Files.readString(p);`)
    const index = new JavaPathGuardIndex(ast)
    assert.deepStrictEqual(
      calls(ast, 'readString').map((site) => index.safeArguments(site).has(0)),
      [false, true]
    )
  })

  it('conditional expression assignments invalidate an earlier path proof', () => {
    prove({
      name: 'conditional reassignment',
      body: `${base}${resolved}${reject}Object value=flag?(p=Paths.get(other)):p;`,
      safe: false,
    })
  })

  it('switch expression assignments cannot select one branch as proof for all branches', () => {
    prove({
      name: 'switch expression reassignment',
      body: 'String p=user;int choice=switch(user){case "one" -> {p="one.txt";yield 1;} default -> {p=other;yield 2;}};',
      sink: 'new FileInputStream(p);',
      safe: false,
    })
  })

  it('reassignment in a short circuit operand invalidates an earlier proof', () => {
    prove({
      name: 'short circuit reassignment',
      body: `${base}${resolved}${reject}if(flag && (p=Paths.get(other))!=null)log();`,
      safe: false,
    })
  })

  it('strict validation in a shadowed scope does not validate the outer filename', () => {
    prove({
      name: 'filename shadowing',
      body: `${basename}{String p=FilenameUtils.getName(other);if(!p.matches("^[a-zA-Z0-9_-]+$"))return;}`,
      sink: 'new FileInputStream(p);',
      safe: false,
    })
  })

  it('unknown labeled control flow cannot export a check', () => {
    prove({ name: 'labeled flow', body: `${base}${resolved}label:{if(flag)break label;${reject}}`, safe: false })
  })

  it('a custom imported Paths class cannot establish a canonicalization proof', () => {
    const ast = parse(
      `${base}${resolved}${reject}Files.readString(p);`,
      '',
      '',
      'import com.acme.Paths; import java.nio.file.Path; import java.nio.file.Files;'
    )
    const index = new JavaPathGuardIndex(ast)
    assert.strictEqual(index.safeArguments(calls(ast, 'readString')[0]).has(0), false)
  })

  it('a custom File import cannot establish a canonical string proof', () => {
    const ast = parse(
      `${canonical}if(!p.startsWith(b+File.separator))return;new FileInputStream(p);`,
      '',
      '',
      'import com.acme.File; import java.io.FileInputStream;'
    )
    const index = new JavaPathGuardIndex(ast)
    assert.strictEqual(index.safeArguments(calls(ast, 'FileInputStream')[0]).has(0), false)
  })

  it('a custom File.separator cannot provide the canonical boundary', () => {
    const ast = parse(
      'String b=new java.io.File("/srv/data").getCanonicalPath();String p=new java.io.File(user).getCanonicalPath();if(!p.startsWith(b+File.separator))return;new FileInputStream(p);',
      '',
      '',
      'import com.acme.File;import java.io.FileInputStream;'
    )
    const index = new JavaPathGuardIndex(ast)
    assert.strictEqual(index.safeArguments(calls(ast, 'FileInputStream')[0]).has(0), false)
  })

  it('checking a normalized derivative does not prove a read of the original path', () => {
    prove({
      name: 'different path derivative',
      body: `${base}Path p=Paths.get(user);Path checked=p.toAbsolutePath().normalize();if(!checked.startsWith(base.toAbsolutePath().normalize()))return;`,
      safe: false,
    })
  })

  it('positive containment branch proves only the access within that branch', () => {
    const ast = parse(`${base}${resolved}if(${containsPath})Files.readString(p);Files.readString(p);`)
    const index = new JavaPathGuardIndex(ast)
    assert.deepStrictEqual(
      calls(ast, 'readString').map((site) => index.safeArguments(site).has(0)),
      [true, false]
    )
  })

  it('finally reads are checked on the failed-guard continuation too', () => {
    const ast = parse(`${base}${resolved}try{${reject}}finally{Files.readString(p);}`)
    const index = new JavaPathGuardIndex(ast)
    assert.strictEqual(index.safeArguments(calls(ast, 'readString')[0]).has(0), false)
  })

  it('a guard within finally can prove its own following read', () => {
    const ast = parse(`${base}${resolved}try{log();}finally{${reject}Files.readString(p);}`)
    const index = new JavaPathGuardIndex(ast)
    assert.strictEqual(index.safeArguments(calls(ast, 'readString')[0]).has(0), true)
  })

  it('a guard inside another method cannot suppress the caller access', () => {
    const ast = parse(
      `${base}${resolved}validate(p);Files.readString(p);`,
      '',
      'void validate(Path p){if(!p.startsWith(Paths.get("/srv/data").toAbsolutePath().normalize()))return;}'
    )
    const index = new JavaPathGuardIndex(ast)
    assert.strictEqual(index.safeArguments(calls(ast, 'readString')[0]).has(0), false)
  })

  it('indexes actual constructor-bearing method nodes, including overloads', () => {
    const ast = parse('new FileInputStream(user);', '', 'void check(String user){new FileWriter(user);}')
    const index = new JavaPathGuardIndex(ast)
    assert.strictEqual(index.constructorMethods.size, 2)
    index.constructorMethods.forEach((node) => assert.strictEqual(node.type, 'FunctionDefinition'))
  })

  for (const configuration of [
    { name: 'explicit JDK import', imports, expected: true },
    { name: 'wildcard JDK import', imports: 'import java.nio.file.*;', expected: true },
    { name: 'unrelated same-name import', imports: 'import com.acme.Files; import java.nio.file.*;', expected: false },
  ]) {
    it(`sink resolution: ${configuration.name}`, () => {
      const ast = parse('Path p=Paths.get(user);Files.readString(p);', '', '', configuration.imports)
      const index = new JavaPathGuardIndex(ast)
      assert.strictEqual(Boolean(index.sinkType(calls(ast, 'readString')[0])), configuration.expected)
    })
  }
  it('same-name local class cannot acquire the JDK sink type', () => {
    const ast = parse('Files.readString(user);', '', 'class Files { void readString(String s){} }')
    const index = new JavaPathGuardIndex(ast)
    assert.strictEqual(index.sinkType(calls(ast, 'readString')[0]), undefined)
  })
  it('a local receiver shadows imported Files', () => {
    const ast = parse('Object Files=getObject();Files.readString(user);')
    const index = new JavaPathGuardIndex(ast)
    assert.strictEqual(index.sinkType(calls(ast, 'readString')[0]), undefined)
  })
  it('supports FQN file sink expressions', () => {
    const ast = parse('java.nio.file.Files.readString(java.nio.file.Paths.get(user));')
    const index = new JavaPathGuardIndex(ast)
    assert.strictEqual(index.sinkType(calls(ast, 'readString')[0]), 'java.nio.file.Files')
  })
  it('walks cyclic parent links without depending on parser metadata', () => {
    const ast = parse('Path p=Paths.get(user);Files.readString(p);')
    walkJavaPathAst(ast, (node) => {
      node.parent = ast
    })
    const index = new JavaPathGuardIndex(ast)
    assert.strictEqual(index.safeArguments(calls(ast, 'readString')[0]).has(0), false)
  })
})

describe('Java path traversal guard: strict filename regex grammar', () => {
  for (const pattern of [
    '^[a-zA-Z0-9._-]+$',
    '^[A-Za-z0-9_-]+$',
    '^[a-z0-9_]{1,64}$',
    '^[A-Z0-9_-]{8}$',
    '^(?!.*\\.\\.)[a-zA-Z0-9._-]+$',
  ]) {
    it(`accepts ${pattern}`, () => assert.ok(strictJavaFilenameRegex(pattern)))
  }
  for (const pattern of [
    '^.*$',
    '^.+$',
    '^[^/]+$',
    '^[a-z/]+$',
    '^[a-z\\s]+$',
    '^[a-z\\\\]+$',
    '[a-z]+',
    '^[a-z]*$',
    '^[a-z]+$|.*',
    '(?i)^[a-z]+$',
    '^[-a-z/]+$',
  ]) {
    it(`does not prove ${pattern}`, () => assert.strictEqual(strictJavaFilenameRegex(pattern), undefined))
  }
})

describe('Java path traversal guard: registration and rules', () => {
  it('registers immediately after callchain_python', () => {
    const registry = JSON.parse(fs.readFileSync(path.join(root, 'resource/checker/checker-config.json'), 'utf8'))
    const index = registry.findIndex((entry: any) => entry.checkerId === checkerId)
    assert.ok(index > 0)
    assert.strictEqual(registry[index - 1].checkerId, 'callchain_python')
    assert.strictEqual(registry[index].checkerPath, 'checker/taint/java/java-path-traversal-guard-checker.ts')
  })
  it('is available by direct checker ID without adding a checker pack', () => {
    assert.ok(
      !fs.readFileSync(path.join(root, 'resource/checker/checker-pack-config.json'), 'utf8').includes(checkerId)
    )
  })
  it('ships only this checker ID in the example rules', () => assert.deepStrictEqual(example.checkerIds, [checkerId]))
  for (const sink of sinks) {
    it(`provides typed CWE-22 rule for ${sink.name}`, () => {
      const rule = example.sinks.FuncCallTaintSink.find((item: any) => item.fsig === sink.name)
      assert.ok(rule)
      assert.ok(rule.calleeType)
      assert.strictEqual(rule.attribute, 'CWE-22')
      assert.deepStrictEqual(rule.args, ['copy', 'move'].includes(sink.name) ? ['0', '1'] : ['0'])
    })
  }
})

describe('Java path traversal guard: checker hooks', () => {
  it('preserves constructor closures and overloads by AST identity, not matching text', () => {
    const Checker = require('../../src/checker/taint/java/java-path-traversal-guard-checker')
    const DefaultChecker = require('../../src/checker/taint/java/java-default-taint-checker')
    const ast = parse('new FileInputStream(user);', '', 'void check(String user){new FileWriter(user);}')
    const methods: JavaPathNode[] = []
    walkJavaPathAst(ast, (node) => {
      if (node.type === 'FunctionDefinition') methods.push(node)
    })
    const direct = { vtype: 'fclos', ast: { node: methods[0] } }
    const overloaded = { vtype: 'fclos', ast: { node: {} }, overloaded: [methods[1]] }
    const copy = { vtype: 'fclos', ast: { node: JSON.parse(JSON.stringify(methods[0])) } }
    const symbols = new Map([
      ['direct', direct],
      ['overloaded', overloaded],
      ['copy', copy],
    ])
    const analyzer = {
      fileManager: { fixture: { astNode: ast } },
      symbolTable: { getMap: () => symbols },
      pruneInfoMap: { matchSinkCacheMap: new Map() },
    }
    const checker = Object.assign(Object.create(Checker.prototype), { entryPoints: [] })
    const previous = DefaultChecker.prototype.prepareEntryPoints
    try {
      DefaultChecker.prototype.prepareEntryPoints = () => {}
      checker.prepareEntryPoints(analyzer, {})
    } finally {
      DefaultChecker.prototype.prepareEntryPoints = previous
    }
    assert.strictEqual(analyzer.pruneInfoMap.matchSinkCacheMap.get(direct), true)
    assert.strictEqual(analyzer.pruneInfoMap.matchSinkCacheMap.get(overloaded), true)
    assert.strictEqual(analyzer.pruneInfoMap.matchSinkCacheMap.has(copy), false)
  })

  it('filters a proven copy operand without modifying shared taint or original call arguments', () => {
    const Checker = require('../../src/checker/taint/java/java-path-traversal-guard-checker')
    const AbstractChecker = require('../../src/checker/taint/java/java-taint-abstract-checker')
    const ast = parse(`${base}${resolved}${reject}Files.copy(p,Paths.get(other));`)
    const index = new JavaPathGuardIndex(ast)
    const site = calls(ast, 'copy')[0]
    const originalValues = [{ taint: { marker: 'source' } }, { taint: { marker: 'destination' } }]
    const callInfo = {
      callArgs: { args: originalValues.map((value, index) => ({ value, index, kind: 'positional' })) },
    }
    const fclos = { rtype: {}, qid: 'original' }
    const checker = Object.assign(Object.create(Checker.prototype), { guardByNode: new WeakMap([[site, index]]) })
    const previous = AbstractChecker.prototype.checkByNameAndClassMatch
    let filtered: any
    try {
      AbstractChecker.prototype.checkByNameAndClassMatch = (_node: any, _fclos: any, info: any) => {
        filtered = info
        return true
      }
      assert.strictEqual(checker.checkByNameAndClassMatch(site, fclos, callInfo, {}, {}, {}, {}), true)
    } finally {
      AbstractChecker.prototype.checkByNameAndClassMatch = previous
    }
    assert.deepStrictEqual(
      filtered.callArgs.args.map((arg: any) => arg.index),
      [1]
    )
    assert.strictEqual(callInfo.callArgs.args.length, 2)
    assert.deepStrictEqual(originalValues, [{ taint: { marker: 'source' } }, { taint: { marker: 'destination' } }])
    assert.deepStrictEqual(fclos.rtype, {})
  })
})

interface LiveResult {
  name: string
  report: any
  summary: any
  output: string
}
const extraFixtures = [
  {
    name: 'canonicalSafe',
    safe: true,
    body: `${canonical}if(!p.startsWith(b+File.separator))return;new FileInputStream(p);`,
  },
  { name: 'siblingPrefix', safe: false, body: `${canonical}if(!p.startsWith(b))return;new FileInputStream(p);` },
  { name: 'weakReplace', safe: false, body: 'String p=user.replace("..", "");new FileInputStream(p);' },
  { name: 'weakContains', safe: false, body: 'if(user.contains(".."))return;new FileInputStream(user);' },
  { name: 'lateGuard', safe: false, body: `${base}${resolved}Files.readString(p);${reject}` },
  {
    name: 'nonterminatingGuard',
    safe: false,
    body: `${base}${resolved}if(!${containsPath})System.out.println("denied");Files.readString(p);`,
  },
  { name: 'reassignedGuard', safe: false, body: `${base}${resolved}${reject}p=Paths.get(other);Files.readString(p);` },
  {
    name: 'wrongVariable',
    safe: false,
    body: `${base}${resolved}Path q=Paths.get(other).toAbsolutePath().normalize();if(!q.startsWith(base.toAbsolutePath().normalize()))return;Files.readString(p);`,
  },
  { name: 'regexSafe', safe: true, body: `${basename}if(!${regex} || p.contains(".."))return;new FileInputStream(p);` },
  { name: 'basenameOnly', safe: false, body: `${basename}new FileInputStream(p);` },
  {
    name: 'setSafe',
    safe: true,
    body: `${basename}if(!Set.of("one.txt","two.txt").contains(p))return;new FileInputStream(p);`,
  },
  {
    name: 'mapSafe',
    safe: true,
    body: 'String p=Map.of("one","one.txt","two","two.txt").get(user);new FileInputStream(p);',
  },
  { name: 'uuidSafe', safe: true, body: 'String p=UUID.fromString(user).toString();new FileInputStream(p);' },
  {
    name: 'integerSafe',
    safe: true,
    body: 'String p=Integer.toString(Integer.parseInt(user));new FileInputStream(p);',
  },
  {
    name: 'switchSafe',
    safe: true,
    body: `${basename}switch(p){case "one.txt":break;case "two.txt":break;default:return;}new FileInputStream(p);`,
  },
  { name: 'copyUnsafeDestination', safe: false, body: `${base}${resolved}${reject}Files.copy(p,Paths.get(other));` },
  { name: 'moveUnsafeSource', safe: false, body: `${base}${resolved}${reject}Files.move(Paths.get(other),p);` },
]

function fixture(): string {
  const methods: string[] = []
  for (const sink of sinks) {
    methods.push(
      `@GetMapping("/unsafe_${sink.name}") public void unsafe_${sink.name}(String user) throws Exception { Path p=Paths.get(user); ${sink.code} }`
    )
    methods.push(
      `@GetMapping("/safe_${sink.name}") public void safe_${sink.name}(String user) throws Exception { ${base}${resolved}${reject}${sink.code} }`
    )
  }
  extraFixtures.forEach((test) =>
    methods.push(
      `@GetMapping("/${test.name}") public void ${test.name}(String user,String other) throws Exception { ${test.body} }`
    )
  )
  // Enum fixtures stay in parsed-AST tests: the upstream Java callgraph collector hangs on enums.
  return `${imports} class PathController { ${methods.join('\n')} }`
}

function signatures(report: any): string[] {
  return report.runs
    .flatMap((run: any) => run.results || [])
    .map((result: any) =>
      JSON.stringify({
        method: result.entrypoint.functionName,
        sink: result.sinkInfo,
        location: result.locations,
        flow: result.codeFlows,
      })
    )
    .sort()
}

describe('Java path traversal guard: live JavaAnalyzer and SpringAnalyzer CLI / SARIF 2.1.0', function () {
  this.timeout(180000)
  const runs: LiveResult[] = []

  before(() => {
    const artifactRoot = path.join(root, 'logs/pr39-validation-artifacts', `suite-${process.pid}-${Date.now()}`)
    const source = path.join(artifactRoot, 'source')
    fs.mkdirSync(source, { recursive: true })
    fs.writeFileSync(path.join(source, 'PathController.java'), fixture(), 'utf8')
    fs.writeFileSync(
      path.join(source, 'WildcardPaths.java'),
      `
      import java.nio.file.*; import java.io.*;
      import org.springframework.web.bind.annotation.GetMapping;
      class WildcardPaths {
        @GetMapping("/wildcardUnsafe") public void wildcardUnsafe(String user) throws Exception {
          Path p=Paths.get(user); Files.readString(p); new FileReader(p.toFile());
        }
        @GetMapping("/wildcardSafe") public void wildcardSafe(String user) throws Exception {
          ${base}${resolved}${reject}Files.readString(p);new FileReader(p.toFile());
        }
      }`,
      'utf8'
    )
    fs.writeFileSync(
      path.join(source, 'MainPaths.java'),
      `
      import java.nio.file.Paths; import java.nio.file.Files; import java.io.FileInputStream;
      class MainPaths {
        public static void main(String[] args) throws Exception {
          String user=args[0]; Files.readString(Paths.get(user)); new FileInputStream(user);
        }
      }`,
      'utf8'
    )
    for (const analyzer of ['JavaAnalyzer', 'SpringAnalyzer']) {
      for (const configured of [false, true]) {
        const name = `${analyzer}-${configured ? 'configured' : 'fallback'}`
        const reportDir = path.join(artifactRoot, name)
        const args = [
          '--require',
          'tsx/cjs',
          path.join(root, 'src/main.ts'),
          source,
          '--analyzer',
          analyzer,
          '--checkerIds',
          checkerId,
          '--report',
          reportDir,
          '--incremental',
          'force',
          '--intermediate-dir',
          `${reportDir}-cache`,
        ]
        if (configured) args.push('--ruleConfigFile', examplePath)
        const child = spawnSync(process.execPath, args, {
          cwd: root,
          encoding: 'utf8',
          timeout: 90000,
          maxBuffer: 16 * 1024 * 1024,
        })
        const output = `${child.stdout || ''}\n${child.stderr || ''}`
        fs.writeFileSync(path.join(artifactRoot, `${name}.log`), output, 'utf8')
        assert.ifError(child.error)
        assert.strictEqual(child.status, 0, output.slice(-12000))
        assert.ok(!/Error occur(?:r)?ed|Stack detail|no viable alternative/.test(output), output.slice(-16000))
        const sarifPath = path.join(reportDir, 'report.sarif')
        assert.ok(fs.existsSync(sarifPath), output.slice(-12000))
        runs.push({
          name,
          output,
          report: JSON.parse(fs.readFileSync(sarifPath, 'utf8')),
          summary: JSON.parse(fs.readFileSync(path.join(reportDir, 'scan_summary.json'), 'utf8')),
        })
      }
    }
  })

  for (const analyzer of ['JavaAnalyzer', 'SpringAnalyzer']) {
    it(`${analyzer}: exact configured/fallback finding and codeFlow parity`, () => {
      const fallback = runs.find((run) => run.name === `${analyzer}-fallback`)!
      const configured = runs.find((run) => run.name === `${analyzer}-configured`)!
      assert.ok(signatures(fallback.report).length > 0)
      assert.deepStrictEqual(signatures(configured.report), signatures(fallback.report))
      assert.ok(
        configured.output.includes('EntryPoint pruning is enabled'),
        'Configured mode must actually exercise pruning'
      )
    })
    it(`${analyzer}: covers Java main argument sources in both modes`, () => {
      for (const run of runs.filter((run) => run.name.startsWith(analyzer))) {
        const findings = run.report.runs[0].results.filter((result: any) => result.entrypoint.functionName === 'main')
        assert.ok(
          findings.some((result: any) => result.sinkInfo.sinkRule === 'readString'),
          run.name
        )
        assert.ok(
          findings.some((result: any) => result.sinkInfo.sinkRule === 'FileInputStream'),
          run.name
        )
      }
    })
    it(`${analyzer}: preserves wildcard-imported constructor and Files sinks during pruning`, () => {
      for (const run of runs.filter((run) => run.name.startsWith(analyzer))) {
        const findings = run.report.runs[0].results
        const wildcard = findings.filter((result: any) => result.entrypoint.functionName === 'wildcardUnsafe')
        assert.ok(
          wildcard.some((result: any) => result.sinkInfo.sinkRule === 'readString'),
          run.name
        )
        assert.ok(
          wildcard.some((result: any) => result.sinkInfo.sinkRule === 'FileReader'),
          run.name
        )
        assert.ok(!findings.some((result: any) => result.entrypoint.functionName === 'wildcardSafe'), run.name)
      }
    })
    it(`${analyzer}: copy and move retain only the unchecked operand's source trace`, () => {
      for (const run of runs.filter((run) => run.name.startsWith(analyzer))) {
        for (const result of run.report.runs[0].results.filter((result: any) =>
          ['copyUnsafeDestination', 'moveUnsafeSource'].includes(result.entrypoint.functionName)
        )) {
          const source = result.codeFlows[0].threadFlows[0].locations[0].location.physicalLocation.region.snippet
          assert.strictEqual(source.affectedNodeName, 'other', run.name)
        }
      }
    })
    for (const sink of sinks) {
      it(`${analyzer}: reports unguarded ${sink.name} in both modes and suppresses its normalized counterpart`, () => {
        for (const run of runs.filter((run) => run.name.startsWith(analyzer))) {
          const methods = run.report.runs[0].results.map((result: any) => result.entrypoint.functionName)
          assert.ok(methods.includes(`unsafe_${sink.name}`), `${run.name}: missing ${sink.name}`)
          assert.ok(!methods.includes(`safe_${sink.name}`), `${run.name}: safe ${sink.name} reported`)
        }
      })
    }
    for (const test of extraFixtures) {
      it(`${analyzer}: ${test.name} is ${test.safe ? 'suppressed' : 'reported'} in both modes`, () => {
        for (const run of runs.filter((run) => run.name.startsWith(analyzer))) {
          const methods = run.report.runs[0].results.map((result: any) => result.entrypoint.functionName)
          assert.strictEqual(methods.includes(test.name), !test.safe, run.name)
        }
      })
    }
    it(`${analyzer}: SARIF has physical sinks and continuous source-to-sink traces`, () => {
      for (const run of runs.filter((run) => run.name.startsWith(analyzer))) {
        assert.strictEqual(run.report.version, '2.1.0')
        if (run.report.$schema !== undefined) assert.ok(run.report.$schema.includes('sarif'))
        assert.strictEqual(run.report.runs.length, 1)
        assert.ok(run.report.runs[0].tool.driver.name)
        for (const result of run.report.runs[0].results) {
          const sink = result.locations[0].physicalLocation
          assert.ok(sink.region.startLine > 0)
          assert.ok(sink.nodeHash)
          assert.ok(/(?:PathController|WildcardPaths|MainPaths)\.java/.test(sink.artifactLocation.uri))
          assert.deepStrictEqual(result.sinkInfo.sinkAttribute, ['CWE-22'])
          const locations = result.codeFlows[0].threadFlows[0].locations
          assert.ok(locations.length >= 2)
          assert.ok(locations[0].location.physicalLocation.region.snippet.text.includes('SOURCE:'))
          assert.ok(locations[locations.length - 1].location.physicalLocation.region.snippet.text.includes('SINK:'))
          for (const location of locations) {
            assert.ok(location.location.physicalLocation.region.startLine > 0)
            assert.ok(location.location.physicalLocation.nodeHash)
          }
          assert.ok(result.callstack.some((frame: any) => frame.type === 0 && frame.nodeHash))
        }
      }
    })
  }
})
