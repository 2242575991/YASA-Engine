import * as ts from 'typescript'

export const CHECKER_ID = 'taint_flow_js_deser_xxe_guard'

export type SinkKind = 'deserialize' | 'yaml' | 'eval' | 'xml' | 'regexp'
export type Cwe = 'CWE-502' | 'CWE-611' | 'CWE-1333'

export interface GuardConfig {
  sourceRoots: string[]
  sourceCalls: string[]
  taintParameters: boolean
  sinks: { kind: SinkKind; cwe: Cwe; calls: string[] }[]
}

// Kept independent of the example JSON so installed/bundled checkers work without it.
export const DEFAULT_RULE_CONFIG: { checkerIds: string[]; deserXxeGuard: GuardConfig }[] = [
  {
    checkerIds: [CHECKER_ID],
    deserXxeGuard: {
      sourceRoots: ['req', 'request', 'ctx', 'context', 'process', 'location'],
      sourceCalls: ['request.text', 'request.json', 'req.param', 'ctx.get', 'process.stdin.read'],
      taintParameters: true,
      sinks: [
        {
          kind: 'deserialize',
          cwe: 'CWE-502',
          calls: [
            'node-serialize.unserialize',
            'serialize-to-js.deserialize',
            'cryo.parse',
            'funcster.deepDeserialize',
          ],
        },
        { kind: 'yaml', cwe: 'CWE-502', calls: ['js-yaml.load', 'js-yaml.loadAll', 'yaml.load'] },
        { kind: 'eval', cwe: 'CWE-502', calls: ['eval'] },
        {
          kind: 'xml',
          cwe: 'CWE-611',
          calls: [
            'libxmljs.parseXml',
            'libxmljs.parseXmlString',
            'libxmljs2.parseXml',
            'libxmljs2.parseXmlString',
            'xml2js.parseString',
            'xml2js.parseStringPromise',
            'fast-xml-parser.parse',
          ],
        },
        { kind: 'regexp', cwe: 'CWE-1333', calls: ['RegExp'] },
      ],
    },
  },
]

type Primitive = string | number | boolean | null | undefined

interface Value {
  sources: ts.Node[]
  finite?: Primitive[]
  symbol?: string
  escaped?: boolean
  fields?: Map<string, Value>
  items?: Value[]
  regex?: { pattern: string; flags: string }
  collection?: { kind: 'Set' | 'Map'; keys: Primitive[]; values: Value[] }
  parser?: { library: string; options: Value }
  receiver?: Value
}

export interface GuardFinding {
  cwe: Cwe
  kind: SinkKind
  call: string
  node: ts.CallExpression | ts.NewExpression
  source: ts.Node
  reason: string
}

const empty = (): Value => ({ sources: [] })
const literal = (value: Primitive): Value => ({ sources: [], finite: [value] })
const sourced = (node: ts.Node): Value => ({ sources: [node], fields: new Map() })
const unique = <T>(values: T[]): T[] => [...new Set(values)]
function allSources(value: Value, seen = new Set<Value>()): ts.Node[] {
  if (seen.has(value)) return []
  seen.add(value)
  return unique([
    ...value.sources,
    ...[...(value.fields?.values() ?? []), ...(value.items ?? [])].flatMap((field) => allSources(field, seen)),
  ])
}
const sources = (values: Value[]): ts.Node[] => unique(values.flatMap((value) => allSources(value)))
const safePattern = (value: Value): boolean =>
  allSources(value).length === 0 || value.escaped === true || value.finite !== undefined
const single = (value: Value): Primitive => (value.finite?.length === 1 ? value.finite[0] : undefined)

const BUILTINS: Record<string, string> = {
  RegExp: 'RegExp',
  Set: 'Set',
  Map: 'Map',
  Object: 'Object',
  JSON: 'JSON',
  eval: 'eval',
  yaml: 'js-yaml',
  libxmljs: 'libxmljs',
  libxmljs2: 'libxmljs2',
  xml2js: 'xml2js',
  cryo: 'cryo',
  funcster: 'funcster',
  lodash: 'lodash',
  _: 'lodash',
  escapeRegExp: 'lodash.escapeRegExp',
  escapeStringRegexp: 'escape-string-regexp',
  RE2: 're2',
}

const ESCAPERS = new Set(['escape-string-regexp', 'lodash.escapeRegExp', 'lodash/escapeRegExp', 'RegExp.escape'])
const SAFE_SCHEMAS = new Set(['JSON_SCHEMA', 'CORE_SCHEMA', 'FAILSAFE_SCHEMA'])
const XML_FLAGS = [
  'noent',
  'dtdload',
  'externalEntities',
  'resolveExternalEntities',
  'loadExternalDtd',
  'allowExternalEntities',
]

function unwrap(node: ts.Expression): ts.Expression {
  while (
    ts.isParenthesizedExpression(node) ||
    ts.isAsExpression(node) ||
    ts.isTypeAssertionExpression(node) ||
    ts.isNonNullExpression(node) ||
    ts.isSatisfiesExpression(node)
  )
    node = node.expression
  return node
}

function propertyName(node: ts.Node | undefined): string | undefined {
  if (!node) return undefined
  if (ts.isIdentifier(node) || ts.isStringLiteralLike(node) || ts.isNumericLiteral(node)) return node.text
  if (ts.isComputedPropertyName(node)) return propertyName(node.expression)
  return undefined
}

/** Inspect literal syntax only; never compile or execute a project-supplied regex. */
export function isCompleteRegexEscape(pattern: string, flags: string): boolean {
  if (!flags.includes('g') || !pattern.startsWith('[') || !pattern.endsWith(']')) return false
  const body = pattern.slice(1, -1)
  if (body.startsWith('^')) return false
  const covered = new Set<string>()
  for (let index = 0; index < body.length; index++) {
    let char = body[index]
    if (char === '\\') {
      char = body[++index]
      if (!char || /[a-zA-Z0-9]/.test(char)) return false
    } else if (char === '-') return false
    covered.add(char)
  }
  return [...'.*+?^${}()|[]\\'].every((char) => covered.has(char))
}

function cloneValue(value: Value, memo = new Map<Value, Value>()): Value {
  const cached = memo.get(value)
  if (cached) return cached
  const copy: Value = { ...value, sources: [...value.sources] }
  memo.set(value, copy)
  if (value.fields) copy.fields = new Map([...value.fields].map(([key, field]) => [key, cloneValue(field, memo)]))
  if (value.items) copy.items = value.items.map((item) => cloneValue(item, memo))
  if (value.collection)
    copy.collection = { ...value.collection, values: value.collection.values.map((item) => cloneValue(item, memo)) }
  if (value.parser) copy.parser = { ...value.parser, options: cloneValue(value.parser.options, memo) }
  if (value.receiver) copy.receiver = cloneValue(value.receiver, memo)
  return copy
}

type JoinMemo = Map<Value, Map<Value, Value>>

function joinValue(left: Value, right: Value, memo: JoinMemo = new Map()): Value {
  const cached = memo.get(left)?.get(right)
  if (cached) return cached
  const joined: Value = { sources: sources([left, right]) }
  if (!memo.has(left)) memo.set(left, new Map())
  memo.get(left)!.set(right, joined)
  if (left.finite && right.finite) joined.finite = unique([...left.finite, ...right.finite])
  if (left.symbol === right.symbol) joined.symbol = left.symbol
  if (safePattern(left) && safePattern(right)) joined.escaped = true
  if (left.regex && right.regex && left.regex.pattern === right.regex.pattern && left.regex.flags === right.regex.flags)
    joined.regex = left.regex
  if (left.fields || right.fields) {
    joined.fields = new Map()
    for (const key of unique([...(left.fields?.keys() ?? []), ...(right.fields?.keys() ?? [])])) {
      joined.fields.set(
        key,
        joinValue(
          left.fields?.get(key) ?? { sources: left.sources },
          right.fields?.get(key) ?? { sources: right.sources },
          memo
        )
      )
    }
  }
  if (
    left.collection &&
    right.collection &&
    left.collection.kind === right.collection.kind &&
    JSON.stringify(left.collection.keys) === JSON.stringify(right.collection.keys)
  ) {
    joined.collection = {
      ...left.collection,
      values: left.collection.values.map((item, index) => joinValue(item, right.collection!.values[index], memo)),
    }
  }
  if (left.parser && right.parser && left.parser.library === right.parser.library)
    joined.parser = {
      library: left.parser.library,
      options: joinValue(left.parser.options, right.parser.options, memo),
    }
  return joined
}

class Environment {
  frames: Map<string, Value>[] = [new Map()]

  get(name: string): Value | undefined {
    for (let index = this.frames.length - 1; index >= 0; index--)
      if (this.frames[index].has(name)) return this.frames[index].get(name)
    return undefined
  }

  set(name: string, value: Value, declare = false): void {
    if (!declare) {
      for (let index = this.frames.length - 1; index >= 0; index--) {
        if (this.frames[index].has(name)) {
          this.frames[index].set(name, value)
          return
        }
      }
    }
    this.frames[this.frames.length - 1].set(name, value)
  }

  fork(): Environment {
    const copy = new Environment()
    const memo = new Map<Value, Value>()
    copy.frames = this.frames.map(
      (frame) => new Map([...frame].map(([name, value]) => [name, cloneValue(value, memo)]))
    )
    return copy
  }

  merge(branches: Environment[]): void {
    if (branches.length === 1) {
      this.frames = branches[0].frames
      return
    }
    const first = branches[0]
    const memo: JoinMemo = new Map()
    this.frames = first.frames.map(
      (frame, index) =>
        new Map(
          [...frame].map(([name, value]) => [
            name,
            branches
              .slice(1)
              .reduce((acc, branch) => joinValue(acc, branch.frames[index]?.get(name) ?? empty(), memo), value),
          ])
        )
    )
  }
}

type Completion = 'normal' | 'return' | 'throw' | 'break' | 'continue'

/** A local, flow-sensitive AST analysis. Function parameters are conservative sources. */
class GuardAnalysis {
  readonly findings = new Map<string, GuardFinding>()

  constructor(
    readonly file: ts.SourceFile,
    readonly config: GuardConfig
  ) {}

  run(): GuardFinding[] {
    this.statements(this.file.statements, new Environment())
    return [...this.findings.values()].sort(
      (left, right) =>
        left.node.getStart(this.file) - right.node.getStart(this.file) || left.cwe.localeCompare(right.cwe)
    )
  }

  private member(object: Value, key: string, node: ts.Node): Value {
    const field = object.fields?.get(key)
    if (field) return field
    let symbol = object.symbol ? `${object.symbol}.${key}` : undefined
    if (object.parser) symbol = `${object.parser.library}.${key}`
    const value: Value = { sources: object.sources.length ? [object.sources[0]] : [], symbol, receiver: object }
    if (object.sources.length && !object.symbol) {
      object.fields ??= new Map()
      object.fields.set(key, value)
    }
    return value
  }

  private bind(name: ts.BindingName, value: Value, env: Environment, declare = true): void {
    if (ts.isIdentifier(name)) {
      env.set(name.text, value, declare)
      return
    }
    for (const [index, element] of name.elements.entries()) {
      if (!ts.isBindingElement(element)) continue
      let field = ts.isObjectBindingPattern(name)
        ? this.member(value, propertyName(element.propertyName ?? element.name) ?? '', element)
        : (value.items?.[index] ?? { sources: value.sources })
      if (element.dotDotDotToken) field = value
      if (element.initializer) field = joinValue(field, this.expression(element.initializer, env))
      this.bind(element.name, field, env, declare)
    }
  }

  private assign(target: ts.Expression, value: Value, env: Environment): void {
    target = unwrap(target)
    if (ts.isIdentifier(target)) {
      env.set(target.text, value)
      return
    }
    if (ts.isPropertyAccessExpression(target) || ts.isElementAccessExpression(target)) {
      const object = this.expression(target.expression, env)
      const key = ts.isPropertyAccessExpression(target)
        ? target.name.text
        : single(this.expression(target.argumentExpression, env))
      object.fields ??= new Map()
      if (typeof key === 'string' || typeof key === 'number') object.fields.set(String(key), value)
      else {
        object.fields.clear()
        object.sources = unique([...object.sources, ...value.sources, target])
      }
      object.collection = undefined
    } else if (ts.isArrayLiteralExpression(target)) {
      target.elements.forEach((item, index) => this.assign(item, value.items?.[index] ?? value, env))
    } else if (ts.isObjectLiteralExpression(target)) {
      for (const prop of target.properties) {
        if (ts.isShorthandPropertyAssignment(prop))
          this.assign(prop.name, this.member(value, prop.name.text, prop), env)
        else if (ts.isPropertyAssignment(prop))
          this.assign(prop.initializer, this.member(value, propertyName(prop.name) ?? '', prop), env)
      }
    }
  }

  private expression(original: ts.Expression | undefined, env: Environment): Value {
    if (!original) return literal(undefined)
    const node = unwrap(original)
    if (ts.isStringLiteralLike(node)) return literal(node.text)
    if (ts.isNumericLiteral(node)) return literal(Number(node.text))
    if (node.kind === ts.SyntaxKind.TrueKeyword) return literal(true)
    if (node.kind === ts.SyntaxKind.FalseKeyword) return literal(false)
    if (node.kind === ts.SyntaxKind.NullKeyword) return literal(null)
    if (ts.isIdentifier(node)) {
      const bound = env.get(node.text)
      if (bound) return bound
      if (node.text === 'undefined') return literal(undefined)
      if (this.config.sourceRoots.includes(node.text)) {
        const value = sourced(node)
        env.set(node.text, value)
        return value
      }
      return { sources: [], symbol: BUILTINS[node.text] }
    }
    if (ts.isRegularExpressionLiteral(node)) {
      const end = node.text.lastIndexOf('/')
      return { sources: [], regex: { pattern: node.text.slice(1, end), flags: node.text.slice(end + 1) } }
    }
    if (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) {
      const object = this.expression(node.expression, env)
      const key = ts.isPropertyAccessExpression(node)
        ? node.name.text
        : single(this.expression(node.argumentExpression, env))
      return key === undefined ? { sources: object.sources } : this.member(object, String(key), node)
    }
    if (ts.isObjectLiteralExpression(node)) {
      const value: Value = { sources: [], fields: new Map() }
      for (const prop of node.properties) {
        if (ts.isSpreadAssignment(prop)) {
          const spread = this.expression(prop.expression, env)
          if (spread.sources.length) {
            value.sources = sources([value, spread])
            // An unknown later spread can overwrite previously proven safe fields.
            for (const [key, old] of value.fields!) value.fields!.set(key, joinValue(old, { sources: spread.sources }))
          }
          for (const [key, field] of spread.fields ?? []) value.fields!.set(key, field)
        } else {
          const key = propertyName(prop.name)
          const field = ts.isPropertyAssignment(prop)
            ? this.expression(prop.initializer, env)
            : ts.isShorthandPropertyAssignment(prop)
              ? this.expression(prop.name, env)
              : empty()
          if (key !== undefined) value.fields!.set(key, field)
          else value.sources = unique([...value.sources, prop])
        }
      }
      return value
    }
    if (ts.isArrayLiteralExpression(node)) {
      const items = node.elements.map((item) => this.expression(ts.isSpreadElement(item) ? item.expression : item, env))
      return { sources: sources(items), items }
    }
    if (ts.isArrowFunction(node) || ts.isFunctionExpression(node)) {
      this.functionBody(node, env)
      return empty()
    }
    if (ts.isCallExpression(node) || ts.isNewExpression(node)) return this.call(node, env)
    if (ts.isConditionalExpression(node)) {
      this.expression(node.condition, env)
      const yes = env.fork()
      const no = env.fork()
      this.assume(node.condition, true, yes)
      this.assume(node.condition, false, no)
      const value = joinValue(this.expression(node.whenTrue, yes), this.expression(node.whenFalse, no))
      env.merge([yes, no])
      return value
    }
    if (ts.isBinaryExpression(node)) {
      const operator = node.operatorToken.kind
      if (operator >= ts.SyntaxKind.FirstAssignment && operator <= ts.SyntaxKind.LastAssignment) {
        const right = this.expression(node.right, env)
        const value =
          operator === ts.SyntaxKind.EqualsToken
            ? right
            : { sources: sources([this.expression(node.left, env), right]) }
        this.assign(node.left, value, env)
        return value
      }
      const left = this.expression(node.left, env)
      if (
        operator === ts.SyntaxKind.AmpersandAmpersandToken ||
        operator === ts.SyntaxKind.BarBarToken ||
        operator === ts.SyntaxKind.QuestionQuestionToken
      ) {
        const rightEnv = env.fork()
        const shortEnv = env.fork()
        if (operator !== ts.SyntaxKind.QuestionQuestionToken)
          this.assume(node.left, operator === ts.SyntaxKind.AmpersandAmpersandToken, rightEnv)
        const right = this.expression(node.right, rightEnv)
        env.merge([shortEnv, rightEnv])
        return joinValue(left, right)
      }
      const right = this.expression(node.right, env)
      if (operator === ts.SyntaxKind.CommaToken) return right
      if (operator === ts.SyntaxKind.PlusToken && left.finite?.length === 1 && right.finite?.length === 1) {
        const a = single(left)
        const b = single(right)
        if (typeof a === 'string' || typeof b === 'string') return literal(String(a) + String(b))
        if (typeof a === 'number' && typeof b === 'number') return literal(a + b)
      }
      return { sources: sources([left, right]) }
    }
    if (ts.isTemplateExpression(node)) {
      const values = node.templateSpans.map((span) => this.expression(span.expression, env))
      if (values.every((value) => value.finite?.length === 1))
        return literal(
          node.head.text +
            node.templateSpans.map((span, index) => String(single(values[index])) + span.literal.text).join('')
        )
      return { sources: sources(values) }
    }
    if (ts.isPrefixUnaryExpression(node) || ts.isPostfixUnaryExpression(node)) {
      const value = this.expression(node.operand, env)
      if (node.operator === ts.SyntaxKind.PlusPlusToken || node.operator === ts.SyntaxKind.MinusMinusToken)
        this.assign(node.operand, { sources: value.sources }, env)
      if (node.operator === ts.SyntaxKind.ExclamationToken && value.finite?.length === 1) return literal(!single(value))
      return { sources: value.sources }
    }
    if (ts.isAwaitExpression(node) || ts.isTypeOfExpression(node) || ts.isVoidExpression(node))
      return this.expression(node.expression, env)
    if (ts.isDeleteExpression(node)) {
      this.assign(node.expression, literal(undefined), env)
      return empty()
    }
    const children: Value[] = []
    ts.forEachChild(node, (child) => {
      if (ts.isExpression(child)) children.push(this.expression(child, env))
    })
    return { sources: sources(children) }
  }

  private call(node: ts.CallExpression | ts.NewExpression, env: Environment): Value {
    const callee = this.expression(node.expression, env)
    const args = (node.arguments ?? []).map((arg) => this.expression(arg, env))
    const name = callee.symbol ?? ''
    if (
      ts.isCallExpression(node) &&
      ts.isIdentifier(node.expression) &&
      node.expression.text === 'require' &&
      !env.get('require') &&
      args[0]?.finite?.length === 1 &&
      typeof single(args[0]) === 'string'
    )
      return { sources: [], symbol: String(single(args[0])) }
    const receiver = callee.receiver
    const method = ts.isPropertyAccessExpression(node.expression)
      ? node.expression.name.text
      : ts.isElementAccessExpression(node.expression)
        ? propertyName(node.expression.argumentExpression)
        : undefined

    if ((name === 'Set' || name === 'Map') && ts.isNewExpression(node)) {
      const items = args[0]?.items ?? []
      const keys = name === 'Set' ? items : items.map((item) => item.items?.[0] ?? empty())
      const values = name === 'Set' ? items : items.map((item) => item.items?.[1] ?? empty())
      const constant =
        (!args[0] || !!args[0].items) && keys.every((key) => key.sources.length === 0 && key.finite?.length === 1)
      return {
        sources: sources(args),
        collection: constant ? { kind: name, keys: keys.map(single), values } : undefined,
      }
    }
    if (name === 'xml2js.Parser' || name === 'fast-xml-parser.XMLParser') {
      return { sources: [], parser: { library: name.split('.')[0], options: args[0] ?? empty() } }
    }
    if (receiver?.collection) {
      if (method === 'get' && receiver.collection.kind === 'Map')
        return receiver.collection.values.reduce((acc, item) => joinValue(acc, item), literal(undefined))
      if (method === 'has') return { sources: sources(args) }
      if (method === 'add' || method === 'set' || method === 'delete' || method === 'clear') {
        receiver.sources = unique([...receiver.sources, ...sources(args)])
        receiver.collection = undefined
        return receiver
      }
    }
    if (ESCAPERS.has(name)) return { sources: sources(args), escaped: true }
    if (receiver && (method === 'replace' || method === 'replaceAll')) {
      const regex = args[0]?.regex
      if (
        regex &&
        isCompleteRegexEscape(regex.pattern, regex.flags) &&
        args[1]?.finite?.length === 1 &&
        single(args[1]) === '\\$&'
      )
        return { sources: receiver.sources, escaped: true }
    }
    if (name === 'Object.assign' && args[0]) {
      const target = args[0]
      target.fields ??= new Map()
      for (const value of args.slice(1)) {
        if (value.sources.length) {
          target.sources = sources([target, value])
          for (const [key, old] of target.fields) target.fields.set(key, joinValue(old, { sources: value.sources }))
        }
        for (const [key, field] of value.fields ?? []) target.fields.set(key, field)
      }
      return target
    }
    const options = receiver?.parser?.options ?? args[1] ?? empty()
    for (const sink of this.config.sinks) {
      if (!sink.calls.includes(name)) continue
      const payload = args[0] ?? empty()
      let reason = ''
      const payloadSources = allSources(payload)
      let origin = payloadSources[0]
      if (sink.kind === 'regexp') {
        if (!safePattern(payload))
          reason = 'Untrusted regular expression pattern lacks complete escaping or a finite allowlist'
      } else if (sink.kind === 'xml') {
        const flags = name.startsWith('libxmljs') ? ['noent', 'dtdload'] : XML_FLAGS
        const enabled = flags.find((flag) =>
          this.enabledOption(options.fields?.get(flag) ?? { sources: options.sources })
        )
        origin ??= options.sources[0] ?? flags.map((flag) => options.fields?.get(flag)?.sources[0]).find(Boolean)
        if (enabled && origin) reason = `External entity/DTD option ${enabled} is enabled or untrusted`
      } else if (payloadSources.length) {
        if (sink.kind === 'yaml') {
          const schema = options.fields?.get('schema')
          const schemaParts = schema?.symbol?.split('.') ?? []
          const safe =
            schemaParts.length === 2 && ['js-yaml', 'yaml'].includes(schemaParts[0]) && SAFE_SCHEMAS.has(schemaParts[1])
          if (!safe) reason = 'Untrusted YAML reaches a legacy unsafe/default schema'
        } else
          reason =
            sink.kind === 'eval'
              ? 'Untrusted input reaches eval-based deserialization'
              : 'Untrusted input reaches an executable deserializer'
      }
      if (reason && origin)
        this.findings.set(`${node.getStart(this.file)}:${sink.cwe}`, {
          cwe: sink.cwe,
          kind: sink.kind,
          call: name,
          node,
          source: origin,
          reason,
        })
    }
    if (this.config.sourceCalls.includes(name)) return sourced(node)
    // Unknown calls preserve source provenance. They cannot manufacture guard proofs.
    // Passing mutable options/collections to unknown code invalidates their contents.
    const known =
      this.config.sinks.some((sink) => sink.calls.includes(name)) ||
      ['JSON.parse', 'js-yaml.safeLoad', 'js-yaml.safeLoadAll', 're2', 'String', 'Number'].includes(name)
    if (!known)
      for (const arg of args)
        if (arg.fields || arg.collection) {
          arg.collection = undefined
          arg.fields?.clear()
          arg.sources = unique([...arg.sources, node])
        }
    return { sources: sources([...(receiver ? [receiver] : []), ...args]) }
  }

  private enabledOption(value: Value): boolean {
    return value.sources.length > 0 || !!value.finite?.some((item) => Boolean(item))
  }

  private assume(original: ts.Expression, truth: boolean, env: Environment): void {
    const node = unwrap(original)
    if (ts.isPrefixUnaryExpression(node) && node.operator === ts.SyntaxKind.ExclamationToken) {
      this.assume(node.operand, !truth, env)
      return
    }
    if (ts.isBinaryExpression(node)) {
      const op = node.operatorToken.kind
      if ((truth && op === ts.SyntaxKind.AmpersandAmpersandToken) || (!truth && op === ts.SyntaxKind.BarBarToken)) {
        this.assume(node.left, truth, env)
        this.assume(node.right, truth, env)
        return
      }
      if ((truth && op === ts.SyntaxKind.BarBarToken) || (!truth && op === ts.SyntaxKind.AmpersandAmpersandToken)) {
        const left = env.fork()
        const right = env.fork()
        this.assume(node.left, truth, left)
        this.assume(node.right, truth, right)
        env.merge([left, right])
        return
      }
      if (
        (truth && op === ts.SyntaxKind.EqualsEqualsEqualsToken) ||
        (!truth && op === ts.SyntaxKind.ExclamationEqualsEqualsToken)
      ) {
        for (const [target, constant] of [
          [node.left, node.right],
          [node.right, node.left],
        ]) {
          const value = this.expression(constant, env)
          if (value.sources.length === 0 && value.finite?.length === 1) {
            const current = this.expression(target, env)
            this.assign(target, { ...current, finite: value.finite }, env)
            return
          }
        }
      }
    }
    if (
      truth &&
      ts.isCallExpression(node) &&
      node.arguments.length === 1 &&
      (ts.isPropertyAccessExpression(node.expression) || ts.isElementAccessExpression(node.expression))
    ) {
      const callee = this.expression(node.expression, env)
      const method = ts.isPropertyAccessExpression(node.expression)
        ? node.expression.name.text
        : propertyName(node.expression.argumentExpression)
      const collection = callee.receiver?.collection
      if (method === 'has' && collection) {
        const target = node.arguments[0]
        this.assign(target, { ...this.expression(target, env), finite: collection.keys }, env)
      }
    }
  }

  private functionBody(node: ts.FunctionLikeDeclaration, outer: Environment): void {
    if (!node.body) return
    const env = outer.fork()
    env.frames.push(new Map())
    if (node.name && ts.isIdentifier(node.name)) env.set(node.name.text, empty(), true)
    for (const parameter of node.parameters)
      this.bind(parameter.name, this.config.taintParameters ? sourced(parameter) : empty(), env)
    if (ts.isBlock(node.body)) this.statements(node.body.statements, env)
    else this.expression(node.body, env)
  }

  private statements(nodes: ts.NodeArray<ts.Statement> | readonly ts.Statement[], env: Environment): Completion {
    // Predeclare local names so shadowed builtins/helpers never acquire trusted semantics.
    for (const node of nodes) {
      if (ts.isImportDeclaration(node) || ts.isImportEqualsDeclaration(node)) this.statement(node, env)
      if (ts.isFunctionDeclaration(node) && node.name) env.set(node.name.text, empty(), true)
      if (ts.isVariableStatement(node))
        for (const decl of node.declarationList.declarations) this.bind(decl.name, empty(), env)
      if (ts.isClassDeclaration(node) && node.name) env.set(node.name.text, empty(), true)
    }
    for (const node of nodes) {
      const status = this.statement(node, env)
      if (status !== 'normal') return status
    }
    return 'normal'
  }

  private statement(node: ts.Statement, env: Environment): Completion {
    if (ts.isBlock(node)) {
      env.frames.push(new Map())
      const status = this.statements(node.statements, env)
      env.frames.pop()
      return status
    }
    if (ts.isImportDeclaration(node)) {
      const library = ts.isStringLiteral(node.moduleSpecifier) ? node.moduleSpecifier.text : ''
      const clause = node.importClause
      if (clause?.name) env.set(clause.name.text, { sources: [], symbol: library }, true)
      const bindings = clause?.namedBindings
      if (bindings && ts.isNamespaceImport(bindings))
        env.set(bindings.name.text, { sources: [], symbol: library }, true)
      else if (bindings)
        for (const element of bindings.elements)
          env.set(
            element.name.text,
            { sources: [], symbol: `${library}.${element.propertyName?.text ?? element.name.text}` },
            true
          )
    } else if (
      ts.isImportEqualsDeclaration(node) &&
      ts.isExternalModuleReference(node.moduleReference) &&
      node.moduleReference.expression &&
      ts.isStringLiteral(node.moduleReference.expression)
    ) {
      env.set(node.name.text, { sources: [], symbol: node.moduleReference.expression.text }, true)
    } else if (ts.isVariableStatement(node)) {
      for (const declaration of node.declarationList.declarations)
        this.bind(declaration.name, this.expression(declaration.initializer, env), env)
    } else if (ts.isExpressionStatement(node)) this.expression(node.expression, env)
    else if (ts.isFunctionDeclaration(node)) this.functionBody(node, env)
    else if (ts.isClassDeclaration(node)) {
      for (const member of node.members)
        if (
          ts.isMethodDeclaration(member) ||
          ts.isConstructorDeclaration(member) ||
          ts.isGetAccessorDeclaration(member) ||
          ts.isSetAccessorDeclaration(member)
        )
          this.functionBody(member, env)
    } else if (ts.isIfStatement(node)) {
      this.expression(node.expression, env)
      const yes = env.fork()
      const no = env.fork()
      this.assume(node.expression, true, yes)
      this.assume(node.expression, false, no)
      const yesStatus = this.statement(node.thenStatement, yes)
      const noStatus = node.elseStatement ? this.statement(node.elseStatement, no) : 'normal'
      const branches = [yesStatus === 'normal' ? yes : undefined, noStatus === 'normal' ? no : undefined].filter(
        (branch): branch is Environment => !!branch
      )
      if (branches.length) env.merge(branches)
      else return yesStatus === noStatus ? yesStatus : 'return'
    } else if (ts.isSwitchStatement(node)) return this.switchStatement(node, env)
    else if (ts.isReturnStatement(node) || ts.isThrowStatement(node)) {
      this.expression(node.expression, env)
      return ts.isReturnStatement(node) ? 'return' : 'throw'
    } else if (ts.isBreakStatement(node)) return 'break'
    else if (ts.isContinueStatement(node)) return 'continue'
    else if (
      ts.isForStatement(node) ||
      ts.isForOfStatement(node) ||
      ts.isForInStatement(node) ||
      ts.isWhileStatement(node) ||
      ts.isDoStatement(node)
    ) {
      this.loop(node, env)
    } else if (ts.isTryStatement(node)) {
      const body = env.fork()
      const caught = env.fork()
      const bodyStatus = this.statement(node.tryBlock, body)
      let catchStatus: Completion = 'throw'
      if (node.catchClause) {
        caught.frames.push(new Map())
        if (node.catchClause.variableDeclaration)
          this.bind(node.catchClause.variableDeclaration.name, sourced(node.catchClause), caught)
        catchStatus = this.statements(node.catchClause.block.statements, caught)
        caught.frames.pop()
      }
      const live = [bodyStatus === 'normal' ? body : undefined, catchStatus === 'normal' ? caught : undefined].filter(
        (branch): branch is Environment => !!branch
      )
      env.merge(live.length ? live : [body, caught])
      if (node.finallyBlock) {
        const finalStatus = this.statement(node.finallyBlock, env)
        if (finalStatus !== 'normal') return finalStatus
      }
      if (!live.length) return bodyStatus
    } else if (ts.isLabeledStatement(node)) this.statement(node.statement, env)
    else if (ts.isExportAssignment(node)) this.expression(node.expression, env)
    return 'normal'
  }

  private switchStatement(node: ts.SwitchStatement, env: Environment): Completion {
    this.expression(node.expression, env)
    const exits: Environment[] = []
    const clauses = node.caseBlock.clauses
    if (!clauses.some(ts.isDefaultClause)) exits.push(env.fork())
    for (let index = 0; index < clauses.length; index++) {
      const branch = env.fork()
      const start = clauses[index]
      if (ts.isCaseClause(start)) {
        const constant = this.expression(start.expression, branch)
        if (constant.sources.length === 0 && constant.finite?.length === 1)
          this.assign(node.expression, { ...this.expression(node.expression, branch), finite: constant.finite }, branch)
      }
      let status: Completion = 'normal'
      for (let next = index; next < clauses.length && status === 'normal'; next++)
        status = this.statements(clauses[next].statements, branch)
      if (status === 'normal' || status === 'break') exits.push(branch)
    }
    if (!exits.length) return 'return'
    env.merge(exits)
    return 'normal'
  }

  private loop(
    node: ts.ForStatement | ts.ForOfStatement | ts.ForInStatement | ts.WhileStatement | ts.DoStatement,
    env: Environment
  ): void {
    if (ts.isForStatement(node) && node.initializer) {
      if (ts.isVariableDeclarationList(node.initializer))
        for (const decl of node.initializer.declarations)
          this.bind(decl.name, this.expression(decl.initializer, env), env)
      else this.expression(node.initializer, env)
    }
    const zero = env.fork()
    const body = env.fork()
    // Kill loop-carried guard facts before visiting a body; a later iteration may
    // observe a write after a sink. This avoids trusting the first iteration only.
    const invalidate = (child: ts.Node): void => {
      if (ts.isFunctionLike(child)) return
      if (
        ts.isBinaryExpression(child) &&
        child.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
        child.operatorToken.kind <= ts.SyntaxKind.LastAssignment
      )
        this.assign(child.left, sourced(child), body)
      if (
        (ts.isPrefixUnaryExpression(child) || ts.isPostfixUnaryExpression(child)) &&
        (child.operator === ts.SyntaxKind.PlusPlusToken || child.operator === ts.SyntaxKind.MinusMinusToken)
      )
        this.assign(child.operand, sourced(child), body)
      ts.forEachChild(child, invalidate)
    }
    invalidate(node.statement)
    if (ts.isForOfStatement(node) || ts.isForInStatement(node)) {
      const value = this.expression(node.expression, body)
      if (ts.isVariableDeclarationList(node.initializer))
        for (const decl of node.initializer.declarations) this.bind(decl.name, value, body)
      else this.assign(node.initializer, value, body)
    } else {
      const condition = ts.isForStatement(node) ? node.condition : node.expression
      if (condition) {
        this.expression(condition, body)
        this.assume(condition, true, body)
      }
    }
    this.statement(node.statement, body)
    if (ts.isForStatement(node) && node.incrementor) this.expression(node.incrementor, body)
    env.merge([zero, body])
  }
}

export function analyzeGuardSource(
  source: string,
  filename = 'input.js',
  config: GuardConfig = DEFAULT_RULE_CONFIG[0].deserXxeGuard
): { file: ts.SourceFile; findings: GuardFinding[] } {
  const file = ts.createSourceFile(
    filename,
    source,
    ts.ScriptTarget.Latest,
    true,
    /\.[cm]?tsx?$/.test(filename) ? ts.ScriptKind.TS : ts.ScriptKind.JS
  )
  return { file, findings: new GuardAnalysis(file, config).run() }
}
