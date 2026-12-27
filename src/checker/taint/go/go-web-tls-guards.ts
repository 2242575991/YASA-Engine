/** Checker-local Go UAST analysis. Proofs belong to value versions and live paths. */
export interface GoWebNode {
  type: string
  [key: string]: any
}

export interface GoWebSinkRule {
  fsig: string
  calleeType: string
  args: string[]
  attribute: 'CWE-601' | 'CWE-79' | 'CWE-295'
  header?: string
  responseWriter?: boolean
}

interface Fact {
  key: string
  typeName?: string
  packageName?: string
  constant?: string | boolean | number
  source?: GoWebNode
  htmlSafe?: boolean
  redirectSafe?: boolean
  mapKey?: string
  predicate?: Proof
  tuple?: Fact[]
}

type Proof = Map<string, Set<string>>
interface ConstantMap {
  values: Map<string, Fact>
  valid: boolean
}
interface Flow {
  env: Map<string, Fact>
  proofs: Proof
  urls: Map<string, string>
  maps: Map<string, ConstantMap>
}

export interface GoWebSink {
  node: GoWebNode
  rule: GoWebSinkRule
  argument: GoWebNode
  index: number
  safe: boolean
  source?: GoWebNode
  staticTrue?: boolean
  functionNode?: GoWebNode
}

const emptyFlow = (): Flow => ({ env: new Map(), proofs: new Map(), urls: new Map(), maps: new Map() })
const cloneFlow = (flow: Flow): Flow => ({
  env: new Map(flow.env),
  proofs: new Map([...flow.proofs].map(([key, values]) => [key, new Set(values)])),
  urls: new Map(flow.urls),
  maps: new Map([...flow.maps].map(([key, map]) => [key, { valid: map.valid, values: new Map(map.values) }])),
})

/** Go's parser preserves quotes on STRING literals, but not on import paths. */
export function goWebLiteral(node?: GoWebNode): string | number | boolean | undefined {
  if (!node) return undefined
  if (node.type === 'Identifier' && ['true', 'false'].includes(node.name)) return node.name === 'true'
  if (node.type !== 'Literal') return undefined
  const value = node.value
  if (typeof value !== 'string') return value
  if (value.startsWith('`') && value.endsWith('`')) return value.slice(1, -1).replace(/\r/g, '')
  if (value.startsWith('"')) {
    try {
      return JSON.parse(value)
    } catch {
      return undefined
    }
  }
  if (['INT', 'FLOAT'].includes(node.literalType)) return Number(value)
  return value
}

function unwrap(node?: GoWebNode): GoWebNode | undefined {
  if (node?.type === 'Sequence' && node.expressions?.length === 1) return unwrap(node.expressions[0])
  return node
}

function combineProof(a: Proof, b: Proof, conjunction: boolean): Proof {
  const result: Proof = new Map()
  for (const key of new Set([...a.keys(), ...b.keys()])) {
    const left = a.get(key)
    const right = b.get(key)
    if (left && right) {
      const checks = /^(?:prefix|not-prefix|not-contains):/.test(key)
      result.set(key, new Set(conjunction !== checks ? [...left].filter((v) => right.has(v)) : [...left, ...right]))
    } else if (conjunction) {
      result.set(key, new Set(left || right))
    }
  }
  return result
}

/** No text matching: aliases, receiver types, assignments and branch exits use real UAST. */
export class GoWebTlsGuards {
  readonly sinks = new Map<GoWebNode, GoWebSink[]>()
  readonly sources = new Set<GoWebNode>()
  private counter = 0
  private currentFunction?: GoWebNode

  constructor(private readonly rules: GoWebSinkRule[]) {}

  private fresh(extra: Partial<Fact> = {}): Fact {
    return { key: `v${++this.counter}`, ...extra }
  }

  analyze(unit: GoWebNode): void {
    const global = emptyFlow()
    const functions: GoWebNode[] = []
    for (const node of unit.body || []) {
      if (node.type === 'FunctionDefinition') functions.push(node)
      else if (node.type === 'ClassDefinition') {
        for (const child of node.body?.body || node.body || []) {
          if (child.type === 'FunctionDefinition') functions.push(child)
        }
      } else this.statement(node, global)
    }
    for (const fn of functions) this.analyzeFunction(fn, global)
  }

  private analyzeFunction(fn: GoWebNode, outer: Flow): void {
    const previous = this.currentFunction
    this.currentFunction = fn
    const flow = cloneFlow(outer)
    flow.proofs.clear()
    for (const param of fn.parameters || []) {
      const id = param.id || param
      if (id.name) flow.env.set(id.name, this.fresh({ typeName: this.typeName(param.varType, flow) }))
    }
    this.statement(fn.body, flow)
    this.currentFunction = previous
  }

  private typeName(node: GoWebNode | undefined, flow: Flow): string | undefined {
    if (!node) return undefined
    if (['PointerType', 'ReferenceExpression', 'DereferenceExpression'].includes(node.type)) {
      return this.typeName(node.element || node.argument, flow)
    }
    if (node.type === 'Identifier') return flow.env.get(node.name)?.typeName || node.name
    if (node.type === 'MemberAccess') {
      const object = this.evaluate(node.object, flow)
      return object.packageName ? `${object.packageName}.${node.property?.name}` : undefined
    }
    return undefined
  }

  private merged(facts: Fact[], extra: Partial<Fact> = {}): Fact {
    return this.fresh({ source: facts.find((f) => f.source)?.source, ...extra })
  }

  private safe(fact: Fact, cwe: GoWebSinkRule['attribute'], flow: Flow): boolean {
    if (fact.constant !== undefined) return cwe !== 'CWE-295' || fact.constant === false
    if (cwe === 'CWE-295') return false
    if (flow.proofs.get(fact.key)?.size) return true
    if (cwe === 'CWE-79') return fact.htmlSafe === true
    if (fact.redirectSafe) return true
    for (const [url, input] of flow.urls) {
      if (fact.key !== url && fact.key !== input) continue
      const is = (field: string, values: string[]) => {
        const allowed = flow.proofs.get(`${url}.${field}`)
        return !!allowed?.size && [...allowed].every((v) => values.includes(v))
      }
      if (is('Scheme', ['http', 'https']) && flow.proofs.get(`${url}.Hostname`)?.size) return true
      if (
        is('Scheme', ['']) &&
        is('Host', ['']) &&
        flow.proofs.get(`prefix:${url}.Path`)?.has('/') &&
        flow.proofs.get(`not-prefix:${url}.Path`)?.has('//') &&
        flow.proofs.get(`not-contains:${url}.Path`)?.has('\\')
      )
        return true
    }
    return false
  }

  private record(
    node: GoWebNode,
    rule: GoWebSinkRule,
    argument: GoWebNode,
    index: number,
    fact: Fact,
    flow: Flow
  ): void {
    const safe = this.safe(fact, rule.attribute, flow)
    const existing = this.sinks.get(node) || []
    const previous = existing.find((sink) => sink.index === index && sink.rule === rule)
    if (previous) {
      previous.safe &&= safe
      previous.source ||= fact.source
      previous.staticTrue ||= fact.constant === true
    } else {
      existing.push({
        node: node.loc?.sourcefile && node.loc?.start?.line > 0 ? node : { ...node, loc: argument.loc },
        rule,
        argument,
        index,
        safe,
        source: fact.source,
        staticTrue: fact.constant === true,
        functionNode: this.currentFunction,
      })
    }
    this.sinks.set(node, existing)
  }

  private invalidate(fact: Fact, flow: Flow): void {
    if (fact.mapKey) {
      const map = flow.maps.get(fact.mapKey)
      if (map) map.valid = false
    }
    flow.urls.delete(fact.key)
    for (const key of flow.proofs.keys()) {
      if (key === fact.key || key.startsWith(`${fact.key}.`) || key.includes(`:${fact.key}.`)) flow.proofs.delete(key)
    }
  }

  private assign(left: GoWebNode, value: Fact, flow: Flow, declaration: boolean): void {
    if (left.type === 'TupleExpression') {
      left.elements.forEach((id: GoWebNode, i: number) =>
        this.assign(id, value.tuple?.[i] || (i === 0 ? value : this.fresh()), flow, declaration)
      )
    } else if (left.type === 'Identifier') {
      if (left.name !== '_') flow.env.set(left.name, value)
    } else if (left.type === 'MemberAccess') {
      const object = this.evaluate(left.object, flow)
      const key = goWebLiteral(left.property)
      const map = object.mapKey && flow.maps.get(object.mapKey)
      if (map) {
        if (typeof key === 'string' && value.constant !== undefined) map.values.set(key, value)
        else map.valid = false
      }
      if (!map) this.invalidate(object, flow)
    }
  }

  private evaluate(node: GoWebNode | undefined, flow: Flow): Fact {
    if (!node) return this.fresh()
    const literal = goWebLiteral(node)
    if (literal !== undefined) return this.fresh({ constant: literal, htmlSafe: true, redirectSafe: true })
    switch (node.type) {
      case 'Identifier':
        return flow.env.get(node.name) || this.fresh()
      case 'ImportExpression':
        return this.fresh({ packageName: String(goWebLiteral(node.from)) })
      case 'VariableDeclaration': {
        const value = node.init
          ? this.evaluate(node.init, flow)
          : this.fresh({ typeName: this.typeName(node.varType, flow) })
        this.assign(node.id, value, flow, true)
        // uast4go uses the final path segment for unaliased /vN imports.
        if (value.packageName && /^v\d+$/.test(node.id?.name)) {
          const conventional =
            value.packageName === 'github.com/labstack/echo/v4'
              ? 'echo'
              : value.packageName === 'github.com/gofiber/fiber/v2'
                ? 'fiber'
                : undefined
          if (conventional && !flow.env.has(conventional)) flow.env.set(conventional, value)
        }
        return value
      }
      case 'AssignmentExpression': {
        let value = this.evaluate(node.right, flow)
        if (node.operator !== '=' && node.operator !== ':=')
          value = this.merged([this.evaluate(node.left, flow), value])
        if (node.left?.property?.name === 'InsecureSkipVerify') {
          const object = this.evaluate(node.left.object, flow)
          if (object.typeName === 'crypto/tls.Config') {
            for (const rule of this.rules.filter((r) => r.attribute === 'CWE-295'))
              this.record(node, rule, node.right, -1, value, flow)
          }
        }
        this.assign(node.left, value, flow, false)
        return value
      }
      case 'Sequence': {
        let value = this.fresh()
        for (const expression of node.expressions || []) value = this.evaluate(expression, flow)
        return value
      }
      case 'ReferenceExpression':
      case 'DereferenceExpression':
        return this.evaluate(node.argument, flow)
      case 'NewExpression': {
        const value = this.fresh({ typeName: this.typeName(node.callee, flow) })
        if (node.callee?.type === 'MapType') {
          value.mapKey = value.key
          flow.maps.set(value.key, { valid: true, values: new Map() })
        }
        return value
      }
      case 'MemberAccess': {
        const object = this.evaluate(node.object, flow)
        const property = node.property?.name
        if (object.typeName === 'net/http.Request' && property === 'URL') this.sources.add(node)
        if (object.packageName === 'os' && property === 'Args') {
          this.sources.add(node)
          return this.fresh({ source: node })
        }
        const map = object.mapKey && flow.maps.get(object.mapKey)
        if (map) {
          const index = this.evaluate(node.property, flow)
          const entries = [...map.values.entries()]
          if (map.valid && entries.length) {
            const predicate: Proof = new Map([
              [index.key, new Set(entries.filter(([, value]) => value.constant === true).map(([key]) => key))],
            ])
            const membership: Proof = new Map([[index.key, new Set(entries.map(([key]) => key))]])
            const constant = index.constant !== undefined && map.values.get(String(index.constant))
            const result = constant || this.fresh({ htmlSafe: true, redirectSafe: true })
            return { ...result, predicate, tuple: [result, this.fresh({ predicate: membership })] }
          }
          return this.merged([index, ...map.values.values()])
        }
        return this.fresh({
          key: `${object.key}.${property || '[]'}`,
          source: object.source || (object.typeName === 'net/http.Request' && property === 'URL' ? node : undefined),
          typeName: object.packageName
            ? `${object.packageName}.${property}`
            : object.typeName === 'net/http.Request' && property === 'URL'
              ? 'net/url.URL'
              : undefined,
        })
      }
      case 'CallExpression':
        return this.call(node, flow)
      case 'BinaryExpression': {
        const left = this.evaluate(node.left, flow)
        const right = this.evaluate(node.right, flow)
        if (left.constant !== undefined && right.constant !== undefined) {
          if (node.operator === '==') return this.fresh({ constant: left.constant === right.constant })
          if (node.operator === '!=') return this.fresh({ constant: left.constant !== right.constant })
          if (typeof left.constant === 'boolean' && typeof right.constant === 'boolean') {
            if (node.operator === '&&') return this.fresh({ constant: left.constant && right.constant })
            if (node.operator === '||') return this.fresh({ constant: left.constant || right.constant })
          }
        }
        if (node.operator === '+' && typeof left.constant === 'string' && typeof right.constant === 'string') {
          return this.fresh({ constant: left.constant + right.constant })
        }
        return this.merged([left, right], {
          htmlSafe: [left, right].every((f) => f.constant !== undefined || f.htmlSafe === true),
        })
      }
      case 'UnaryExpression': {
        const value = this.evaluate(node.argument, flow)
        if (node.operator === '!' && typeof value.constant === 'boolean')
          return this.fresh({ constant: !value.constant })
        return this.merged([value])
      }
      case 'CastExpression':
        return this.evaluate(node.expression || node.argument, flow)
      case 'FunctionDefinition':
        this.analyzeFunction(node, flow)
        return this.fresh()
      default:
        return this.fresh()
    }
  }

  private call(node: GoWebNode, flow: Flow): Fact {
    const callee = node.callee
    const object = callee?.type === 'MemberAccess' ? this.evaluate(callee.object, flow) : this.fresh()
    const method = callee?.property?.name || callee?.name
    const args: GoWebNode[] = node.arguments || []
    const values = args.map((arg) => this.evaluate(arg, flow))
    const owner = object.packageName || object.typeName
    const signature = `${owner}.${method}`
    for (const rule of this.rules) {
      if (rule.attribute === 'CWE-295' || rule.fsig !== method || rule.calleeType !== owner) continue
      if (rule.responseWriter && values[0]?.typeName !== 'net/http.ResponseWriter') continue
      if (
        rule.header &&
        typeof values[0]?.constant === 'string' &&
        values[0].constant.toLowerCase() !== rule.header.toLowerCase()
      )
        continue
      const indices = rule.args.includes('*') ? values.map((_, i) => i).filter((i) => i > 0) : rule.args.map(Number)
      for (const i of indices) if (values[i]) this.record(node, rule, args[i], i, values[i], flow)
    }
    if (signature === 'net/url.Parse' || signature === 'net/url.ParseRequestURI') {
      const parsed = this.merged(values, { typeName: 'net/url.URL' })
      if (values[0]) flow.urls.set(parsed.key, values[0].key)
      return { ...parsed, tuple: [parsed, this.fresh()] }
    }
    if (object.typeName === 'net/url.URL' && ['Hostname', 'String'].includes(method)) {
      return { ...object, key: method === 'String' ? object.key : `${object.key}.Hostname`, typeName: 'string' }
    }
    if (signature === 'net/http.ResponseWriter.Header') return this.fresh({ typeName: 'net/http.Header' })
    const webSource =
      (object.typeName === 'net/http.Request' &&
        ['FormValue', 'PostFormValue', 'Referer', 'UserAgent'].includes(method)) ||
      (object.typeName === 'net/url.URL' && method === 'Query') ||
      (object.typeName === 'net/url.Values' && method === 'Get') ||
      ([
        'github.com/gin-gonic/gin.Context',
        'github.com/labstack/echo/v4.Context',
        'github.com/gofiber/fiber/v2.Ctx',
      ].includes(owner || '') &&
        ['Query', 'DefaultQuery', 'PostForm', 'FormValue', 'Param', 'Get', 'QueryParam'].includes(method))
    if (webSource) {
      this.sources.add(node)
      return this.fresh({
        source: node,
        typeName: method === 'Query' && object.typeName === 'net/url.URL' ? 'net/url.Values' : 'string',
      })
    }
    if (
      [
        'html.EscapeString',
        'html/template.HTMLEscapeString',
        'net/url.QueryEscape',
        'strconv.Atoi',
        'strconv.ParseInt',
      ].includes(signature)
    ) {
      const result = this.merged(values, { htmlSafe: true })
      return { ...result, tuple: [result, this.fresh()] }
    }
    if (
      object.packageName === 'github.com/microcosm-cc/bluemonday' &&
      ['UGCPolicy', 'StrictPolicy', 'NewPolicy'].includes(method)
    ) {
      return this.fresh({ typeName: 'github.com/microcosm-cc/bluemonday.Policy' })
    }
    if (object.typeName === 'github.com/microcosm-cc/bluemonday.Policy' && method === 'Sanitize')
      return this.merged(values, { htmlSafe: true })
    if (object.packageName === 'fmt' && ['Sprint', 'Sprintf', 'Sprintln'].includes(method)) {
      return this.merged(values, { htmlSafe: values.every((v) => v.constant !== undefined || v.htmlSafe === true) })
    }
    const knownRead =
      ['strings', 'regexp', 'html/template', 'html', 'net/url', 'strconv', 'fmt', 'io', 'net/http'].includes(
        object.packageName || ''
      ) || this.rules.some((rule) => rule.calleeType === owner && rule.fsig === method)
    if (!knownRead) for (const value of values) this.invalidate(value, flow)
    return this.merged([...values, object])
  }

  private condition(node: GoWebNode | undefined, truth: boolean, flow: Flow): Proof {
    node = unwrap(node)
    if (!node) return new Map()
    if (node.type === 'UnaryExpression' && node.operator === '!') return this.condition(node.argument, !truth, flow)
    if (node.type === 'BinaryExpression') {
      if (['&&', '||'].includes(node.operator)) {
        return combineProof(
          this.condition(node.left, truth, flow),
          this.condition(node.right, truth, flow),
          (node.operator === '&&') === truth
        )
      }
      if ((node.operator === '==') === truth && ['==', '!='].includes(node.operator)) {
        const left = this.evaluate(node.left, flow)
        const right = this.evaluate(node.right, flow)
        if (typeof right.constant === 'string') return new Map([[left.key, new Set([right.constant])]])
        if (typeof left.constant === 'string') return new Map([[right.key, new Set([left.constant])]])
        if (right.constant === true) return left.predicate || new Map()
      }
    }
    if (node.type === 'CallExpression' && node.callee?.type === 'MemberAccess') {
      const object = this.evaluate(node.callee.object, flow)
      const method = node.callee.property?.name
      const args = node.arguments || []
      const value = this.evaluate(args[0], flow)
      const pattern = goWebLiteral(args[1])
      if (object.packageName === 'strings' && typeof pattern === 'string') {
        if (method === 'HasPrefix')
          return new Map([[`${truth ? 'prefix' : 'not-prefix'}:${value.key}`, new Set([pattern])]])
        if (method === 'Contains' && !truth) return new Map([[`not-contains:${value.key}`, new Set([pattern])]])
      }
    }
    const value = this.evaluate(node, flow)
    return truth ? value.predicate || new Map() : new Map()
  }

  private join(flows: Array<Flow | undefined>): Flow | undefined {
    const live = flows.filter((f): f is Flow => !!f)
    if (!live.length) return undefined
    const result = cloneFlow(live[0])
    for (const other of live.slice(1)) {
      result.proofs = combineProof(result.proofs, other.proofs, false)
      for (const [name, value] of result.env) {
        const right = other.env.get(name)
        if (!right) result.env.delete(name)
        else if (right.key !== value.key) {
          result.env.set(
            name,
            this.merged([value, right], {
              constant: value.constant === right.constant ? value.constant : undefined,
              typeName: value.typeName === right.typeName ? value.typeName : undefined,
              htmlSafe: [value, right].every((v) => v.constant !== undefined || v.htmlSafe === true),
              redirectSafe: [value, right].every((v) => v.constant !== undefined || v.redirectSafe === true),
            })
          )
        }
      }
      for (const [url, input] of result.urls) if (other.urls.get(url) !== input) result.urls.delete(url)
      for (const [key, map] of result.maps) {
        const right = other.maps.get(key)
        if (
          !right?.valid ||
          right.values.size !== map.values.size ||
          [...map.values].some(([k, v]) => right.values.get(k)?.constant !== v.constant)
        )
          map.valid = false
      }
    }
    return result
  }

  private block(node: GoWebNode, flow: Flow): Flow | undefined {
    const shadowed = new Map<string, Fact | undefined>()
    let live: Flow | undefined = flow
    for (const statement of node.body || []) {
      if (!live) break
      if (statement.type === 'VariableDeclaration') {
        const ids = statement.id?.elements || [statement.id]
        for (const id of ids) if (id?.name && !shadowed.has(id.name)) shadowed.set(id.name, flow.env.get(id.name))
      }
      live = this.statement(statement, live)
    }
    if (live)
      for (const [name, previous] of shadowed) {
        if (previous) live.env.set(name, previous)
        else live.env.delete(name)
      }
    return live
  }

  private statement(node: GoWebNode | undefined, flow: Flow): Flow | undefined {
    if (!node) return flow
    if (node.type === 'ScopedStatement') return this.block(node, flow)
    if (node.type === 'ReturnStatement') {
      this.evaluate(node.argument || node.expression, flow)
      return undefined
    }
    if (node.type === 'IfStatement') {
      if (node.init) this.evaluate(node.init, flow)
      this.evaluate(node.test, flow)
      const yes = cloneFlow(flow)
      const no = cloneFlow(flow)
      yes.proofs = combineProof(yes.proofs, this.condition(node.test, true, flow), true)
      no.proofs = combineProof(no.proofs, this.condition(node.test, false, flow), true)
      return this.join([this.statement(node.consequent, yes), this.statement(node.alternative, no)])
    }
    if (node.type === 'SwitchStatement') {
      const discriminant = this.evaluate(node.discriminant, flow)
      const branches: Array<Flow | undefined> = []
      let hasDefault = false
      const hasFallthrough = (n: any): boolean =>
        n &&
        typeof n === 'object' &&
        (n.type === 'FallthroughStatement' ||
          n.type === 'FallThroughStatement' ||
          Object.entries(n).some(
            ([k, v]) =>
              !['parent', 'loc', '_meta'].includes(k) && (Array.isArray(v) ? v.some(hasFallthrough) : hasFallthrough(v))
          ))
      const fallthrough = hasFallthrough(node)
      for (const clause of node.cases || []) {
        const branch = cloneFlow(flow)
        if (!clause.test || clause.test.type === 'Noop') hasDefault = true
        else {
          const literals = (test: GoWebNode): Array<string | number | boolean | undefined> =>
            test.type === 'BinaryExpression' && test.operator === '||'
              ? [...literals(test.left), ...literals(test.right)]
              : [goWebLiteral(test)]
          const values = literals(clause.test)
          if (!fallthrough && values.length && values.every((v) => typeof v === 'string'))
            branch.proofs.set(discriminant.key, new Set(values as string[]))
        }
        branches.push(this.statement(clause.body, branch))
      }
      if (!hasDefault) branches.push(flow)
      return this.join(branches)
    }
    if (['ForStatement', 'WhileStatement', 'RangeStatement'].includes(node.type)) {
      const body = cloneFlow(flow)
      body.proofs.clear()
      this.evaluate(node.init, body)
      // A write on a back edge can invalidate evidence before the next iteration's sink.
      const havoc = (item: any): void => {
        if (!item || typeof item !== 'object' || item.type === 'FunctionDefinition') return
        if (item.type === 'AssignmentExpression') {
          const left = item.left
          for (const target of left?.elements || [left]) {
            if (target?.type === 'Identifier') {
              const value = body.env.get(target.name)
              if (value) body.env.set(target.name, this.merged([value], { typeName: value.typeName }))
            } else if (target?.type === 'MemberAccess') this.invalidate(this.evaluate(target.object, body), body)
          }
        }
        for (const [key, child] of Object.entries(item)) {
          if (!['parent', 'loc', '_meta', 'varType'].includes(key)) {
            if (Array.isArray(child)) child.forEach(havoc)
            else havoc(child)
          }
        }
      }
      havoc(node.body)
      const after = this.statement(node.body, body)
      if (after) after.proofs.clear()
      return this.join([flow, after])
    }
    this.evaluate(node.expression || node, flow)
    return flow
  }
}
