import type { BaseNode } from '../../../types/uast'

/** The small structural view also accommodates checker-local JSX expression nodes. */
export interface XssNode {
  type: string
  loc?: Omit<NonNullable<BaseNode['loc']>, 'sourcefile'> & { sourcefile?: string }
  [key: string]: any
}

export interface XssSinkRule {
  fsig: string
  args: string[]
  attribute?: string
}

export interface JsXssRuleConfig {
  sinks?: {
    FuncCallTaintSink?: XssSinkRule[]
    FieldTaintSink?: Array<{ field: string; attribute?: string }>
  }
  xssGuard?: { sourcePrefixes?: string[]; sanitizerCalls?: string[] }
}

export const JS_XSS_CHECKER_ID = 'taint_flow_js_xss_guard'

export const DEFAULT_JS_XSS_RULE: JsXssRuleConfig = {
  xssGuard: {
    sourcePrefixes: [
      'req.query',
      'req.body',
      'req.params',
      'req.headers',
      'req.url',
      'request.query',
      'request.body',
      'request.params',
      'request.headers',
      'request.url',
      'ctx.query',
      'ctx.request.body',
      'ctx.params',
      'location',
      'window.location',
      'document.location',
      'document.URL',
      'document.referrer',
      'document.cookie',
      'event.data',
      'event.target.value',
    ],
    sanitizerCalls: [
      'DOMPurify.sanitize',
      'sanitizeHtml',
      'xss',
      'escapeHtml',
      'he.encode',
      'validator.escape',
      '_.escape',
    ],
  },
  sinks: {
    FuncCallTaintSink: [
      ...['res.send', 'res.write', 'res.end', 'reply.send', 'response.send', 'response.write', 'response.end'].map(
        (fsig) => ({ fsig, args: ['0'], attribute: 'CWE-79' })
      ),
      ...['document.write', 'document.writeln'].map((fsig) => ({ fsig, args: ['*'], attribute: 'CWE-79' })),
      { fsig: '*.insertAdjacentHTML', args: ['1'], attribute: 'CWE-79' },
      { fsig: '*.createContextualFragment', args: ['0'], attribute: 'CWE-79' },
      { fsig: 'jQuery.html', args: ['0'], attribute: 'CWE-79' },
      { fsig: 'jQuery().html', args: ['0'], attribute: 'CWE-79' },
      { fsig: '$().html', args: ['0'], attribute: 'CWE-79' },
    ],
    FieldTaintSink: ['innerHTML', 'outerHTML', 'dangerouslySetInnerHTML'].map((field) => ({
      field,
      attribute: 'CWE-79',
    })),
  },
}

interface HtmlValue {
  origin?: XssNode
  via?: XssNode[]
  literal?: string | number | boolean | null
  reference?: string
  fields?: Map<string, HtmlValue>
  fn?: XssNode
  trusted?: boolean
}

interface FlowState {
  values: Map<string, HtmlValue>
  contentTypes: Map<string, string>
}

interface Completion {
  normal?: FlowState
  returned: HtmlValue[]
}

export interface JsXssIssue {
  node: XssNode
  source: XssNode
  via: XssNode[]
  sink: string
}

function propertyName(node: XssNode | undefined): string | undefined {
  if (node?.type === 'Identifier') return node.name
  if (node?.type === 'Literal' && ['string', 'number'].includes(typeof node.value)) return String(node.value)
  return undefined
}

export function xssAccessPath(node: XssNode | undefined): string | undefined {
  if (node?.type === 'Identifier') return node.name
  if (node?.type === 'MemberAccess') {
    const object = xssAccessPath(node.object)
    const property = node.computed && node.property?.type !== 'Literal' ? undefined : propertyName(node.property)
    return object && property !== undefined ? `${object}.${property}` : undefined
  }
  return undefined
}

function children(node: XssNode): XssNode[] {
  const result: XssNode[] = []
  for (const [key, value] of Object.entries(node)) {
    if (['parent', '_meta', 'loc', 'varType', 'returnType'].includes(key)) continue
    for (const child of Array.isArray(value) ? value : [value]) {
      if (child && typeof child === 'object' && typeof child.type === 'string') result.push(child)
    }
  }
  return result
}

function tainted(value: HtmlValue, seen = new Set<HtmlValue>()): HtmlValue | undefined {
  if (seen.has(value)) return undefined
  seen.add(value)
  if (value.origin) return value
  for (const field of value.fields?.values() || []) {
    const witness = tainted(field, seen)
    if (witness) return witness
  }
  return undefined
}

function combined(values: HtmlValue[]): HtmlValue {
  for (const value of values) {
    const witness = tainted(value)
    if (witness) return { origin: witness.origin, via: witness.via }
  }
  return {}
}

function cloneState(state: FlowState): FlowState {
  const copies = new Map<HtmlValue, HtmlValue>()
  const copy = (value: HtmlValue): HtmlValue => {
    if (copies.has(value)) return copies.get(value)!
    const result = { ...value }
    copies.set(value, result)
    if (value.fields) result.fields = new Map([...value.fields].map(([key, field]) => [key, copy(field)]))
    return result
  }
  return {
    values: new Map([...state.values].map(([key, value]) => [key, copy(value)])),
    contentTypes: new Map(state.contentTypes),
  }
}

function joinValue(
  left: HtmlValue,
  right: HtmlValue,
  depth = 0,
  copies = new Map<HtmlValue, Map<HtmlValue, HtmlValue>>()
): HtmlValue {
  const cached = copies.get(left)?.get(right)
  if (cached) return cached
  const result = combined([left, right])
  if (!copies.has(left)) copies.set(left, new Map())
  copies.get(left)!.set(right, result)
  if (left.literal !== undefined && left.literal === right.literal) result.literal = left.literal
  if (left.reference === right.reference) result.reference = left.reference
  if (left.fn === right.fn) result.fn = left.fn
  if (left.trusted && right.trusted) result.trusted = true
  if (depth < 8 && left.fields && right.fields) {
    result.fields = new Map()
    for (const key of new Set([...left.fields.keys(), ...right.fields.keys()])) {
      result.fields.set(key, joinValue(left.fields.get(key) || {}, right.fields.get(key) || {}, depth + 1, copies))
    }
    // Keep field sensitivity: an unsafe sibling must not contaminate a known safe field.
    delete result.origin
    delete result.via
  }
  return result
}

function joinStates(left: FlowState | undefined, right: FlowState | undefined): FlowState | undefined {
  if (!left) return right
  if (!right) return left
  const result: FlowState = { values: new Map(), contentTypes: new Map() }
  const copies = new Map<HtmlValue, Map<HtmlValue, HtmlValue>>()
  for (const key of new Set([...left.values.keys(), ...right.values.keys()])) {
    result.values.set(key, joinValue(left.values.get(key) || {}, right.values.get(key) || {}, 0, copies))
  }
  for (const [key, value] of left.contentTypes) {
    if (value === right.contentTypes.get(key)) result.contentTypes.set(key, value)
  }
  return result
}

function safeMime(value: string | undefined): boolean {
  const mime = value?.toLowerCase().split(';')[0].trim()
  return mime === 'text/plain' || mime === 'application/json' || /^application\/[\w.-]+\+json$/.test(mime || '')
}

function safeBadge(value: HtmlValue): boolean {
  return value.literal !== undefined && /^[\w .:-]*$/.test(String(value.literal))
}

function sanitizerModule(name: unknown): HtmlValue | undefined {
  const imports: Record<string, string> = {
    dompurify: 'DOMPurify',
    'sanitize-html': 'sanitizeHtml',
    xss: 'xss',
    he: 'he',
    validator: 'validator',
    lodash: '_',
    underscore: '_',
  }
  const reference = typeof name === 'string' ? imports[name] : undefined
  return reference ? { reference, trusted: true } : undefined
}

/**
 * A checker-local, ordered UAST abstract interpreter. No global sanitizer tags or engine state
 * are changed. A witness always belongs to one unsafe path; branch joins never manufacture a trace.
 */
class JsXssFlow {
  private readonly sources: string[]
  private readonly sanitizers: Set<string>
  private readonly sinks: XssSinkRule[]
  private readonly fieldSinks: Set<string>
  private readonly issues = new Map<string, JsXssIssue>()
  private readonly activeFunctions = new Set<XssNode>()
  private readonly jsx = new Map<string, any>()
  private readonly expressionCache = new Map<number, XssNode>()

  constructor(
    private readonly unit: XssNode,
    config: JsXssRuleConfig,
    private readonly sourceText?: string
  ) {
    this.sources = [...DEFAULT_JS_XSS_RULE.xssGuard!.sourcePrefixes!, ...(config.xssGuard?.sourcePrefixes || [])]
    this.sanitizers = new Set([
      ...DEFAULT_JS_XSS_RULE.xssGuard!.sanitizerCalls!,
      ...(config.xssGuard?.sanitizerCalls || []),
    ])
    this.sinks = [...DEFAULT_JS_XSS_RULE.sinks!.FuncCallTaintSink!, ...(config.sinks?.FuncCallTaintSink || [])]
    this.fieldSinks = new Set([
      ...DEFAULT_JS_XSS_RULE.sinks!.FieldTaintSink!.map((sink) => sink.field),
      ...(config.sinks?.FieldTaintSink || []).map((sink) => sink.field),
    ])
  }

  run(): JsXssIssue[] {
    this.prepareJsx()
    const initial: FlowState = { values: new Map(), contentTypes: new Map() }
    const globals = this.statements(this.unit.body || [], initial).normal || initial
    const visit = (node: XssNode) => {
      if (node.type === 'FunctionDefinition') {
        this.invoke(node, globals, [])
        return
      }
      children(node).forEach(visit)
    }
    ;(this.unit.body || []).forEach(visit)
    return [...this.issues.values()]
  }

  private report(node: XssNode, value: HtmlValue, sink: string): void {
    const witness = tainted(value)
    if (!witness?.origin || !node.loc?.start?.line) return
    const key = `${node.loc.start.line}:${node.loc.start.column}:${sink}`
    if (!this.issues.has(key)) {
      this.issues.set(key, { node, source: witness.origin, via: witness.via || [], sink })
    }
  }

  private isSource(reference: string | undefined): boolean {
    return !!reference && this.sources.some((prefix) => reference === prefix || reference.startsWith(`${prefix}.`))
  }

  private statements(nodes: XssNode[], state: FlowState): Completion {
    // Function declarations are hoisted; bodies are evaluated in their caller's local copy.
    for (const node of nodes) {
      if (node.type === 'FunctionDefinition' && node.id?.name) state.values.set(node.id.name, { fn: node })
    }
    let normal: FlowState | undefined = state
    const returned: HtmlValue[] = []
    for (const node of nodes) {
      if (!normal) break
      const result = this.statement(node, normal)
      normal = result.normal
      returned.push(...result.returned)
    }
    return { normal, returned }
  }

  private statement(node: XssNode | undefined, state: FlowState): Completion {
    if (!node) return { normal: state, returned: [] }
    switch (node.type) {
      case 'CompileUnit':
      case 'ScopedStatement':
        return this.statements(node.body || [], state)
      case 'Sequence':
        return this.statements(node.expressions || [], state)
      case 'FunctionDefinition':
        if (node.id?.name) state.values.set(node.id.name, { fn: node })
        return { normal: state, returned: [] }
      case 'ReturnStatement':
        return { returned: [this.evaluate(node.argument, state)] }
      case 'ThrowStatement':
        this.evaluate(node.argument, state)
        return { returned: [] }
      case 'IfStatement': {
        const test = this.evaluate(node.test, state)
        const yes = cloneState(state)
        const no = cloneState(state)
        this.refine(node.test, true, yes)
        this.refine(node.test, false, no)
        const a = test.literal === false ? { returned: [] } : this.statement(node.consequent, yes)
        const b = test.literal === true ? { returned: [] } : this.statement(node.alternative, no)
        return { normal: joinStates(a.normal, b.normal), returned: [...a.returned, ...b.returned] }
      }
      case 'WhileStatement':
      case 'ForStatement':
      case 'RangeStatement': {
        this.evaluate(node.init || node.initializer, state)
        this.evaluate(node.test || node.condition || node.right, state)
        const body = this.statement(node.body, cloneState(state))
        if (body.normal) this.evaluate(node.update, body.normal)
        // Include the zero-iteration path and a back edge, without assuming a loop guard dominates afterward.
        const back = body.normal ? this.statement(node.body, cloneState(body.normal)) : { returned: [] }
        return {
          normal: joinStates(state, joinStates(body.normal, back.normal)),
          returned: [...body.returned, ...back.returned],
        }
      }
      case 'TryStatement': {
        const tried = this.statement(node.body || node.block, cloneState(state))
        let merged = tried.normal
        const caughtReturns: HtmlValue[] = []
        for (const handler of node.handlers || []) {
          const caught = this.statement(handler, cloneState(state))
          merged = joinStates(merged, caught.normal)
          caughtReturns.push(...caught.returned)
        }
        const final = node.finalizer
          ? this.statement(node.finalizer, merged || cloneState(state))
          : { normal: merged, returned: [] }
        return { normal: final.normal, returned: [...tried.returned, ...caughtReturns, ...final.returned] }
      }
      case 'CatchClause':
        return this.statement(node.body, state)
      case 'VariableDeclaration': {
        const value = this.evaluate(node.init, state)
        this.assign(node.id, value, state, node)
        return { normal: state, returned: [] }
      }
      case 'ExpressionStatement':
        this.evaluate(node.expression, state)
        return { normal: state, returned: [] }
      case 'ExportStatement':
        return this.statement(node.declaration || node.argument, state)
      default:
        this.evaluate(node, state)
        return { normal: state, returned: [] }
    }
  }

  private assign(target: XssNode | undefined, value: HtmlValue, state: FlowState, step: XssNode): void {
    const path = xssAccessPath(target)
    if (!path) return
    const witness = tainted(value)
    if (witness && !value.fields) value = { ...value, via: [...(witness.via || []), step] }
    for (const key of state.values.keys()) {
      if (key.startsWith(`${path}.`)) state.values.delete(key)
    }
    state.values.set(path, value)
    if (target?.type === 'MemberAccess') {
      const object = this.evaluate(target.object, state)
      const property = propertyName(target.property)
      if (object.fields && property !== undefined) object.fields.set(property, value)
    }
  }

  private evaluate(node: XssNode | undefined | null, state: FlowState): HtmlValue {
    if (!node) return {}
    switch (node.type) {
      case 'Identifier':
        return (
          state.values.get(node.name) ||
          (this.isSource(node.name) ? { origin: node, reference: node.name } : { reference: node.name })
        )
      case 'Literal':
        return { literal: node.value }
      case 'ImportExpression': {
        const imported = sanitizerModule(node.from?.value)
        return imported ? { ...imported, fields: new Map([['default', imported]]) } : {}
      }
      case 'MemberAccess': {
        const path = xssAccessPath(node)
        if (path && state.values.has(path)) return state.values.get(path)!
        const object = this.evaluate(node.object, state)
        const property = node.computed ? this.evaluate(node.property, state).literal : propertyName(node.property)
        const field = property === undefined ? undefined : String(property)
        if (field !== undefined && object.fields?.has(field)) return object.fields.get(field)!
        const reference = object.reference && field !== undefined ? `${object.reference}.${field}` : path
        if (this.isSource(reference)) return { origin: node, reference }
        return { ...combined([object]), reference }
      }
      case 'ObjectExpression': {
        const fields = new Map<string, HtmlValue>()
        for (const property of node.properties || []) {
          if (property.type === 'SpreadElement') {
            const spread = this.evaluate(property.argument, state)
            for (const [key, value] of spread.fields || []) fields.set(key, value)
            if (tainted(spread) && !spread.fields) fields.set('*', spread)
          } else {
            const key = propertyName(property.key)
            fields.set(key ?? '*', this.evaluate(property.value, state))
          }
        }
        return { fields }
      }
      case 'BinaryExpression': {
        const left = this.evaluate(node.left, state)
        if (['&&', '||', '??'].includes(node.operator)) {
          const other = cloneState(state)
          this.refine(node.left, node.operator === '&&', other)
          const right = this.evaluate(node.right, other)
          const merged = joinStates(state, other)!
          state.values = merged.values
          state.contentTypes = merged.contentTypes
          return joinValue(left, right)
        }
        const right = this.evaluate(node.right, state)
        if (['===', '!==', '==', '!=', '<', '>', '<=', '>=', 'in', 'instanceof'].includes(node.operator)) return {}
        if (node.operator !== '+') return {}
        if (left.literal !== undefined && right.literal !== undefined)
          return { literal: String(left.literal) + String(right.literal) }
        return combined([left, right])
      }
      case 'UnaryExpression': {
        this.evaluate(node.argument, state)
        return {}
      }
      case 'AssignmentExpression': {
        let value = this.evaluate(node.right, state)
        if (node.operator !== '=') value = combined([this.evaluate(node.left, state), value])
        const field = node.left?.type === 'MemberAccess' ? propertyName(node.left.property) : undefined
        if (field && this.fieldSinks.has(field)) {
          this.report(node, field === 'dangerouslySetInnerHTML' ? value.fields?.get('__html') || value : value, field)
        }
        this.assign(node.left, value, state, node)
        return value
      }
      case 'ConditionalExpression': {
        this.evaluate(node.test, state)
        const yes = cloneState(state)
        const no = cloneState(state)
        this.refine(node.test, true, yes)
        this.refine(node.test, false, no)
        const result = joinValue(this.evaluate(node.consequent, yes), this.evaluate(node.alternative, no))
        const merged = joinStates(yes, no)!
        state.values = merged.values
        state.contentTypes = merged.contentTypes
        return result
      }
      case 'CallExpression':
      case 'NewExpression':
        return this.call(node, state)
      case 'FunctionDefinition':
        this.invoke(node, state, [])
        return { fn: node }
      case 'Sequence': {
        let result: HtmlValue = {}
        for (const expression of node.expressions || node.body || []) result = this.evaluate(expression, state)
        return result
      }
      case 'CastExpression':
      case 'YieldExpression':
        return this.evaluate(node.expression || node.argument, state)
      case 'Noop':
        return this.evaluateJsx(node, state)
      default:
        return combined(children(node).map((child) => this.evaluate(child, state)))
    }
  }

  private call(node: XssNode, state: FlowState): HtmlValue {
    const callee = this.evaluate(node.callee, state)
    const receiver = node.callee?.type === 'MemberAccess' ? this.evaluate(node.callee.object, state) : undefined
    const method = node.callee?.type === 'MemberAccess' ? propertyName(node.callee.property) : undefined
    const name = callee.reference || xssAccessPath(node.callee) || ''
    const args: HtmlValue[] = (node.arguments || []).map((arg: XssNode) => this.evaluate(arg, state))
    const response = receiver?.reference
    if (response && ['res', 'response', 'reply'].includes(response)) {
      if (['status', 'code'].includes(method || '')) return receiver!
      if (['type', 'contentType'].includes(method || '')) {
        const type = args[0]?.literal
        if (typeof type === 'string')
          state.contentTypes.set(response, type === 'json' ? 'application/json' : type === 'text' ? 'text/plain' : type)
        else state.contentTypes.delete(response)
        return receiver!
      }
      if (['setHeader', 'header', 'set'].includes(method || '')) {
        const header = args[0]?.literal
        if (typeof header === 'string' && header.toLowerCase() === 'content-type') {
          const type = args[1]?.literal
          if (typeof type === 'string') state.contentTypes.set(response, type)
          else state.contentTypes.delete(response)
        }
        if (typeof header !== 'string') state.contentTypes.delete(response)
        return receiver!
      }
      if (method === 'json') return {}
    }
    for (const sink of this.sinks) {
      const matches = sink.fsig.startsWith('*.')
        ? name.endsWith(sink.fsig.slice(1))
        : name === sink.fsig || name === `window.${sink.fsig}`
      if (!matches) continue
      const server = ['res', 'response', 'reply'].some((prefix) => name.startsWith(`${prefix}.`))
      if (server && safeMime(state.contentTypes.get(response || ''))) continue
      const indices = sink.args.includes('*') ? args.map((_, index) => index) : sink.args.map(Number)
      for (const index of indices) {
        const value = args[index]
        // Express/Fastify serialize object and array payloads as JSON, whereas strings may contain HTML.
        if (value && !(server && value.fields)) this.report(node, value, name)
      }
    }
    if (['React.createElement', 'jsx', 'jsxs', '_jsx', '_jsxs'].includes(name)) {
      const html = args[1]?.fields?.get('dangerouslySetInnerHTML')
      if (html) this.report(node, html.fields?.get('__html') || html, 'dangerouslySetInnerHTML')
    }
    // A local implementation takes precedence over a well-known sanitizer's spelling.
    if (callee.fn) return this.invoke(callee.fn, state, args)
    const root = name.split('.')[0]
    const local = state.values.get(root)
    const trustedName = !local || local.trusted === true
    if (trustedName && this.sanitizers.has(name)) return {}
    if (
      trustedName &&
      ['Number', 'parseInt', 'parseFloat', 'Boolean', 'Number.parseInt', 'Number.parseFloat'].includes(name)
    )
      return {}
    if (method === 'includes') return {}
    if (name === 'require' && typeof args[0]?.literal === 'string') {
      const imported = sanitizerModule(args[0].literal)
      if (imported) return imported
    }
    // Unknown code may mutate a passed allowlist. Never keep a constant-list proof across it.
    if (!['String', 'JSON.stringify'].includes(name)) {
      for (const value of [...args, ...(receiver ? [receiver] : [])]) {
        if (value.fields) value.fields.set('*', { reference: '<unknown mutation>' })
      }
    }
    return { ...combined([...(receiver ? [receiver] : []), ...args]), reference: `${name}()` }
  }

  private invoke(fn: XssNode, state: FlowState, args: HtmlValue[]): HtmlValue {
    if (this.activeFunctions.has(fn) || this.activeFunctions.size >= 8) return combined(args)
    this.activeFunctions.add(fn)
    try {
      const local = cloneState(state)
      for (const [index, parameter] of (fn.parameters || []).entries()) {
        const id = parameter.id || parameter
        if (id.name) {
          for (const key of local.values.keys())
            if (key === id.name || key.startsWith(`${id.name}.`)) local.values.delete(key)
          local.values.set(id.name, args[index] || { reference: id.name })
        }
      }
      const result = this.statement(fn.body, local)
      return result.returned.length ? result.returned.reduce((left, right) => joinValue(left, right)) : {}
    } finally {
      this.activeFunctions.delete(fn)
    }
  }

  private refine(test: XssNode, truth: boolean, state: FlowState): void {
    if (test.type === 'UnaryExpression' && test.operator === '!') {
      this.refine(test.argument, !truth, state)
      return
    }
    if (test.type === 'BinaryExpression' && ((test.operator === '&&' && truth) || (test.operator === '||' && !truth))) {
      this.refine(test.left, truth, state)
      this.refine(test.right, truth, state)
      return
    }
    let target: XssNode | undefined
    if (truth && test.type === 'CallExpression' && propertyName(test.callee?.property) === 'includes') {
      const list = this.evaluate(test.callee.object, state)
      const entries = [...(list.fields?.entries() || [])]
      if (entries.length > 0 && entries.every(([key, value]) => /^\d+$/.test(key) && safeBadge(value)))
        target = test.arguments?.[0]
    }
    if (
      test.type === 'BinaryExpression' &&
      ((test.operator === '===' && truth) || (test.operator === '!==' && !truth))
    ) {
      if (test.right?.type === 'Literal' && safeBadge({ literal: test.right.value })) target = test.left
      if (test.left?.type === 'Literal' && safeBadge({ literal: test.left.value })) target = test.right
      for (const [type, value] of [
        [test.left, test.right],
        [test.right, test.left],
      ]) {
        if (
          type?.type === 'UnaryExpression' &&
          type.operator === 'typeof' &&
          value?.type === 'Literal' &&
          ['number', 'boolean'].includes(value.value)
        )
          target = type.argument
      }
    }
    if (
      truth &&
      test.type === 'CallExpression' &&
      ['Number.isFinite', 'Number.isInteger'].includes(xssAccessPath(test.callee) || '') &&
      !state.values.has('Number')
    ) {
      target = test.arguments?.[0]
    }
    const path = xssAccessPath(target)
    if (path) state.values.set(path, {})
  }

  private prepareJsx(): void {
    if (!this.sourceText?.includes('dangerouslySetInnerHTML')) return
    const parser = require('@babel/parser') as typeof import('@babel/parser')
    const ast = parser.parse(this.sourceText, {
      sourceType: 'unambiguous',
      plugins: ['jsx', 'typescript', 'decorators-legacy'],
      allowReturnOutsideFunction: true,
    })
    const visit = (node: any) => {
      if (!node || typeof node !== 'object') return
      if (['JSXElement', 'JSXFragment'].includes(node.type))
        this.jsx.set(`${node.loc.start.line}:${node.loc.start.column + 1}`, node)
      for (const [key, value] of Object.entries(node)) {
        if (['loc', 'extra', 'comments', 'tokens'].includes(key)) continue
        for (const child of Array.isArray(value) ? value : [value]) if (child && typeof child === 'object') visit(child)
      }
    }
    visit(ast.program)
  }

  private jsxExpression(expression: any): XssNode {
    if (this.expressionCache.has(expression.start)) return this.expressionCache.get(expression.start)!
    const builder = require('../../../engine/parser/javascript/js-ast-builder')
    const text = this.sourceText!.slice(expression.start, expression.end)
    const parsed = builder.parseSingleFile(`(${text});`, { sourcefile: this.unit.loc?.sourcefile })
    const result = parsed.body[0].expression as XssNode
    const offset = (node: XssNode) => {
      if (node.loc) {
        for (const position of [node.loc.start, node.loc.end]) {
          if (!position) continue
          if (position.line === 1) position.column += expression.loc.start.column - 1
          position.line += expression.loc.start.line - 1
        }
      }
      children(node).forEach(offset)
    }
    offset(result)
    this.expressionCache.set(expression.start, result)
    return result
  }

  private evaluateJsx(node: XssNode, state: FlowState): HtmlValue {
    const root = this.jsx.get(`${node.loc?.start?.line}:${node.loc?.start?.column}`)
    if (!root) return {}
    const visit = (jsx: any) => {
      let html: HtmlValue | undefined
      let htmlNode: XssNode | undefined
      for (const attribute of jsx.openingElement?.attributes || []) {
        if (attribute.type === 'JSXSpreadAttribute') {
          const expression = this.jsxExpression(attribute.argument)
          const value = this.evaluate(expression, state).fields?.get('dangerouslySetInnerHTML')
          if (value) {
            html = value
            htmlNode = expression
          }
          continue
        }
        if (attribute.value?.type !== 'JSXExpressionContainer') continue
        const expression = this.jsxExpression(attribute.value.expression)
        const value = this.evaluate(expression, state)
        if (attribute.name?.name === 'dangerouslySetInnerHTML') {
          html = value
          htmlNode = expression
        }
      }
      if (html && htmlNode) this.report(htmlNode, html.fields?.get('__html') || html, 'dangerouslySetInnerHTML')
      for (const child of jsx.children || []) {
        if (['JSXElement', 'JSXFragment'].includes(child.type)) visit(child)
        else if (child.type === 'JSXExpressionContainer' && child.expression.type !== 'JSXEmptyExpression')
          this.evaluate(this.jsxExpression(child.expression), state)
      }
    }
    visit(root)
    // Ordinary JSX text interpolation is escaped by React.
    return {}
  }
}

export function analyzeJsXss(unit: XssNode, config: JsXssRuleConfig = {}, sourceText?: string): JsXssIssue[] {
  return new JsXssFlow(unit, config, sourceText).run()
}
