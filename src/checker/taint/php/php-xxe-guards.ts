/** Intraprocedural, must-prove hardening for PHP XML parsing. No PHP is executed. */
type Node = any

interface FlagFacts {
  must: number
  may: number
}

interface ParserFacts {
  className: string
  properties: number
  pending: Set<Node>
}

interface GuardState {
  loader: boolean
  rejected: Map<string, number>
  flags: Map<string, FlagFacts>
  refs: Map<string, Set<string>>
  parsers: Map<string, ParserFacts>
}

export interface PhpXmlSink {
  fsig: string
  calleeType?: string
  inputIndex: number
  inputName: string
  optionsIndex?: number
  resource: boolean
  receivers: string[]
}

export interface PhpXxeAssessment {
  sink: PhpXmlSink
  suppressed: boolean
  dangerous: boolean
  unknownOptions: boolean
  reasons: string[]
}

const FLAGS: Record<string, number> = {
  LIBXML_NOENT: 2,
  LIBXML_DTDLOAD: 4,
  LIBXML_DTDATTR: 8,
  LIBXML_DTDVALID: 16,
  LIBXML_NOERROR: 32,
  LIBXML_NOWARNING: 64,
  LIBXML_NOBLANKS: 256,
  LIBXML_XINCLUDE: 1024,
  LIBXML_NONET: 2048,
  LIBXML_NSCLEAN: 8192,
  LIBXML_NOCDATA: 16384,
  LIBXML_COMPACT: 65536,
  LIBXML_PARSEHUGE: 524288,
  LIBXML_BIGLINES: 4194304,
}
const DANGEROUS = FLAGS.LIBXML_NOENT | FLAGS.LIBXML_DTDLOAD | FLAGS.LIBXML_DTDVALID | FLAGS.LIBXML_DTDATTR
const UNKNOWN: FlagFacts = { must: 0, may: -1 }
const PROPERTY_BITS: Record<string, number> = {
  substituteEntities: 1,
  resolveExternals: 2,
  SUBST_ENTITIES: 1,
  LOADDTD: 2,
  VALIDATE: 4,
}

function emptyState(): GuardState {
  return { loader: false, rejected: new Map(), flags: new Map(), refs: new Map(), parsers: new Map() }
}

function cloneState(state: GuardState): GuardState {
  return {
    loader: state.loader,
    rejected: new Map(state.rejected),
    flags: new Map(state.flags),
    refs: new Map([...state.refs].map(([key, refs]) => [key, new Set(refs)])),
    parsers: new Map([...state.parsers].map(([key, parser]) => [key, { ...parser, pending: new Set(parser.pending) }])),
  }
}

function join(left: GuardState | null, right: GuardState | null): GuardState | null {
  if (!left) return right
  if (!right) return left
  const result = cloneState(left)
  result.loader = left.loader && right.loader
  for (const [key, bits] of result.rejected) result.rejected.set(key, bits & (right.rejected.get(key) || 0))
  for (const key of new Set([...left.flags.keys(), ...right.flags.keys()])) {
    const a = left.flags.get(key) || UNKNOWN
    const b = right.flags.get(key) || UNKNOWN
    result.flags.set(key, { must: a.must & b.must, may: a.may | b.may })
  }
  for (const key of new Set([...left.refs.keys(), ...right.refs.keys()])) {
    result.refs.set(key, new Set([...(left.refs.get(key) || ['?']), ...(right.refs.get(key) || ['?'])]))
  }
  for (const [key, parser] of right.parsers) {
    const prior = result.parsers.get(key)
    result.parsers.set(key, {
      className: parser.className,
      properties: parser.properties | (prior?.properties || 0),
      pending: new Set([...parser.pending, ...(prior?.pending || [])]),
    })
  }
  return result
}

function keyOf(node: Node): string | undefined {
  if (node?.type === 'Identifier') return node.name
  if (node?.type === 'MemberAccess') {
    const object = keyOf(node.object)
    const property = node.computed ? node.property?.value : node.property?.name
    if (object && (typeof property === 'string' || typeof property === 'number'))
      return `${object}[${JSON.stringify(property)}]`
  }
  return undefined
}

function nameOf(node: Node): string {
  return node?.type === 'Identifier' ? String(node.name).replace(/^\\/, '').toLowerCase() : ''
}

/** PHP's UAST preserves named argument names alongside the arguments array. */
export function phpXmlArgument(node: Node, index: number, name: string): Node {
  const namedIndex = node.names?.indexOf(name) ?? -1
  if (namedIndex >= 0) return node.arguments[namedIndex]
  if (node.arguments?.some((arg: Node) => arg.type === 'SpreadElement')) return { type: 'UnknownExpression' }
  return node.names?.[index] ? undefined : node.arguments?.[index]
}

function flagFacts(node: Node, state: GuardState): FlagFacts {
  if (!node) return { must: 0, may: 0 }
  if (
    node.type === 'Literal' &&
    (typeof node.value === 'number' || typeof node.value === 'boolean' || node.value === null)
  ) {
    const value = Number(node.value) | 0
    return { must: value, may: value }
  }
  const constantName = node.type === 'Identifier' ? String(node.name).replace(/^\\/, '') : ''
  if (Object.prototype.hasOwnProperty.call(FLAGS, constantName)) {
    return { must: FLAGS[constantName], may: FLAGS[constantName] }
  }
  const key = keyOf(node)
  if (key) return state.flags.get(key) || UNKNOWN
  if (node.type === 'UnaryExpression' && node.operator === '~') {
    const value = flagFacts(node.argument, state)
    return { must: ~value.may, may: ~value.must }
  }
  if (node.type === 'BinaryExpression') {
    const a = flagFacts(node.left, state)
    const b = flagFacts(node.right, state)
    if (node.operator === '|') return { must: a.must | b.must, may: a.may | b.may }
    if (node.operator === '&') return { must: a.must & b.must, may: a.may & b.may }
    if (node.operator === '^')
      return { must: (a.must & ~b.may) | (b.must & ~a.may), may: (a.may & ~b.must) | (b.may & ~a.must) }
  }
  return UNKNOWN
}

function isFalse(node: Node): boolean {
  return node?.type === 'Literal' && node.value === false
}

/** Facts that hold on a particular boolean outcome, including short-circuit logic. */
function rejectionFacts(node: Node, outcome: boolean): Map<string, number> {
  if (!node) return new Map()
  if (node.type === 'UnaryExpression' && node.operator === '!') return rejectionFacts(node.argument, !outcome)
  if (node.type !== 'BinaryExpression') return new Map()
  if (['||', 'or', '&&', 'and'].includes(node.operator)) {
    const left = rejectionFacts(node.left, outcome)
    const right = rejectionFacts(node.right, outcome)
    const both = ['&&', 'and'].includes(node.operator) ? outcome : !outcome
    const result = new Map<string, number>()
    for (const key of new Set([...left.keys(), ...right.keys()])) {
      result.set(
        key,
        both ? (left.get(key) || 0) | (right.get(key) || 0) : (left.get(key) || 0) & (right.get(key) || 0)
      )
    }
    return result
  }
  if (!['===', '!=='].includes(node.operator)) return new Map()
  const call = isFalse(node.right) ? node.left : isFalse(node.left) ? node.right : undefined
  if (call?.type !== 'CallExpression' || nameOf(call.callee) !== 'stripos') return new Map()
  const absent = node.operator === '===' ? outcome : !outcome
  if (!absent) return new Map()
  const input = keyOf(phpXmlArgument(call, 0, 'haystack'))
  const needle = phpXmlArgument(call, 1, 'needle')
  const offset = phpXmlArgument(call, 2, 'offset')
  if (!input || needle?.type !== 'Literal' || (offset && (offset.type !== 'Literal' || offset.value !== 0)))
    return new Map()
  const token = String(needle.value).toUpperCase()
  const bits = token === '<!DOCTYPE' ? 1 : token === '<!ENTITY' ? 2 : 0
  return bits ? new Map([[input, bits]]) : new Map()
}

function assume(state: GuardState, test: Node, outcome: boolean): GuardState {
  for (const [key, bits] of rejectionFacts(test, outcome))
    state.rejected.set(key, (state.rejected.get(key) || 0) | bits)
  return state
}

/** Ignore metadata/backlinks, which can contain cycles in annotated analyzer ASTs. */
function children(node: Node): Node[] {
  const result: Node[] = []
  for (const [key, value] of Object.entries(node || {})) {
    if (key === 'parent' || key === 'loc' || key.startsWith('_')) continue
    if (Array.isArray(value))
      result.push(...value.filter((child) => child && typeof child === 'object' && typeof child.type === 'string'))
    else if (value && typeof value === 'object' && typeof (value as Node).type === 'string') result.push(value)
  }
  return result
}

/** A per-AST index, shared by all tainted invocations of the same parse call. */
export class PhpXxeGuardIndex {
  readonly assessments = new Map<Node, PhpXxeAssessment>()
  private readonly identities = new WeakMap<object, string>()
  private readonly aliases = new Map<string, string>()
  private readonly shadowed = new Set<string>()
  private nextIdentity = 0

  constructor(root: Node) {
    this.collectDeclarations(root)
    this.statement(root, emptyState())
  }

  private collectDeclarations(node: Node): void {
    if (!node) return
    if (node.type === 'FunctionDefinition') this.shadowed.add(nameOf(node.id))
    if (node.type === 'ImportExpression' && typeof node.from?.value === 'string' && node.local?.name) {
      this.aliases.set(nameOf(node.local), String(node.from.value).replace(/^\\/, '').toLowerCase())
    }
    for (const child of children(node)) this.collectDeclarations(child)
  }

  private className(node: Node): string {
    const name = nameOf(node)
    return this.aliases.get(name) || name
  }

  private branch(state: GuardState, test: Node, outcome: boolean): GuardState {
    return this.shadowed.has('stripos') ? state : assume(state, test, outcome)
  }

  private identity(node: Node): string {
    let id = this.identities.get(node)
    if (!id) {
      id = `parser:${this.nextIdentity++}`
      this.identities.set(node, id)
    }
    return id
  }

  private refs(node: Node, state: GuardState): Set<string> {
    if (node?.type === 'NewExpression') {
      const id = this.identity(node)
      if (!state.parsers.has(id))
        state.parsers.set(id, { className: this.className(node.callee), properties: 0, pending: new Set() })
      return new Set([id])
    }
    if (node?.type === 'CallExpression' && node.callee?.type === 'MemberAccess') {
      const callee = node.callee
      if (this.className(callee.object) === 'xmlreader' && ['xml', 'open'].includes(nameOf(callee.property))) {
        const id = this.identity(node)
        if (!state.parsers.has(id)) state.parsers.set(id, { className: 'xmlreader', properties: 0, pending: new Set() })
        return new Set([id])
      }
    }
    const key = keyOf(node)
    return (key && state.refs.get(key)) || new Set(['?'])
  }

  private sink(node: Node, state: GuardState): PhpXmlSink | undefined {
    const callee = node.callee
    if (!callee) return undefined
    if (node.type === 'NewExpression') {
      if (this.className(callee) !== 'simplexmlelement') return undefined
      return {
        fsig: 'SimpleXMLElement',
        calleeType: 'SimpleXMLElement',
        inputIndex: 0,
        inputName: 'data',
        optionsIndex: 1,
        resource: phpXmlArgument(node, 2, 'dataIsURL')?.value === true,
        receivers: [],
      }
    }
    if (callee.type === 'Identifier') {
      const name = nameOf(callee)
      if (this.shadowed.has(name) && !String(callee.name).startsWith('\\')) return undefined
      if (name === 'simplexml_load_string' || name === 'simplexml_load_file') {
        return {
          fsig: name,
          inputIndex: 0,
          inputName: name.endsWith('_file') ? 'filename' : 'data',
          optionsIndex: 2,
          resource: name.endsWith('_file'),
          receivers: [],
        }
      }
      if (name === 'xml_parse') return { fsig: name, inputIndex: 1, inputName: 'data', resource: false, receivers: [] }
      return undefined
    }
    if (callee.type !== 'MemberAccess' || callee.computed) return undefined
    const name = nameOf(callee.property)
    const refs = this.refs(callee.object, state)
    const types = [...refs].map((id) => state.parsers.get(id)?.className)
    const staticType = this.className(callee.object)
    if (
      (types.includes('domdocument') || (name === 'loadxml' && types.every((type) => !type))) &&
      ['loadxml', 'load'].includes(name)
    ) {
      return {
        fsig: name === 'loadxml' ? 'loadXML' : 'load',
        calleeType: 'DOMDocument',
        inputIndex: 0,
        inputName: 'source',
        optionsIndex: 1,
        resource: name === 'load',
        receivers: [...refs],
      }
    }
    if ((types.includes('xmlreader') || staticType === 'xmlreader') && ['xml', 'open'].includes(name)) {
      return {
        fsig: name === 'xml' ? 'XML' : 'open',
        calleeType: 'XMLReader',
        inputIndex: 0,
        inputName: name === 'xml' ? 'source' : 'uri',
        optionsIndex: 2,
        resource: name === 'open',
        receivers: [...(staticType === 'xmlreader' ? this.refs(node, state) : refs)],
      }
    }
    return undefined
  }

  private record(node: Node, sink: PhpXmlSink, state: GuardState): void {
    const flags =
      sink.optionsIndex === undefined
        ? { must: 0, may: 0 }
        : flagFacts(phpXmlArgument(node, sink.optionsIndex, 'options'), state)
    const parserDanger = sink.receivers.some((id) => id === '?' || (state.parsers.get(id)?.properties || 0) !== 0)
    const dangerous = (flags.must & DANGEROUS) !== 0 || parserDanger
    const unknownOptions = (flags.may & DANGEROUS) !== 0 && (flags.must & DANGEROUS) === 0
    const inputKey = keyOf(phpXmlArgument(node, sink.inputIndex, sink.inputName))
    const rejection = !sink.resource && inputKey && state.rejected.get(inputKey) === 3
    const nonet = (flags.must & FLAGS.LIBXML_NONET) !== 0
    const hardened = nonet || state.loader || rejection
    const reasons = dangerous
      ? ['external entity or DTD resolution enabled']
      : unknownOptions
        ? ['LIBXML options are not proven safe']
        : nonet
          ? ['LIBXML_NONET']
          : state.loader
            ? ['dominating entity-loader hardening']
            : rejection
              ? ['DOCTYPE and ENTITY rejection dominates this input']
              : ['no proven hardening']
    const assessment: PhpXxeAssessment = {
      sink,
      suppressed: !!hardened && !dangerous && !unknownOptions,
      dangerous,
      unknownOptions,
      reasons,
    }
    const prior = this.assessments.get(node)
    if (prior) {
      assessment.suppressed &&= prior.suppressed
      assessment.dangerous ||= prior.dangerous
      assessment.unknownOptions ||= prior.unknownOptions
      assessment.reasons = [...new Set([...prior.reasons, ...reasons])]
    }
    this.assessments.set(node, assessment)
    if (sink.calleeType === 'XMLReader') {
      for (const id of sink.receivers) {
        const parser = state.parsers.get(id)
        if (parser) parser.pending = new Set([node])
      }
    }
  }

  private setProperty(state: GuardState, refs: Set<string>, bit: number, enabled: boolean): void {
    if (!enabled && (refs.size !== 1 || refs.has('?'))) return
    for (const id of refs) {
      const parser = state.parsers.get(id)
      if (!parser) continue
      parser.properties = enabled ? parser.properties | bit : parser.properties & ~bit
      // XMLReader defers parsing: properties set after XML/open also affect that input.
      if (enabled && parser.className === 'xmlreader') {
        for (const pending of parser.pending) {
          const assessment = this.assessments.get(pending)
          if (assessment) {
            assessment.suppressed = false
            assessment.dangerous = true
            assessment.reasons = [...new Set([...assessment.reasons, 'XMLReader entity/DTD property enabled'])]
          }
        }
      }
    }
  }

  private forgetKey(state: GuardState, key: string, keepRefs = false): void {
    for (const map of keepRefs ? [state.rejected, state.flags] : [state.rejected, state.flags, state.refs]) {
      for (const candidate of map.keys())
        if (candidate === key || candidate.startsWith(`${key}[`)) map.delete(candidate)
    }
  }

  private forgetEffects(state: GuardState): GuardState {
    state.loader = false
    state.rejected.clear()
    state.flags.clear()
    for (const parser of state.parsers.values()) parser.properties |= 7
    return state
  }

  private expression(node: Node, state: GuardState): GuardState {
    if (!node) return state
    if (node.type === 'FunctionDefinition') {
      this.statement(node.body, emptyState())
      return state
    }
    if (node.type === 'AssignmentExpression' || node.type === 'VariableDeclaration') {
      const left = node.left || node.id
      const right = node.right || node.init
      const previous = flagFacts(left, state)
      state = this.expression(right, state)
      const value = flagFacts(right, state)
      const refs = this.refs(right, state)
      const checked = state.rejected.get(keyOf(right) || '')
      const key = keyOf(left)
      if (key) {
        this.forgetKey(state, key)
        let facts = value
        if (node.operator && node.operator !== '=') {
          facts =
            node.operator === '|='
              ? { must: previous.must | value.must, may: previous.may | value.may }
              : node.operator === '&='
                ? { must: previous.must & value.must, may: previous.may & value.may }
                : UNKNOWN
        }
        state.flags.set(key, facts)
        state.refs.set(key, refs)
        if (checked && (!node.operator || node.operator === '=')) state.rejected.set(key, checked)
      } else if (left?.type === 'MemberAccess') {
        const container = keyOf(left.object)
        if (container) this.forgetKey(state, container, true)
        if (left.computed && (value.must !== value.may || value.may !== 0)) {
          this.setProperty(state, this.refs(left.object, state), 7, true)
        }
      }
      if (
        left?.type === 'MemberAccess' &&
        !left.computed &&
        ['substituteEntities', 'resolveExternals'].includes(left.property?.name)
      ) {
        this.setProperty(
          state,
          this.refs(left.object, state),
          PROPERTY_BITS[left.property.name],
          value.must !== value.may || value.may !== 0
        )
      }
      return state
    }
    if (node.type === 'ConditionalExpression') {
      state = this.expression(node.test, state)
      return join(
        this.expression(node.consequent, this.branch(cloneState(state), node.test, true)),
        this.expression(node.alternative, this.branch(cloneState(state), node.test, false))
      )!
    }
    if (node.type === 'BinaryExpression' && ['&&', 'and', '||', 'or'].includes(node.operator)) {
      state = this.expression(node.left, state)
      const outcome = ['&&', 'and'].includes(node.operator)
      return join(state, this.expression(node.right, this.branch(cloneState(state), node.left, outcome)))!
    }
    if (node.type === 'CallExpression' || node.type === 'NewExpression') {
      for (const arg of node.arguments || []) state = this.expression(arg, state)
      const sink = this.sink(node, state)
      if (sink) {
        this.record(node, sink, state)
        return state
      }
      if (node.type === 'NewExpression') {
        this.refs(node, state)
        if (!['domdocument', 'xmlreader', 'exception'].includes(this.className(node.callee))) {
          state.loader = false
          for (const arg of node.arguments || []) {
            const key = keyOf(arg)
            if (key) this.forgetKey(state, key, true)
            this.setProperty(state, this.refs(arg, state), 7, true)
          }
        }
        return state
      }
      const name = nameOf(node.callee)
      if (name === 'libxml_disable_entity_loader' || name === 'libxml_set_external_entity_loader') {
        const argument = phpXmlArgument(
          node,
          0,
          name === 'libxml_disable_entity_loader' ? 'disable' : 'resolver_function'
        )
        const value = flagFacts(argument, state)
        state.loader =
          !this.shadowed.has(name) &&
          !!argument &&
          (name === 'libxml_disable_entity_loader'
            ? value.must === value.may && value.may !== 0
            : argument.type === 'Literal' && argument.value === null)
        return state
      }
      const callee = node.callee
      if (callee?.type === 'MemberAccess' && nameOf(callee.property) === 'setparserproperty') {
        const property = phpXmlArgument(node, 0, 'property')
        const bit =
          property?.type === 'MemberAccess' && this.className(property.object) === 'xmlreader'
            ? PROPERTY_BITS[property.property?.name]
            : 0
        const value = flagFacts(phpXmlArgument(node, 1, 'value'), state)
        const enabled = value.must !== value.may || value.may !== 0
        if (bit || enabled) this.setProperty(state, this.refs(callee.object, state), bit || 7, enabled)
        return state
      }
      if (callee?.type === 'MemberAccess' && ['read', 'close'].includes(nameOf(callee.property))) {
        for (const id of this.refs(callee.object, state)) state.parsers.get(id)?.pending.clear()
        return state
      }
      if (
        [
          'stripos',
          'strpos',
          'str_replace',
          'str_ireplace',
          'strlen',
          'strtolower',
          'strtoupper',
          'xml_parser_create',
          'exit',
          'die',
        ].includes(name) &&
        !this.shadowed.has(name)
      )
        return state
      // A helper may change process-wide libxml configuration or by-reference inputs.
      state.loader = false
      for (const argument of node.arguments || []) {
        const key = keyOf(argument)
        const refs = this.refs(argument, state)
        if (key) this.forgetKey(state, key, true)
        this.setProperty(state, refs, 7, true)
      }
      if (callee?.type === 'MemberAccess') this.setProperty(state, this.refs(callee.object, state), 7, true)
      return state
    }
    if (node.type === 'UpdateExpression') {
      const key = keyOf(node.argument)
      if (key) this.forgetKey(state, key)
      return state
    }
    for (const child of children(node)) state = this.expression(child, state)
    return state
  }

  private statement(node: Node, state: GuardState): GuardState | null {
    if (!node) return state
    if (['CompileUnit', 'ScopedStatement', 'BlockStatement'].includes(node.type)) {
      let current: GuardState | null = state
      for (const child of node.body || []) {
        // Declarations are independent scopes, including after an early exit.
        if (child.type === 'FunctionDefinition') this.statement(child, emptyState())
        else if (current) current = this.statement(child, current)
      }
      return current
    }
    if (node.type === 'FunctionDefinition') {
      this.statement(node.body, emptyState())
      return state
    }
    if (node.type === 'IfStatement') {
      state = this.expression(node.test, state)
      return join(
        this.statement(node.consequent, this.branch(cloneState(state), node.test, true)),
        this.statement(node.alternative || node.alternate, this.branch(cloneState(state), node.test, false))
      )
    }
    if (['ReturnStatement', 'ThrowStatement'].includes(node.type)) {
      this.expression(node.argument, state)
      return null
    }
    if (node.type === 'ExpressionStatement') {
      state = this.expression(node.expression, state)
      return ['exit', 'die'].includes(nameOf(node.expression?.callee)) ? null : state
    }
    if (
      [
        'WhileStatement',
        'ForStatement',
        'ForInStatement',
        'ForOfStatement',
        'TryStatement',
        'SwitchStatement',
      ].includes(node.type)
    ) {
      // Unsupported control transfers cannot establish a must-proof. In particular,
      // a later loop iteration or a finally block may revoke earlier hardening.
      state = this.forgetEffects(state)
      for (const child of children(node)) this.statement(child, this.forgetEffects(cloneState(state)))
      return this.forgetEffects(state)
    }
    if (node.type === 'CallExpression' && ['exit', 'die'].includes(nameOf(node.callee))) {
      this.expression(node, state)
      return null
    }
    if (node.type === 'ClassDefinition') {
      for (const child of children(node)) this.statement(child, emptyState())
      return state
    }
    return this.expression(node, state)
  }
}
