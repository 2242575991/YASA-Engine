/** Forward must-analysis of XML configuration, scoped to one Java method. */
export type XxeNode = { type?: string; [key: string]: any }

const PARSERS = 'javax.xml.parsers.'
const STREAM = 'javax.xml.stream.XMLInputFactory'
const TRANSFORM = 'javax.xml.transform.'
const VALIDATION = 'javax.xml.validation.'
const XML = 'javax.xml.XMLConstants'
const DOCTYPE = 'http://apache.org/xml/features/disallow-doctype-decl'
const GENERAL = 'http://xml.org/sax/features/external-general-entities'
const PARAMETER = 'http://xml.org/sax/features/external-parameter-entities'
const LOAD_DTD = 'http://apache.org/xml/features/nonvalidating/load-external-dtd'
const DTD = 'http://javax.xml.XMLConstants/property/accessExternalDTD'
const SCHEMA = 'http://javax.xml.XMLConstants/property/accessExternalSchema'
const STYLESHEET = 'http://javax.xml.XMLConstants/property/accessExternalStylesheet'
const SUPPORT_DTD = 'javax.xml.stream.supportDTD'
const ENTITIES = 'javax.xml.stream.isSupportingExternalEntities'

const CONSTANTS: Record<string, string | boolean> = {
  [`${XML}.ACCESS_EXTERNAL_DTD`]: DTD,
  [`${XML}.ACCESS_EXTERNAL_SCHEMA`]: SCHEMA,
  [`${XML}.ACCESS_EXTERNAL_STYLESHEET`]: STYLESHEET,
  [`${STREAM}.SUPPORT_DTD`]: SUPPORT_DTD,
  [`${STREAM}.IS_SUPPORTING_EXTERNAL_ENTITIES`]: ENTITIES,
  'java.lang.Boolean.FALSE': false,
  'java.lang.Boolean.TRUE': true,
}
const PRODUCTS: Record<string, Record<string, string>> = {
  [`${PARSERS}DocumentBuilderFactory`]: { newDocumentBuilder: `${PARSERS}DocumentBuilder` },
  [`${PARSERS}SAXParserFactory`]: { newSAXParser: `${PARSERS}SAXParser` },
  [`${PARSERS}SAXParser`]: { getXMLReader: 'org.xml.sax.XMLReader' },
  [`${TRANSFORM}TransformerFactory`]: {
    newTransformer: `${TRANSFORM}Transformer`,
    newTemplates: `${TRANSFORM}Templates`,
  },
  [`${TRANSFORM}Templates`]: { newTransformer: `${TRANSFORM}Transformer` },
  [`${VALIDATION}SchemaFactory`]: { newSchema: `${VALIDATION}Schema` },
  [`${VALIDATION}Schema`]: { newValidator: `${VALIDATION}Validator` },
}
const KNOWN_TYPES = new Set([
  ...Object.keys(PRODUCTS),
  ...Object.values(PRODUCTS).flatMap(Object.values),
  STREAM,
  XML,
  'org.dom4j.io.SAXReader',
  'org.jdom2.input.SAXBuilder',
  'org.jdom.input.SAXBuilder',
  'org.xml.sax.XMLReader',
  'org.xml.sax.InputSource',
  'org.xml.sax.helpers.XMLReaderFactory',
  'javax.xml.transform.stream.StreamSource',
  'java.io.StringReader',
  'java.io.ByteArrayInputStream',
  'java.io.InputStream',
  'java.io.Reader',
  'java.io.File',
  'java.net.URL',
  'javax.servlet.ServletRequest',
  'javax.servlet.http.HttpServletRequest',
  'jakarta.servlet.ServletRequest',
  'jakarta.servlet.http.HttpServletRequest',
])

export function xxeNodeKey(node: XxeNode | undefined): string {
  const loc = node?.loc
  return loc
    ? `${String(loc.sourcefile ?? '').replace(/\\/g, '/')}:${loc.start?.line}:${loc.start?.column}:${loc.end?.line}:${loc.end?.column}:${node?.type}`
    : String(node?._meta?.nodehash ?? '')
}

function name(node: XxeNode | undefined): string {
  if (!node) return ''
  if (node.type === 'MemberAccess') return `${name(node.object)}.${name(node.property)}`
  if (node.type === 'ScopedType') return [name(node.scope), name(node.id)].filter(Boolean).join('.')
  return node.name ?? node.id?.name ?? ''
}

function children(node: XxeNode): XxeNode[] {
  return Object.entries(node).flatMap(([key, child]) => {
    if (['parent', 'loc', '_meta', 'comments'].includes(key)) return []
    return (Array.isArray(child) ? child : [child]).filter((n) => n && typeof n.type === 'string')
  })
}

function ancestor(node: XxeNode, type: string): XxeNode | undefined {
  const seen = new Set<XxeNode>()
  for (let current: XxeNode | undefined = node; current && !seen.has(current); current = current.parent) {
    if (current.type === type) return current
    seen.add(current)
  }
  return undefined
}

interface Value {
  id: string
  type: string
  literal?: string | boolean
  classRef?: boolean
}
interface State {
  env: Map<string, Value>
  heap: Map<string, Map<string, string | boolean>>
}
interface Callee {
  owner: string
  method: string
  constructor: boolean
}
function copy(state: State): State {
  return { env: new Map(state.env), heap: new Map([...state.heap].map(([id, settings]) => [id, new Map(settings)])) }
}

/** Object identities survive aliases; factory products receive independent configuration snapshots. */
export class JavaXxeGuards {
  private readonly imports = new Map<string, string>()
  private readonly wildcards = new Set<string>()
  private readonly localTypes = new Set<string>()
  private readonly callees = new Map<string, Callee>()
  private readonly protections = new Map<string, boolean[]>()

  constructor(readonly method: XxeNode) {
    const unit = ancestor(method, 'CompileUnit')
    const collectTypes = (node: XxeNode): void => {
      if (node.type === 'ClassDefinition') this.localTypes.add(name(node.id))
      children(node).forEach(collectTypes)
    }
    if (unit) collectTypes(unit)
    for (const statement of unit?.body ?? []) {
      const imp =
        statement.type === 'SpreadElement'
          ? statement.argument
          : statement.type === 'VariableDeclaration'
            ? statement.init
            : statement
      if (imp?.type !== 'ImportExpression') continue
      const from = String(imp.from?.value ?? '')
      if (statement.type === 'SpreadElement') this.wildcards.add(from)
      else {
        const imported = name(imp.imported)
        this.imports.set(name(imp.local) || imported, imported ? `${from}.${imported}` : from)
      }
    }
    const state: State = { env: new Map(), heap: new Map() }
    // Fields have types but no assumed constructor-time hardening or stable initializer identity.
    for (const declaration of [...(ancestor(method, 'ClassDefinition')?.body ?? []), ...(method.parameters ?? [])]) {
      if (declaration.type === 'VariableDeclaration')
        state.env.set(name(declaration.id), {
          id: xxeNodeKey(declaration),
          type: this.resolveType(name(declaration.varType)),
        })
    }
    this.statement(method.body, state)
  }

  private resolveType(type: string): string {
    const [first, ...rest] = type.split('.')
    const base = this.imports.get(first)
    if (base) return [base, ...rest].join('.')
    if (type.includes('.')) return type
    if (this.localTypes.has(type)) return `local.${type}`
    if (type === 'Boolean') return 'java.lang.Boolean'
    return (
      [...KNOWN_TYPES].find((t) => t.endsWith(`.${type}`) && this.wildcards.has(t.slice(0, -type.length - 1))) ?? type
    )
  }

  private join(left: State | undefined, right: State | undefined): State | undefined {
    if (!left) return right
    if (!right) return left
    const result: State = { env: new Map(), heap: new Map() }
    for (const [key, a] of left.env) {
      const b = right.env.get(key)
      if (b)
        result.env.set(key, a.id === b.id ? a : { id: `join:${a.id}:${b.id}`, type: a.type === b.type ? a.type : '' })
    }
    for (const [id, a] of left.heap) {
      const b = right.heap.get(id)
      if (b) result.heap.set(id, new Map([...a].filter(([key, setting]) => b.get(key) === setting)))
    }
    return result
  }

  private secure(receiver: Value | undefined, state: State): boolean {
    if (!receiver || receiver.classRef) return false
    const settings = state.heap.get(receiver.id)
    if (!settings) return false
    if (receiver.type === STREAM) return settings.get(SUPPORT_DTD) === false
    if (receiver.type.startsWith(TRANSFORM)) return settings.get(DTD) === '' && settings.get(STYLESHEET) === ''
    if (receiver.type.startsWith(VALIDATION)) return settings.get(DTD) === '' && settings.get(SCHEMA) === ''
    return (
      settings.get(DOCTYPE) === true ||
      (settings.get(GENERAL) === false && settings.get(PARAMETER) === false && settings.get(LOAD_DTD) === false) ||
      (settings.get(DTD) === '' && settings.get(SCHEMA) === '')
    )
  }

  private setterAllowed(type: string, method: string, key: string): boolean {
    if (type === STREAM) return method === 'setProperty' && [SUPPORT_DTD, ENTITIES].includes(key)
    if (!KNOWN_TYPES.has(type)) return false
    if (method === 'setFeature')
      return (
        [DOCTYPE, GENERAL, PARAMETER, LOAD_DTD].includes(key) &&
        [
          `${PARSERS}DocumentBuilderFactory`,
          `${PARSERS}SAXParserFactory`,
          'org.dom4j.io.SAXReader',
          'org.jdom.input.SAXBuilder',
          'org.jdom2.input.SAXBuilder',
          'org.xml.sax.XMLReader',
        ].includes(type)
      )
    if (type === `${PARSERS}DocumentBuilderFactory`) return method === 'setAttribute' && [DTD, SCHEMA].includes(key)
    if (type === `${TRANSFORM}TransformerFactory`) return method === 'setAttribute' && [DTD, STYLESHEET].includes(key)
    if (type === `${PARSERS}SAXParser` || type.startsWith(VALIDATION) || type === 'org.xml.sax.XMLReader') {
      return method === 'setProperty' && [DTD, SCHEMA].includes(key)
    }
    return false
  }

  private expression(node: XxeNode | undefined, state: State): Value {
    if (!node) return { id: 'unknown', type: '' }
    const id = xxeNodeKey(node)
    if (node.type === 'Identifier') {
      const bound = state.env.get(node.name)
      if (bound) return bound
      const type = this.resolveType(node.name)
      return { id, type, classRef: true, literal: CONSTANTS[type] }
    }
    if (node.type === 'Literal')
      return {
        id,
        type: '',
        literal:
          node.literalType === 'boolean' && typeof node.value === 'string'
            ? node.value === 'true'
              ? true
              : node.value === 'false'
                ? false
                : undefined
            : node.value,
      }
    if (node.type === 'VariableDeclaration' || node.type === 'AssignmentExpression') {
      const target = name(node.id ?? node.left).replace(/^this\./, '')
      const evaluated = this.expression(node.init ?? node.right, state)
      const type = this.resolveType(name(node.varType))
      const result = { ...evaluated, type: type || evaluated.type, classRef: false }
      state.env.set(target, result)
      return result
    }
    if (node.type === 'MemberAccess') {
      const field = name(node).replace(/^this\./, '')
      if (state.env.has(field)) return state.env.get(field)!
      const receiver = this.expression(node.object, state)
      const type = receiver.classRef ? `${receiver.type}.${name(node.property)}` : ''
      return { id, type, classRef: receiver.classRef, literal: CONSTANTS[type] }
    }
    if (node.type === 'CastExpression') return this.expression(node.expression ?? node.argument, state)
    if (node.type === 'BinaryExpression' && ['&&', '||'].includes(node.operator)) {
      this.expression(node.left, state)
      const optional = copy(state)
      this.expression(node.right, optional)
      Object.assign(state, this.join(state, optional))
      return { id, type: '' }
    }
    if (node.type === 'ConditionalExpression') {
      this.expression(node.test, state)
      const yes = copy(state),
        no = copy(state)
      const a = this.expression(node.consequent, yes),
        b = this.expression(node.alternative, no)
      Object.assign(state, this.join(yes, no))
      return a.id === b.id ? a : { id, type: a.type === b.type ? a.type : '' }
    }
    if (node.type === 'CallExpression' || node.type === 'NewExpression') {
      const constructor = node.type === 'NewExpression'
      const receiver = node.callee?.type === 'MemberAccess' ? this.expression(node.callee.object, state) : undefined
      const args = (node.arguments ?? []).map((arg: XxeNode) => this.expression(arg, state)) as Value[]
      const method =
        name(node.callee?.property ?? node.callee)
          .split('.')
          .pop() ?? ''
      const owner = constructor ? this.resolveType(name(node.callee)) : (receiver?.type ?? '')
      this.callees.set(id, { owner, method, constructor })
      const contexts = this.protections.get(id) ?? []
      contexts.push(this.secure(receiver, state))
      this.protections.set(id, contexts)
      if (constructor) {
        state.heap.set(id, new Map())
        return { id, type: owner }
      }
      if (receiver && KNOWN_TYPES.has(owner)) {
        if (['setFeature', 'setAttribute', 'setProperty'].includes(method)) {
          const settings = state.heap.get(receiver.id) ?? new Map<string, string | boolean>()
          const key = args[0]?.literal
          if (typeof key !== 'string') settings.clear()
          else if (this.setterAllowed(owner, method, key)) {
            const setting = args[1]?.literal
            if (setting === undefined) settings.delete(key)
            else settings.set(key, setting)
          }
          state.heap.set(receiver.id, settings)
          return { id, type: '' }
        }
        if (
          receiver.classRef &&
          ['newInstance', 'newFactory', 'newDefaultInstance', 'newDefaultFactory'].includes(method)
        ) {
          state.heap.set(id, new Map())
          return { id, type: owner }
        }
        const product = PRODUCTS[owner]?.[method]
        if (product) {
          state.heap.set(id, new Map(state.heap.get(receiver.id)))
          return { id, type: product }
        }
        if (owner === 'org.xml.sax.helpers.XMLReaderFactory' && method === 'createXMLReader')
          return { id, type: 'org.xml.sax.XMLReader' }
        if (
          ['parse', 'read', 'build', 'transform', 'validate', 'createXMLStreamReader', 'createXMLEventReader'].includes(
            method
          )
        )
          return { id, type: '' }
        // Unknown mutators (including reset) cannot preserve a proof of hardening.
        if (!receiver.classRef) state.heap.delete(receiver.id)
      }
      // A helper may mutate a factory argument. Interprocedural guard effects are not assumed.
      args.forEach((arg) => state.heap.delete(arg.id))
      return { id, type: '' }
    }
    children(node).forEach((child) => this.expression(child, state))
    return { id, type: '' }
  }

  private statement(node: XxeNode | undefined, state: State): State | undefined {
    if (!node || ['FunctionDefinition', 'ClassDefinition'].includes(node.type ?? '')) return state
    if (node.type === 'ScopedStatement' || node.type === 'Sequence') {
      let result: State | undefined = state
      const body: XxeNode[] = node.body ?? node.expressions ?? []
      const previous = new Map(
        body.filter((n) => n.type === 'VariableDeclaration').map((n) => [name(n.id), state.env.get(name(n.id))])
      )
      for (const child of body) {
        if (!result) break
        result = this.statement(child, result)
      }
      if (result)
        for (const [key, old] of previous) {
          if (old) result.env.set(key, old)
          else result.env.delete(key)
        }
      return result
    }
    if (node.type === 'IfStatement') {
      this.expression(node.test, state)
      return this.join(this.statement(node.consequent, copy(state)), this.statement(node.alternative, copy(state)))
    }
    if (['ReturnStatement', 'ThrowStatement', 'ContinueStatement', 'BreakStatement'].includes(node.type ?? '')) {
      this.expression(node.argument, state)
      return undefined
    }
    if (['WhileStatement', 'ForStatement', 'RangeStatement'].includes(node.type ?? '')) {
      if (node.init) this.expression(node.init, state)
      // A back edge can reset/reassign an outer factory. Only in-iteration settings establish a proof.
      state.heap.clear()
      const iteration = copy(state)
      this.expression(node.test ?? node.iterable, iteration)
      this.statement(node.body, iteration)
      state.heap.clear()
      return this.join(state, iteration)
    }
    if (node.type === 'TryStatement') {
      let result = this.statement(node.body ?? node.block, copy(state))
      for (const handler of node.handlers ?? node.catchClauses ?? []) {
        const caught = copy(state)
        caught.heap.clear()
        result = this.join(result, this.statement(handler.body, caught))
      }
      const finalizer = node.finalizer ?? node.finally
      return finalizer ? this.statement(finalizer, result ?? copy(state)) : result
    }
    if (node.type === 'SwitchStatement' || node.type === 'LabeledStatement') {
      for (const child of children(node)) {
        const branch = copy(state)
        branch.heap.clear()
        this.statement(child, branch)
      }
      state.heap.clear()
      return state
    }
    this.expression(node.type === 'ExpressionStatement' ? node.expression : node, state)
    return state
  }

  protects(call: XxeNode): boolean {
    // Multi-way transfers are deliberately outside the must-analysis model.
    const seen = new Set<XxeNode>()
    for (
      let current: XxeNode | undefined = call;
      current && current !== this.method && !seen.has(current);
      current = current.parent
    ) {
      if (['SwitchStatement', 'LabeledStatement'].includes(current.type ?? '')) return false
      seen.add(current)
    }
    const contexts = this.protections.get(xxeNodeKey(call))
    return Boolean(contexts?.length && contexts.every(Boolean))
  }

  matchesCallee(call: XxeNode, rule: { calleeType?: string; fsig?: string }): boolean {
    const callee = this.calleeInfo(call)
    return Boolean(callee && !callee.constructor && callee.owner === rule.calleeType && callee.method === rule.fsig)
  }

  calleeInfo(call: XxeNode): Callee | undefined {
    return this.callees.get(xxeNodeKey(call))
  }

  isServletSource(call: XxeNode): boolean {
    const callee = this.calleeInfo(call)
    return Boolean(
      callee &&
      /^(javax|jakarta)\.servlet\.(http\.HttpServletRequest|ServletRequest)$/.test(callee.owner) &&
      ['getParameter', 'getParameterValues', 'getInputStream', 'getReader', 'getHeader'].includes(callee.method)
    )
  }

  propagatesInput(call: XxeNode): boolean {
    const callee = this.calleeInfo(call)
    return Boolean(
      callee?.constructor &&
      [
        'org.xml.sax.InputSource',
        'javax.xml.transform.stream.StreamSource',
        'java.io.StringReader',
        'java.io.ByteArrayInputStream',
      ].includes(callee.owner)
    )
  }
}
