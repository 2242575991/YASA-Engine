/** Local, fail-closed guard proofs for the opt-in CWE-502 checker. */
export interface DeserNode {
  type?: string
  [key: string]: any
}

export interface DeserDecision {
  receiverType: string
  guarded: boolean
  unsafeFastjson: boolean
}

interface Value {
  typeName: string
  origin?: DeserNode
  expression?: DeserNode
  filterSafe?: boolean
}

interface Guard {
  filter: boolean
  constructor: boolean
  resolveClass: boolean
  denyAll: boolean
  allowlist: boolean
  autoType: boolean
  literalList: boolean
}

interface Flow {
  bindings: Map<string, Value>
  heap: Map<DeserNode, Guard>
  globalAutoType: boolean
  terminated: boolean
}

const LIBRARIES: Record<string, string[]> = {
  ObjectInputStream: ['java.io.ObjectInputStream'],
  XMLDecoder: ['java.beans.XMLDecoder'],
  Yaml: ['org.yaml.snakeyaml.Yaml'],
  SafeConstructor: ['org.yaml.snakeyaml.constructor.SafeConstructor'],
  XStream: ['com.thoughtworks.xstream.XStream'],
  Kryo: ['com.esotericsoftware.kryo.Kryo'],
  HessianInput: ['com.caucho.hessian.io.HessianInput'],
  Hessian2Input: ['com.caucho.hessian.io.Hessian2Input'],
  JSON: ['com.alibaba.fastjson.JSON', 'com.alibaba.fastjson2.JSON'],
  ParserConfig: ['com.alibaba.fastjson.parser.ParserConfig'],
  ObjectInputFilter: ['java.io.ObjectInputFilter'],
  NoTypePermission: ['com.thoughtworks.xstream.security.NoTypePermission'],
  Status: ['java.io.ObjectInputFilter.Status'],
  Set: ['java.util.Set'],
  List: ['java.util.List'],
}

export function javaDeserName(node: DeserNode | undefined): string {
  if (!node) return ''
  if (node.type === 'Identifier') return node.name || ''
  if (node.type === 'SuperExpression') return 'super'
  if (node.type === 'ThisExpression') return 'this'
  if (node.type === 'ScopedType') {
    return [javaDeserName(node.scope), javaDeserName(node.id)].filter(Boolean).join('.')
  }
  if (node.type === 'MemberAccess') {
    return [javaDeserName(node.object), javaDeserName(node.property)].filter(Boolean).join('.')
  }
  return ''
}

function libraryType(name: string, simple: string): boolean {
  return name === simple || Boolean(LIBRARIES[simple]?.includes(name))
}

function children(node: DeserNode): DeserNode[] {
  const result: DeserNode[] = []
  for (const [key, value] of Object.entries(node)) {
    if (['parent', '_meta', 'loc', 'comments', 'tokens'].includes(key)) continue
    for (const child of Array.isArray(value) ? value : [value]) {
      if (child && typeof child === 'object' && typeof child.type === 'string') result.push(child)
    }
  }
  return result
}

function statements(node: DeserNode | undefined): DeserNode[] {
  if (!node) return []
  return Array.isArray(node.body) ? node.body : [node]
}

function emptyGuard(): Guard {
  return {
    filter: false,
    constructor: false,
    resolveClass: false,
    denyAll: false,
    allowlist: false,
    autoType: false,
    literalList: false,
  }
}

function copyFlow(flow: Flow): Flow {
  return {
    ...flow,
    bindings: new Map(flow.bindings),
    heap: new Map([...flow.heap].map(([key, guard]) => [key, { ...guard }])),
  }
}

function mergeFlow(target: Flow, left: Flow, right: Flow): void {
  if (left.terminated !== right.terminated) {
    Object.assign(target, left.terminated ? right : left)
    return
  }
  target.terminated = left.terminated && right.terminated
  target.globalAutoType = left.globalAutoType || right.globalAutoType
  target.bindings = new Map()
  for (const [name, value] of left.bindings) {
    const other = right.bindings.get(name)
    if (other && value.origin === other.origin && value.expression === other.expression)
      target.bindings.set(name, value)
    else if (other?.typeName === value.typeName) target.bindings.set(name, { typeName: value.typeName })
  }
  target.heap = new Map()
  for (const [origin, guard] of left.heap) {
    const other = right.heap.get(origin) || emptyGuard()
    const merged = emptyGuard()
    for (const key of Object.keys(merged) as Array<keyof Guard>) merged[key] = guard[key] && other[key]
    merged.autoType = guard.autoType || other.autoType
    target.heap.set(origin, merged)
  }
}

/** JEP 290 patterns are first-match: an earlier universal allow defeats a trailing reject. */
export function isRejectingJavaFilter(pattern: string): boolean {
  const tokens = pattern
    .split(';')
    .map((part) => part.trim())
    .filter(Boolean)
  if (tokens.pop() !== '!*') return false
  return tokens.every((token) => {
    if (token.startsWith('!') || /^(maxdepth|maxrefs|maxbytes|maxarray)=\d+$/.test(token)) return true
    const classPattern = token.split('/').pop()
    return Boolean(classPattern && classPattern !== '*' && classPattern !== '**' && !token.includes('='))
  })
}

/** Analyze one function; the surrounding compilation unit supplies imports and local subclasses. */
export function analyzeJavaDeserGuards(fn: DeserNode, compilationUnit: DeserNode = fn): Map<DeserNode, DeserDecision> {
  const decisions = new Map<DeserNode, DeserDecision>()
  const imports = new Map<string, string>()
  const classes = new Map<string, DeserNode>()
  const fields = new Map<DeserNode, Map<string, Value>>()
  const owners = new Map<DeserNode, DeserNode>()
  const globalConfig: DeserNode = { type: 'GlobalParserConfig' }
  const seen = new Set<DeserNode>()
  const allNodes: DeserNode[] = []
  const collect = (node: DeserNode, owner?: DeserNode): void => {
    if (seen.has(node)) return
    seen.add(node)
    allNodes.push(node)
    if (node.type === 'ClassDefinition') owner = node
    if (owner) owners.set(node, owner)
    if (node.type === 'ImportExpression' && typeof node.from?.value === 'string') {
      const imported = javaDeserName(node.imported)
      if (imported) imports.set(javaDeserName(node.local) || imported, `${node.from.value}.${imported}`)
    }
    if (node.type === 'ClassDefinition') classes.set(javaDeserName(node.id), node)
    children(node).forEach((child) => collect(child, owner))
  }
  collect(compilationUnit)
  const qualify = (name: string): string =>
    imports.get(name) || (classes.has(name) && LIBRARIES[name] ? `local.${name}` : name)
  const qualifiedName = (node: DeserNode | undefined): string => {
    const [head, ...tail] = javaDeserName(node).split('.')
    return [qualify(head), ...tail].join('.')
  }
  const dereference = (
    node: DeserNode | undefined,
    flow: Flow,
    trail = new Set<DeserNode>()
  ): DeserNode | undefined => {
    if (!node || trail.has(node)) return undefined
    if (node.type !== 'Identifier') return node
    trail.add(node)
    const expression = flow.bindings.get(node.name)?.expression
    return expression ? dereference(expression, flow, trail) : node
  }
  const literalList = (node: DeserNode | undefined, flow: Flow): DeserNode[] => {
    const value = node?.type === 'Identifier' ? flow.bindings.get(node.name) : undefined
    if (value?.origin && !flow.heap.get(value.origin)?.literalList) return []
    const expression = dereference(node, flow)
    if (!expression) return []
    if (expression.type === 'ObjectExpression')
      return (expression.properties || []).map((item: DeserNode) => item.value)
    if (expression.type === 'ArrayExpression') return expression.elements || []
    if (
      expression.type === 'CallExpression' &&
      /^(?:java\.util\.)?(?:Set\.of|List\.of|Collections\.singleton(?:List)?)$/.test(qualifiedName(expression.callee))
    ) {
      return expression.arguments || []
    }
    return []
  }
  const classOrName = (node: DeserNode): boolean =>
    (node.type === 'Literal' && typeof node.value === 'string' && /^[\w.$]+$/.test(node.value)) ||
    (node.type === 'MemberAccess' &&
      javaDeserName(node.property) === 'class' &&
      !['Object', 'Class'].includes(javaDeserName(node.object).split('.').pop() || ''))
  const allowlist = (node: DeserNode | undefined, flow: Flow, wildcard = false): boolean => {
    const items = literalList(node, flow)
    return (
      items.length > 0 &&
      items.every((item) =>
        wildcard
          ? item.type === 'Literal' && typeof item.value === 'string' && /^[\w.$]+(?:\.\*{1,2})?$/.test(item.value)
          : classOrName(item)
      )
    )
  }
  // Only literal immutable collections are usable as field allowlists, and any visible write disqualifies them.
  for (const cls of classes.values()) {
    const globals = new Map<string, Value>()
    fields.set(cls, globals)
    for (const field of statements(cls)) {
      if (field.type !== 'VariableDeclaration' || !field.init) continue
      const name = javaDeserName(field.id)
      const written = allNodes.some(
        (node) =>
          node.type === 'AssignmentExpression' &&
          [name, `this.${name}`, `${javaDeserName(cls.id)}.${name}`].includes(javaDeserName(node.left))
      )
      if (
        !written &&
        /^(?:java\.util\.)?(?:Set\.of|List\.of|Collections\.singleton(?:List)?)$/.test(qualifiedName(field.init.callee))
      ) {
        globals.set(name, { typeName: '', expression: field.init })
      }
    }
  }
  const isSubject = (node: DeserNode | undefined, flow: Flow, parameter: string, getter: string): boolean => {
    const expression = dereference(node, flow)
    return (
      expression?.type === 'CallExpression' &&
      javaDeserName(expression.callee) === `${parameter}.${getter}` &&
      expression.arguments?.length === 0
    )
  }
  // true: test admits only listed classes; false: test identifies classes outside that list.
  const allowTest = (node: DeserNode, flow: Flow, parameter: string, getter: string): boolean | undefined => {
    if (node.type === 'UnaryExpression' && node.operator === '!') {
      const inner = allowTest(node.argument, flow, parameter, getter)
      return inner === undefined ? undefined : !inner
    }
    if (node.type === 'BinaryExpression') {
      if (
        node.operator === '||' &&
        allowTest(node.left, flow, parameter, getter) === true &&
        allowTest(node.right, flow, parameter, getter) === true
      )
        return true
      if (
        node.operator === '&&' &&
        allowTest(node.left, flow, parameter, getter) === false &&
        allowTest(node.right, flow, parameter, getter) === false
      )
        return false
      if (
        ['==', '!='].includes(node.operator) &&
        ((isSubject(node.left, flow, parameter, getter) && classOrName(node.right)) ||
          (isSubject(node.right, flow, parameter, getter) && classOrName(node.left)))
      )
        return node.operator === '=='
    }
    if (
      node.type === 'CallExpression' &&
      javaDeserName(node.callee.property) === 'contains' &&
      allowlist(node.callee.object, flow) &&
      isSubject(node.arguments?.[0], flow, parameter, getter)
    )
      return true
    if (node.type === 'CallExpression' && javaDeserName(node.callee.property) === 'equals') {
      const left = node.callee.object
      const right = node.arguments?.[0]
      if (
        right &&
        ((isSubject(left, flow, parameter, getter) && classOrName(right)) ||
          (isSubject(right, flow, parameter, getter) && classOrName(left)))
      )
        return true
    }
    return undefined
  }
  const status = (node: DeserNode | undefined, expected: string): boolean => {
    const name = qualifiedName(node)
    return (
      name === `ObjectInputFilter.Status.${expected}` ||
      name === `java.io.ObjectInputFilter.Status.${expected}` ||
      name === `Status.${expected}`
    )
  }
  const single = (node: DeserNode | undefined): DeserNode | undefined => {
    const body = statements(node)
    return body.length === 1 ? body[0] : undefined
  }
  const rejectingBody = (method: DeserNode, flow: Flow, resolve = false): boolean => {
    const local = copyFlow(flow)
    const owner = owners.get(method)
    if (resolve && owner) local.bindings = new Map(fields.get(owner))
    const parameter = javaDeserName(method.parameters?.[0]?.id)
    if (!parameter || method.parameters?.length !== 1) return false
    if (
      resolve &&
      !['ObjectStreamClass', 'java.io.ObjectStreamClass'].includes(javaDeserName(method.parameters[0].varType))
    )
      return false
    const body = [...statements(method.body)]
    while (body[0]?.type === 'VariableDeclaration') {
      const declaration = body.shift()!
      local.bindings.set(javaDeserName(declaration.id), { typeName: '', expression: declaration.init })
    }
    const terminal = (node: DeserNode | undefined, reject: boolean): boolean => {
      const statement = single(node)
      if (resolve) {
        return reject
          ? statement?.type === 'ThrowStatement'
          : statement?.type === 'ReturnStatement' &&
              javaDeserName(statement.argument?.callee) === 'super.resolveClass' &&
              javaDeserName(statement.argument?.arguments?.[0]) === parameter
      }
      const expression = statement?.type === 'ReturnStatement' ? statement.argument : statement
      return reject ? status(expression, 'REJECTED') : status(expression, 'ALLOWED') || status(expression, 'UNDECIDED')
    }
    if (!resolve && body.length === 1 && terminal(body[0], true)) return true
    if (!resolve && body.length === 1) {
      const expression = body[0].type === 'ReturnStatement' ? body[0].argument : body[0]
      if (expression?.type === 'ConditionalExpression') {
        const test = allowTest(expression.test, local, parameter, 'serialClass')
        return test === true
          ? terminal(expression.consequent, false) && terminal(expression.alternative, true)
          : test === false && terminal(expression.consequent, true) && terminal(expression.alternative, false)
      }
    }
    const gate = body[0]
    if (gate?.type !== 'IfStatement') return false
    const test = allowTest(gate.test, local, parameter, resolve ? 'getName' : 'serialClass')
    if (body.length === 2 && !gate.alternative && test === false)
      return terminal(gate.consequent, true) && terminal(body[1], false)
    return body.length === 1 && test === true && terminal(gate.consequent, false) && terminal(gate.alternative, true)
  }
  const nativeClass = (name: string, visited = new Set<string>()): boolean => {
    if (libraryType(qualify(name), 'ObjectInputStream')) return true
    if (visited.has(name)) return false
    visited.add(name)
    return (classes.get(name)?.supers || []).some((base: DeserNode) => nativeClass(javaDeserName(base), visited))
  }
  const filterProof = (node: DeserNode | undefined, flow: Flow): boolean => {
    const expression = dereference(node, flow)
    if (expression?.type === 'FunctionDefinition') return rejectingBody(expression, flow)
    if (
      expression?.type !== 'CallExpression' ||
      !/^(?:java\.io\.)?ObjectInputFilter\.Config\.createFilter$/.test(qualifiedName(expression.callee))
    )
      return false
    const pattern = dereference(expression.arguments?.[0], flow)
    return pattern?.type === 'Literal' && typeof pattern.value === 'string' && isRejectingJavaFilter(pattern.value)
  }
  const owner = owners.get(fn)
  const flow: Flow = {
    bindings: new Map(owner ? fields.get(owner) : []),
    heap: new Map(),
    globalAutoType: false,
    terminated: false,
  }
  const forgetSafety = (current: Flow): void => {
    for (const [origin, guard] of current.heap) current.heap.set(origin, { ...emptyGuard(), autoType: guard.autoType })
  }
  const guardOf = (value: Value, current: Flow): Guard | undefined =>
    value.origin ? current.heap.get(value.origin) : undefined
  const fresh = (node: DeserNode, typeName: string, current: Flow): Value => {
    const value = { typeName, origin: node, expression: node }
    current.heap.set(node, emptyGuard())
    return value
  }
  const evaluate = (node: DeserNode | undefined, current: Flow): Value => {
    if (!node) return { typeName: '' }
    if (node.type === 'Identifier')
      return current.bindings.get(node.name) || { typeName: qualify(node.name), expression: node }
    if (node.type === 'Literal') return { typeName: '', expression: node }
    if (node.type === 'FunctionDefinition')
      return { typeName: '', expression: node, filterSafe: rejectingBody(node, current) }
    if (node.type === 'ObjectExpression' || node.type === 'ArrayExpression') {
      children(node).forEach((child) => evaluate(child, current))
      const value = fresh(node, '', current)
      guardOf(value, current)!.literalList = true
      return value
    }
    if (node.type === 'ScopedStatement' || node.type === 'BlockStatement') {
      const declared = new Map<string, Value | undefined>()
      for (const statement of statements(node)) {
        if (current.terminated) break
        if (statement.type === 'VariableDeclaration')
          declared.set(javaDeserName(statement.id), current.bindings.get(javaDeserName(statement.id)))
        evaluate(statement, current)
      }
      for (const [name, previous] of declared) {
        if (previous) current.bindings.set(name, previous)
        else current.bindings.delete(name)
      }
      return { typeName: '' }
    }
    if (node.type === 'VariableDeclaration') {
      const value = node.init
        ? evaluate(node.init, current)
        : fresh(node, qualify(javaDeserName(node.varType)), current)
      const bound = { ...value, typeName: value.typeName || qualify(javaDeserName(node.varType)) }
      current.bindings.set(javaDeserName(node.id), bound)
      return bound
    }
    if (node.type === 'AssignmentExpression') {
      const value = evaluate(node.right, current)
      const name = javaDeserName(node.left)
      if (node.left?.type === 'MemberAccess') {
        const container = guardOf(evaluate(node.left.object, current), current)
        if (container) container.literalList = false
      }
      if (javaDeserName(node.left?.property) === 'resolveClass' && node.right?.type === 'FunctionDefinition') {
        const receiver = evaluate(node.left.object, current)
        const guard = guardOf(receiver, current)
        if (guard && nativeClass(receiver.typeName)) guard.resolveClass = rejectingBody(node.right, current, true)
      } else current.bindings.set(name, value)
      if (name.endsWith('JSON.DEFAULT_PARSER_FEATURE')) current.globalAutoType = true
      return value
    }
    if (node.type === 'Sequence' || node.type === 'SequenceExpression') {
      let value: Value = { typeName: '' }
      for (const expression of node.expressions || []) value = evaluate(expression, current)
      return value
    }
    if (node.type === 'IfStatement' || node.type === 'ConditionalExpression') {
      evaluate(node.test, current)
      const left = copyFlow(current)
      const right = copyFlow(current)
      evaluate(node.consequent, left)
      evaluate(node.alternative || node.alternate, right)
      mergeFlow(current, left, right)
      return { typeName: '' }
    }
    if (node.type === 'BinaryExpression' && ['&&', '||'].includes(node.operator)) {
      evaluate(node.left, current)
      const optional = copyFlow(current)
      evaluate(node.right, optional)
      mergeFlow(current, copyFlow(current), optional)
      return { typeName: '' }
    }
    if (node.type === 'NewExpression') {
      const args: Value[] = (node.arguments || []).map((arg: DeserNode) => evaluate(arg, current))
      const value = fresh(node, qualify(javaDeserName(node.callee)), current)
      const guard = guardOf(value, current)!
      guard.constructor =
        libraryType(value.typeName, 'Yaml') &&
        libraryType(args[0]?.typeName || '', 'SafeConstructor') &&
        args[0]?.expression?.type === 'NewExpression'
      const cls = classes.get(value.typeName)
      const resolver = statements(cls).find(
        (member) => member.type === 'FunctionDefinition' && javaDeserName(member.id) === 'resolveClass'
      )
      guard.resolveClass = nativeClass(value.typeName) && Boolean(resolver && rejectingBody(resolver, current, true))
      return value
    }
    if (node.type === 'CallExpression') {
      const receiver = evaluate(node.callee?.object, current)
      const args: Value[] = (node.arguments || []).map((arg: DeserNode) => evaluate(arg, current))
      const method = javaDeserName(node.callee?.property)
      const guard = guardOf(receiver, current)
      const receiverType = nativeClass(receiver.typeName) ? 'ObjectInputStream' : receiver.typeName
      const unsafeFastjson =
        current.globalAutoType ||
        args.some((arg, index) => {
          const expression = dereference(node.arguments[index], current)
          const name = javaDeserName(expression)
          const hasAutoType = (candidate: DeserNode | undefined): boolean =>
            Boolean(
              candidate &&
              candidate.type !== 'FunctionDefinition' &&
              (/(?:^|\.)SupportAutoType(?:\.mask)?$/.test(javaDeserName(candidate)) ||
                children(candidate).some(hasAutoType))
            )
          return (
            hasAutoType(expression) ||
            Boolean(guardOf(arg, current)?.autoType) ||
            (index > 0 &&
              (/^(?:java\.lang\.)?(Object|Class)\.class$/.test(name) ||
                /^(?:java\.lang\.)?Class$/.test(arg.typeName) ||
                /^(?:java\.lang\.)?Class\.forName$/.test(javaDeserName(expression?.callee)) ||
                javaDeserName(expression?.callee?.property) === 'loadClass'))
          )
        })
      const guarded =
        (libraryType(receiverType, 'ObjectInputStream') && Boolean(guard?.filter || guard?.resolveClass)) ||
        (libraryType(receiverType, 'Yaml') && Boolean(guard?.constructor)) ||
        (libraryType(receiverType, 'XStream') && Boolean(guard?.denyAll && guard?.allowlist))
      const previous = decisions.get(node)
      decisions.set(node, {
        receiverType,
        guarded: guarded && (previous?.guarded ?? true),
        unsafeFastjson: unsafeFastjson || Boolean(previous?.unsafeFastjson),
      })
      if (method === 'setObjectInputFilter' && guard && nativeClass(receiver.typeName))
        guard.filter = Boolean(args[0]?.filterSafe)
      else if (method === 'addPermission' && guard && libraryType(receiver.typeName, 'XStream')) {
        const permission = qualifiedName(node.arguments?.[0])
        guard.denyAll = /^(?:com\.thoughtworks\.xstream\.security\.)?NoTypePermission\.NONE$/.test(permission)
        guard.allowlist = false
      } else if (method === 'setupDefaultSecurity' && libraryType(receiver.typeName, 'XStream')) {
        const target = args[0] && guardOf(args[0], current)
        if (target) {
          target.denyAll = true
          target.allowlist = false
        }
      } else if (
        ['allowTypes', 'allowTypesByWildcard', 'allowTypeHierarchy'].includes(method) &&
        guard &&
        libraryType(receiver.typeName, 'XStream')
      ) {
        if (
          method === 'allowTypeHierarchy' ||
          !allowlist(node.arguments?.[0], current, method === 'allowTypesByWildcard')
        ) {
          guard.denyAll = false
          guard.allowlist = false
        } else guard.allowlist = true
      } else if (method === 'setAutoTypeSupport' && libraryType(receiver.typeName, 'ParserConfig')) {
        const literal = dereference(node.arguments?.[0], current)
        const disabled = literal?.value === false || (literal?.literalType === 'boolean' && literal.value === 'false')
        const enabled = !disabled
        if (receiver.origin === globalConfig) current.globalAutoType = enabled
        if (guard) guard.autoType = enabled
      } else if (method === 'getGlobalInstance' && libraryType(receiver.typeName, 'ParserConfig')) {
        if (!current.heap.has(globalConfig)) current.heap.set(globalConfig, emptyGuard())
        return { typeName: receiver.typeName, origin: globalConfig }
      } else if (
        ![
          'readObject',
          'readUnshared',
          'load',
          'loadAll',
          'loadAs',
          'fromXML',
          'parse',
          'parseObject',
          'readClassAndObject',
          'readObjectOrNull',
        ].includes(method)
      ) {
        // A helper may mutate passed objects. Never export its unknown effects as a safety proof.
        for (const value of [receiver, ...args]) {
          const escaped = guardOf(value, current)
          if (escaped) {
            escaped.filter = false
            escaped.denyAll = false
            escaped.allowlist = false
            escaped.literalList = false
          }
        }
      }
      if (/^(?:java\.io\.)?ObjectInputFilter\.Config\.createFilter$/.test(qualifiedName(node.callee))) {
        return { typeName: 'ObjectInputFilter', expression: node, filterSafe: filterProof(node, current) }
      }
      if (/^(?:java\.util\.)?(?:Set\.of|List\.of|Collections\.singleton(?:List)?)$/.test(qualifiedName(node.callee))) {
        const value = fresh(node, '', current)
        guardOf(value, current)!.literalList = true
        return value
      }
      return { typeName: '', expression: node }
    }
    if (node.type === 'MemberAccess')
      return current.bindings.get(javaDeserName(node)) || { typeName: qualify(javaDeserName(node)), expression: node }
    if (node.type === 'ReturnStatement' || node.type === 'ThrowStatement') {
      evaluate(node.argument, current)
      current.terminated = true
      return { typeName: '' }
    }
    if (/^(?:For|While|DoWhile|ForIn|ForOf)Statement$/.test(node.type || '')) {
      forgetSafety(current)
      evaluate(node.init, current)
      evaluate(node.test, current)
      const iteration = copyFlow(current)
      evaluate(node.body, iteration)
      evaluate(node.update, iteration)
      iteration.terminated = false
      mergeFlow(current, copyFlow(current), iteration)
      forgetSafety(current)
      return { typeName: '' }
    }
    if (node.type === 'TryStatement') {
      forgetSafety(current)
      const attempted = copyFlow(current)
      evaluate(node.body, attempted)
      for (const handler of node.handlers || []) {
        const caught = copyFlow(current)
        evaluate(handler.body, caught)
        mergeFlow(attempted, copyFlow(attempted), caught)
      }
      Object.assign(current, attempted)
      evaluate(node.finalizer, current)
      return { typeName: '' }
    }
    if (node.type === 'ClassDefinition') return { typeName: '' }
    // Generic expressions have ordered operands. Unknown control flow cannot establish guards.
    const control = /Statement$|Clause$/.test(node.type || '')
    if (control) forgetSafety(current)
    for (const child of children(node)) {
      if (control) forgetSafety(current)
      evaluate(child, current)
    }
    if (control) forgetSafety(current)
    return { typeName: '', expression: node }
  }
  for (const parameter of fn.parameters || []) evaluate(parameter, flow)
  evaluate(fn.body || fn, flow)
  return decisions
}

/** Fresh rule objects prevent source-tag initialization from sharing state between checker instances. */
export function javaDeserRuleConfig(): Record<string, any> {
  const sink = (calleeType: string, fsig: string, receiver = false): Record<string, any> => ({
    calleeType,
    fsig,
    ...(receiver ? {} : { args: ['0'] }),
    attribute: 'CWE-502',
  })
  return {
    checkerIds: ['taint_flow_java_deser_guard'],
    sources: {
      FuncCallReturnValueTaintSource: ['HttpServletRequest', 'ServletRequest'].flatMap((calleeType) =>
        ['getParameter', 'getHeader', 'getInputStream', 'getReader'].map((fsig) => ({ calleeType, fsig }))
      ),
    },
    sinks: {
      ObjectTaintFuncCallSink: [
        sink('ObjectInputStream', 'readObject', true),
        sink('ObjectInputStream', 'readUnshared', true),
        sink('XMLDecoder', 'readObject', true),
        sink('HessianInput', 'readObject', true),
        sink('Hessian2Input', 'readObject', true),
      ],
      FuncCallTaintSink: [
        ...['load', 'loadAll', 'loadAs'].map((method) => sink('Yaml', method)),
        sink('XStream', 'fromXML'),
        ...['readObject', 'readObjectOrNull', 'readClassAndObject'].map((method) => sink('Kryo', method)),
        sink('JSON', 'parseObject'),
        sink('JSON', 'parse'),
      ],
    },
  }
}
