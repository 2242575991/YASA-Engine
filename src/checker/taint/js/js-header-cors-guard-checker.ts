import fs from 'fs'
import ts from 'typescript'
import type { TaintFinding } from '../../../engine/analyzer/common/common-types'
import {
  conditionProofs,
  crlfCharacters,
  DEFAULT_HEADER_CORS_RULE,
  HEADER_CORS_CHECKER_ID,
  headerCorsOptions,
  isExactOrigin,
  member,
  unwrap,
} from './js-header-cors-guards'
import type { GuardProof, HeaderCorsOptions } from './js-header-cors-guards'

const Checker = require('../../common/checker')
const Config = require('../../../config')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')

type Value = {
  id: string
  constant?: string | number | boolean | null
  source?: ts.Node
  crlf?: number
  origin?: boolean
  allowed?: boolean
  wildcard?: boolean
  role?: 'request' | 'input' | 'response' | 'context' | 'cookie' | 'cors'
  ref?: string
}
type HeapObject = {
  properties: Map<string, Value>
  origins?: string[]
  collection?: 'array' | 'set'
}
type OriginSetting = { node: ts.Node; dangerous: boolean; source?: ts.Node }
type CredentialSetting = { node: ts.Node; enabled: boolean }
type CorsState = { origins: OriginSetting[]; credentials: CredentialSetting[] }
type State = {
  vars: Map<string, Value>
  heap: Map<string, HeapObject>
  fields: Map<string, Value>
  facts: Map<string, GuardProof>
  cors: Map<string, CorsState>
  stopped: boolean
}
type FunctionNode =
  | ts.FunctionDeclaration
  | ts.FunctionExpression
  | ts.ArrowFunction
  | ts.MethodDeclaration
  | ts.GetAccessorDeclaration
  | ts.SetAccessorDeclaration

const unknown = (id: string): Value => ({ id })

function clone(state: State): State {
  return {
    vars: new Map(state.vars),
    heap: new Map([...state.heap].map(([id, object]) => [id, { ...object, properties: new Map(object.properties) }])),
    fields: new Map(state.fields),
    facts: new Map(state.facts),
    cors: new Map(
      [...state.cors].map(([id, cors]) => [id, { origins: [...cors.origins], credentials: [...cors.credentials] }])
    ),
    stopped: state.stopped,
  }
}

function joinValue(a: Value, b: Value): Value {
  return {
    id: a.id === b.id ? a.id : [a.id, b.id].sort().join('|'),
    constant: a.constant === b.constant ? a.constant : undefined,
    source: a.source || b.source,
    crlf: (a.source ? a.crlf || 0 : 3) & (b.source ? b.crlf || 0 : 3),
    origin: a.origin || b.origin,
    allowed: (!a.source || a.allowed) && (!b.source || b.allowed),
    wildcard: a.wildcard || b.wildcard,
    role: a.role === b.role ? a.role : undefined,
    ref: a.ref === b.ref ? a.ref : undefined,
  }
}

function join(a: State, b: State): State {
  if (a.stopped) return b
  if (b.stopped) return a
  const result = clone(a)
  for (const key of new Set([...a.vars.keys(), ...b.vars.keys()])) {
    result.vars.set(key, joinValue(a.vars.get(key) || unknown(key), b.vars.get(key) || unknown(key)))
  }
  for (const key of new Set([...a.fields.keys(), ...b.fields.keys()])) {
    result.fields.set(key, joinValue(a.fields.get(key) || unknown(key), b.fields.get(key) || unknown(key)))
  }
  for (const [key, value] of b.heap) {
    const other = a.heap.get(key)
    if (!other) {
      result.heap.set(key, value)
      continue
    }
    const properties = new Map<string, Value>()
    for (const name of new Set([...value.properties.keys(), ...other.properties.keys()])) {
      properties.set(
        name,
        joinValue(other.properties.get(name) || unknown(name), value.properties.get(name) || unknown(name))
      )
    }
    result.heap.set(key, {
      properties,
      collection: value.collection === other.collection ? value.collection : undefined,
      origins: JSON.stringify(value.origins) === JSON.stringify(other.origins) ? value.origins : undefined,
    })
  }
  result.facts.clear()
  for (const [key, proof] of a.facts) {
    const other = b.facts.get(key)
    if (other) result.facts.set(key, { id: key, crlf: proof.crlf & other.crlf, origin: proof.origin && other.origin })
  }
  for (const [key, cors] of b.cors) {
    const other = a.cors.get(key)
    result.cors.set(key, {
      origins: [...new Set([...(other?.origins || []), ...cors.origins])],
      credentials: [...new Set([...(other?.credentials || []), ...cors.credentials])],
    })
  }
  return result
}

/** Local, flow-sensitive analysis; findings use YASA's existing taint output. */
class HeaderCorsScanner {
  private readonly file: ts.SourceFile
  private readonly findings = new Map<string, TaintFinding>()
  private readonly functions = new Set<FunctionNode>()

  constructor(
    source: string,
    filename: string,
    private readonly options: HeaderCorsOptions
  ) {
    this.file = ts.createSourceFile(filename, source, ts.ScriptTarget.Latest, true)
  }

  scan(): TaintFinding[] {
    const state: State = {
      vars: new Map(),
      heap: new Map(),
      fields: new Map(),
      facts: new Map(),
      cors: new Map(),
      stopped: false,
    }
    for (const name of [
      ...this.options.requestNames,
      ...this.options.responseNames,
      ...this.options.contextNames,
      'cors',
    ]) {
      state.vars.set(name, this.parameter(name, `global:${name}`))
    }
    // Module declarations may close over constants declared after the function.
    const declarations = this.file.statements.filter(ts.isFunctionDeclaration)
    for (const declaration of declarations)
      if (declaration.name) state.vars.set(declaration.name.text, unknown(this.id(declaration)))
    const finalState = this.statements(
      this.file.statements.filter((node) => !ts.isFunctionDeclaration(node)),
      state
    )
    for (const declaration of declarations) this.functionBody(declaration, finalState)
    return [...this.findings.values()]
  }

  private id(node: ts.Node): string {
    return `node:${node.pos}:${node.end}`
  }

  private parameter(name: string, id: string): Value {
    if (this.options.requestNames.includes(name)) return { id, role: 'request' }
    if (this.options.responseNames.includes(name)) return { id, ref: id, role: 'response' }
    if (this.options.contextNames.includes(name)) return { id, ref: id, role: 'context' }
    if (name === 'cors') return { id, role: 'cors' }
    return unknown(id)
  }

  private proof(value: Value, state: State): Value {
    const fact = state.facts.get(value.id)
    return fact ? { ...value, crlf: (value.crlf || 0) | fact.crlf, allowed: value.allowed || fact.origin } : value
  }

  private functionBody(node: FunctionNode, outer: State): void {
    if (!node.body || this.functions.has(node)) return
    this.functions.add(node)
    const state = clone(outer)
    state.stopped = false
    state.cors.clear()
    // A closure can be invoked later, after captured values/collections change.
    state.facts.clear()
    for (const parameter of node.parameters) {
      if (ts.isIdentifier(parameter.name)) {
        const name = parameter.name.text
        const value = name === 'cors' ? unknown(this.id(parameter)) : this.parameter(name, this.id(parameter))
        state.vars.set(name, value)
      } else this.bind(parameter.name, unknown(this.id(parameter)), state)
    }
    if (ts.isBlock(node.body)) this.statements(node.body.statements, state)
    else this.value(node.body, state)
  }

  private statements(nodes: readonly ts.Statement[], state: State): State {
    for (const node of nodes)
      if (ts.isFunctionDeclaration(node) && node.name) state.vars.set(node.name.text, unknown(this.id(node)))
    for (const node of nodes) {
      if (state.stopped) break
      state = this.statement(node, state)
    }
    return state
  }

  private statement(node: ts.Statement, state: State): State {
    if (ts.isBlock(node)) {
      const locals = new Map<string, Value | undefined>()
      for (const statement of node.statements) {
        if (ts.isVariableStatement(statement) && statement.declarationList.flags & ts.NodeFlags.BlockScoped) {
          for (const declaration of statement.declarationList.declarations) {
            for (const name of this.bindingNames(declaration.name)) locals.set(name, state.vars.get(name))
          }
        }
      }
      const result = this.statements(node.statements, state)
      for (const [name, value] of locals) {
        if (value) result.vars.set(name, value)
        else result.vars.delete(name)
      }
      return result
    }
    if (ts.isVariableStatement(node)) {
      for (const declaration of node.declarationList.declarations) {
        this.bind(
          declaration.name,
          declaration.initializer ? this.value(declaration.initializer, state) : unknown(this.id(declaration)),
          state
        )
      }
    } else if (ts.isExpressionStatement(node)) this.value(node.expression, state)
    else if (ts.isIfStatement(node)) {
      this.value(node.expression, state)
      const yes = clone(state),
        no = clone(state)
      this.refine(node.expression, true, yes)
      this.refine(node.expression, false, no)
      const result = this.statement(node.thenStatement, yes)
      return join(result, node.elseStatement ? this.statement(node.elseStatement, no) : no)
    } else if (ts.isReturnStatement(node) || ts.isThrowStatement(node)) {
      if (node.expression) this.value(node.expression, state)
      state.stopped = true
    } else if (ts.isFunctionDeclaration(node)) this.functionBody(node, state)
    else if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
      const clause = node.importClause
      if (clause?.name)
        state.vars.set(clause.name.text, {
          id: this.id(clause),
          role: node.moduleSpecifier.text === 'cors' ? 'cors' : undefined,
        })
      if (clause?.namedBindings) {
        const bindings = clause.namedBindings
        const names = ts.isNamedImports(bindings) ? bindings.elements.map((item) => item.name) : [bindings.name]
        for (const name of names) state.vars.set(name.text, unknown(this.id(name)))
      }
    } else if (
      ts.isForStatement(node) ||
      ts.isForOfStatement(node) ||
      ts.isForInStatement(node) ||
      ts.isWhileStatement(node) ||
      ts.isDoStatement(node)
    ) {
      const iteration = clone(state)
      ts.forEachChild(node, (child) => {
        if (child === node.statement) return
        if (ts.isVariableDeclarationList(child))
          for (const declaration of child.declarations)
            this.bind(
              declaration.name,
              declaration.initializer ? this.value(declaration.initializer, iteration) : unknown(this.id(declaration)),
              iteration
            )
        else if (ts.isExpression(child)) this.value(child, iteration)
      })
      return join(state, this.statement(node.statement, iteration))
    } else if (ts.isTryStatement(node)) {
      let result = this.statement(node.tryBlock, clone(state))
      if (node.catchClause) result = join(result, this.statement(node.catchClause.block, clone(state)))
      return node.finallyBlock ? this.statement(node.finallyBlock, result) : result
    } else {
      // Includes switch cases, class bodies, exports, and labelled statements.
      ts.forEachChild(node, (child) => {
        if (ts.isStatement(child)) state = join(state, this.statement(child, clone(state)))
        else this.visit(child, state)
      })
    }
    return state
  }

  private visit(node: ts.Node, state: State): void {
    if (ts.isExpression(node)) this.value(node, state)
    else if (ts.isMethodDeclaration(node) || ts.isGetAccessorDeclaration(node) || ts.isSetAccessorDeclaration(node))
      this.functionBody(node, state)
    else ts.forEachChild(node, (child) => this.visit(child, state))
  }

  private bindingNames(name: ts.BindingName): string[] {
    return ts.isIdentifier(name)
      ? [name.text]
      : name.elements.flatMap((item) => (ts.isBindingElement(item) ? this.bindingNames(item.name) : []))
  }

  private bind(name: ts.BindingName, value: Value, state: State): void {
    if (ts.isIdentifier(name)) {
      state.vars.set(name.text, value)
      return
    }
    for (const [index, element] of name.elements.entries()) {
      if (!ts.isBindingElement(element)) continue
      const key = element.propertyName
        ? this.propertyName(element.propertyName, state)
        : ts.isIdentifier(element.name) && ts.isObjectBindingPattern(name)
          ? element.name.text
          : String(index)
      this.bind(element.name, key ? this.property(value, key, element, state) : unknown(this.id(element)), state)
    }
  }

  private propertyName(node: ts.PropertyName, state: State): string | undefined {
    if (ts.isIdentifier(node) || ts.isStringLiteralLike(node) || ts.isNumericLiteral(node)) return node.text
    if (!ts.isComputedPropertyName(node)) return undefined
    const value = this.value(node.expression, state).constant
    return typeof value === 'string' || typeof value === 'number' ? String(value) : undefined
  }

  private property(object: Value, name: string, node: ts.Node, state: State): Value {
    const id = `${object.id}.${name}`
    const field = state.fields.get(id) || (object.ref ? state.heap.get(object.ref)?.properties.get(name) : undefined)
    if (field) return this.proof(field, state)
    if (object.role === 'context' && name === 'cookies') return { id, ref: object.ref, role: 'cookie' }
    if (object.role === 'context' && (name === 'request' || name === 'req')) return { id, role: 'request' }
    if (
      ((object.role === 'request' || object.role === 'context') && this.options.inputProperties.includes(name)) ||
      object.role === 'input'
    ) {
      return this.proof(
        {
          id,
          role: 'input',
          source: object.source || node,
          crlf: object.crlf,
          origin: object.origin || (name.toLowerCase() === 'origin' && /\.headers$/.test(object.id)),
        },
        state
      )
    }
    if (object.source) return this.proof({ id, source: object.source, crlf: object.crlf, origin: object.origin }, state)
    return unknown(id)
  }

  private value(expression: ts.Expression, state: State): Value {
    const node = unwrap(expression)
    const id = this.id(node)
    if (ts.isIdentifier(node)) return this.proof(state.vars.get(node.text) || unknown(`free:${node.text}`), state)
    if (ts.isStringLiteralLike(node)) return { id, constant: node.text, wildcard: node.text === '*' }
    if (ts.isNumericLiteral(node)) return { id, constant: Number(node.text) }
    if (node.kind === ts.SyntaxKind.TrueKeyword || node.kind === ts.SyntaxKind.FalseKeyword)
      return { id, constant: node.kind === ts.SyntaxKind.TrueKeyword }
    if (node.kind === ts.SyntaxKind.NullKeyword) return { id, constant: null }
    const access = member(node)
    if (access) return this.property(this.value(access.object, state), access.name, node, state)
    if (ts.isElementAccessExpression(node)) {
      const object = this.value(node.expression, state)
      const key = node.argumentExpression ? this.value(node.argumentExpression, state).constant : undefined
      return this.property(
        object,
        typeof key === 'string' || typeof key === 'number' ? String(key) : `dynamic:${id}`,
        node,
        state
      )
    }
    if (ts.isArrayLiteralExpression(node)) {
      const values = node.elements.map((item) => this.value(item, state))
      const strings = values.map((value) => value.constant)
      state.heap.set(id, {
        properties: new Map(values.map((value, index) => [String(index), value])),
        collection: 'array',
        origins:
          strings.length > 0 && strings.every((value) => typeof value === 'string' && isExactOrigin(value))
            ? (strings as string[])
            : undefined,
      })
      return { id, ref: id }
    }
    if (ts.isObjectLiteralExpression(node)) {
      const properties = new Map<string, Value>()
      for (const item of node.properties) {
        if (ts.isSpreadAssignment(item)) {
          const spread = this.value(item.expression, state)
          const object = spread.ref ? state.heap.get(spread.ref) : undefined
          if (!object) properties.clear()
          else for (const [key, value] of object.properties) properties.set(key, value)
        } else if (ts.isPropertyAssignment(item) || ts.isShorthandPropertyAssignment(item)) {
          const name = this.propertyName(item.name, state)
          const value = this.value(ts.isPropertyAssignment(item) ? item.initializer : item.name, state)
          if (name !== undefined) properties.set(name, value)
          else properties.clear()
        } else this.visit(item, state)
      }
      state.heap.set(id, { properties })
      return { id, ref: id }
    }
    if (ts.isFunctionExpression(node) || ts.isArrowFunction(node)) {
      this.functionBody(node, state)
      return unknown(id)
    }
    if (ts.isCallExpression(node) || ts.isNewExpression(node)) return this.call(node, state)
    if (ts.isConditionalExpression(node)) {
      this.value(node.condition, state)
      const yes = clone(state),
        no = clone(state)
      this.refine(node.condition, true, yes)
      this.refine(node.condition, false, no)
      const a = this.value(node.whenTrue, yes),
        b = this.value(node.whenFalse, no)
      Object.assign(state, join(yes, no))
      return joinValue(a, b)
    }
    if (ts.isBinaryExpression(node)) {
      const op = node.operatorToken.kind
      if (op === ts.SyntaxKind.EqualsToken) {
        const value = this.value(node.right, state)
        this.assign(node.left, value, state)
        return value
      }
      if (
        op === ts.SyntaxKind.AmpersandAmpersandToken ||
        op === ts.SyntaxKind.BarBarToken ||
        op === ts.SyntaxKind.QuestionQuestionToken
      ) {
        const a = this.value(node.left, state),
          branch = clone(state)
        this.refine(node.left, op === ts.SyntaxKind.AmpersandAmpersandToken, branch)
        const b = this.value(node.right, branch)
        Object.assign(state, join(state, branch))
        return joinValue(a, b)
      }
      const a = this.value(node.left, state),
        b = this.value(node.right, state)
      let value = this.derived(id, [a, b])
      if (op === ts.SyntaxKind.PlusToken && a.constant !== undefined && b.constant !== undefined)
        value = {
          id,
          constant:
            typeof a.constant === 'string' || typeof b.constant === 'string'
              ? String(a.constant) + String(b.constant)
              : Number(a.constant) + Number(b.constant),
        }
      if (op >= ts.SyntaxKind.FirstCompoundAssignment && op <= ts.SyntaxKind.LastCompoundAssignment)
        this.assign(node.left, value, state)
      return value
    }
    if (ts.isTemplateExpression(node))
      return this.derived(id, [
        { id, constant: node.head.text },
        ...node.templateSpans.flatMap((span) => [
          this.value(span.expression, state),
          { id, constant: span.literal.text },
        ]),
      ])
    const values: Value[] = []
    ts.forEachChild(node, (child) => {
      if (ts.isExpression(child)) values.push(this.value(child, state))
      else this.visit(child, state)
    })
    return this.derived(id, values)
  }

  private derived(id: string, values: Value[]): Value {
    const tainted = values.filter((value) => value.source)
    return {
      id,
      source: tainted[0]?.source,
      origin: tainted.some((value) => value.origin),
      crlf: values.reduce((mask, value) => {
        const literal = value.constant
        const safe =
          typeof literal === 'string'
            ? (literal.includes('\r') ? 0 : 1) | (literal.includes('\n') ? 0 : 2)
            : literal !== undefined
              ? 3
              : value.crlf || 0
        return mask & safe
      }, 3),
    }
  }

  private assign(expression: ts.Expression, value: Value, state: State): void {
    const node = unwrap(expression)
    if (ts.isIdentifier(node)) {
      state.vars.set(node.text, value)
      return
    }
    const access = member(node)
    const objectNode = access?.object || (ts.isElementAccessExpression(node) ? node.expression : undefined)
    if (!objectNode) return
    const object = this.value(objectNode, state)
    const name =
      access?.name ||
      (ts.isElementAccessExpression(node) && node.argumentExpression
        ? this.value(node.argumentExpression, state).constant
        : undefined)
    for (const key of state.facts.keys()) if (key.startsWith(`${object.id}.`)) state.facts.delete(key)
    const heap = object.ref ? state.heap.get(object.ref) : undefined
    if (heap) {
      heap.origins = undefined
      if (typeof name === 'string' || typeof name === 'number') heap.properties.set(String(name), value)
      else heap.properties.clear()
    }
    if (typeof name === 'string' || typeof name === 'number') state.fields.set(`${object.id}.${name}`, value)
  }

  private refine(expression: ts.Expression, truth: boolean, state: State): void {
    const proofs = conditionProofs(expression, truth, {
      id: (node) => this.value(node, state).id,
      constant: (node) => {
        const value = unwrap(node)
        return ts.isIdentifier(value) ||
          ts.isStringLiteralLike(value) ||
          value.kind === ts.SyntaxKind.TrueKeyword ||
          value.kind === ts.SyntaxKind.FalseKeyword
          ? this.value(value, state).constant
          : undefined
      },
      origins: (node, method) => {
        const value = this.value(node, state)
        const object = value.ref ? state.heap.get(value.ref) : undefined
        return Boolean(
          object?.origins &&
          ((object.collection === 'set' && method === 'has') ||
            (object.collection === 'array' && method === 'includes'))
        )
      },
    })
    for (const proof of proofs) {
      const previous = state.facts.get(proof.id)
      state.facts.set(proof.id, {
        id: proof.id,
        crlf: (previous?.crlf || 0) | proof.crlf,
        origin: Boolean(previous?.origin || proof.origin),
      })
    }
  }

  private call(node: ts.CallExpression | ts.NewExpression, state: State): Value {
    const id = this.id(node)
    const callee = unwrap(node.expression)
    const access = member(callee)
    const receiver = access ? this.value(access.object, state) : this.value(callee, state)
    const args = (node.arguments || []).map((argument) => this.value(argument, state))
    const object = receiver.ref ? state.heap.get(receiver.ref) : undefined
    const method = access?.name
    if (ts.isIdentifier(callee) && !state.vars.has(callee.text)) {
      if (this.options.sanitizers.includes(callee.text)) return { ...this.derived(id, args), crlf: 3 }
      if (callee.text === 'Set' && ts.isNewExpression(node)) {
        const array = args[0]?.ref ? state.heap.get(args[0].ref) : undefined
        state.heap.set(id, {
          properties: new Map(),
          origins: array?.collection === 'array' ? array.origins?.slice() : undefined,
          collection: 'set',
        })
        return { id, ref: id }
      }
      if (callee.text === 'require' && args[0]?.constant === 'cors') return { id, role: 'cors' }
    }
    if (receiver.role === 'cors' && !access) {
      if (this.options.checkCors) {
        const properties = args[0]?.ref ? state.heap.get(args[0].ref)?.properties : undefined
        if (
          properties?.get('credentials')?.constant === true &&
          ['*', true].includes(properties.get('origin')?.constant as string | boolean)
        )
          this.report('CWE-942', node, node, 'Credentialed CORS accepts any Origin.')
      }
      return unknown(id)
    }
    if (method && (receiver.role === 'response' || receiver.role === 'context')) {
      if (this.options.headerMethods.includes(method)) {
        if (args.length >= 2) this.header(node, receiver, args[0], args[1], state)
        else if (args[0]?.ref) {
          const properties = state.heap.get(args[0].ref)?.properties
          if (properties)
            for (const [name, value] of properties)
              this.header(node, receiver, { id: `${id}:${name}`, constant: name }, value, state)
        }
        return receiver
      }
      if (this.options.cookieMethods.includes(method)) {
        this.cookie(node, args, state)
        return receiver
      }
    }
    if (receiver.role === 'cookie' && method === 'set') {
      this.cookie(node, args, state)
      return receiver
    }
    if (method === 'replace' || method === 'replaceAll') {
      const pattern = node.arguments?.[0]
      const replacement = args[1]?.constant
      const mask =
        pattern && typeof replacement === 'string' && !/[\r\n]/.test(replacement)
          ? crlfCharacters(pattern, method === 'replace')
          : 0
      return {
        ...this.derived(id, [receiver, ...args]),
        crlf: typeof replacement === 'string' && !/[\r\n]/.test(replacement) ? (receiver.crlf || 0) | mask : 0,
      }
    }
    if (method === 'includes' || method === 'has' || method === 'test') return unknown(id)
    // Escaped mutable collections/options cannot establish a later proof.
    for (const value of [receiver, ...args]) {
      const heap = value.ref ? state.heap.get(value.ref) : undefined
      if (heap) {
        heap.origins = undefined
        heap.properties.clear()
      }
    }
    return { ...this.derived(id, [receiver, ...args]), crlf: 0 }
  }

  private cookie(node: ts.CallExpression | ts.NewExpression, args: Value[], state: State): void {
    if (!this.options.checkCookies) return
    const properties = args[2]?.ref ? state.heap.get(args[2].ref)?.properties : undefined
    const secure = properties?.get('secure')?.constant
    const httpOnly = properties?.get('httpOnly')?.constant
    const sameSite = properties?.get('sameSite')?.constant
    const name = args[0]?.constant
    const sensitive =
      typeof name === 'string' &&
      this.options.sensitiveCookieNames.some((part) => name.toLowerCase().includes(part.toLowerCase()))
    if (
      secure === false ||
      httpOnly === false ||
      (typeof sameSite === 'string' && sameSite.toLowerCase() === 'none' && secure !== true) ||
      (sensitive && (secure !== true || httpOnly !== true))
    ) {
      this.report(
        'CWE-614',
        node,
        node,
        'Cookie options explicitly weaken protection or omit secure/httpOnly on a sensitive cookie.'
      )
    }
  }

  private header(node: ts.Node, receiver: Value, name: Value, value: Value, state: State): void {
    if (this.options.checkHeaders) {
      const unsafe = [name, value].find((item) => item.source && item.crlf !== 3)
      if (unsafe)
        this.report(
          'CWE-113',
          node,
          unsafe.source!,
          'Request-controlled HTTP header name/value lacks complete CR and LF removal or rejection.'
        )
    }
    if (!this.options.checkCors || typeof name.constant !== 'string') return
    const key = name.constant.toLowerCase()
    const identity = receiver.ref || receiver.id
    const cors = state.cors.get(identity) || { origins: [], credentials: [] }
    if (key === 'access-control-allow-origin') {
      const origin = {
        node,
        source: value.source,
        dangerous: value.constant === '*' || Boolean(value.wildcard || (value.origin && !value.allowed)),
      }
      cors.origins = [origin]
      for (const credentials of cors.credentials)
        if (origin.dangerous && credentials.enabled)
          this.report(
            'CWE-942',
            node,
            value.source || credentials.node,
            'Wildcard or reflected Origin is paired with credentials on the same response.'
          )
    } else if (key === 'access-control-allow-credentials') {
      const enabled = value.constant === 'true' || value.constant === true
      cors.credentials = [{ node, enabled }]
      if (enabled)
        for (const origin of cors.origins)
          if (origin.dangerous)
            this.report(
              'CWE-942',
              origin.node,
              origin.source || node,
              'Wildcard or reflected Origin is paired with credentials on the same response.'
            )
    }
    state.cors.set(identity, cors)
  }

  private report(cwe: string, sink: ts.Node, source: ts.Node, message: string): void {
    const key = `${cwe}:${sink.getStart(this.file)}`
    if (this.findings.has(key)) return
    const outputNode = (node: ts.Node) => {
      const start = this.file.getLineAndCharacterOfPosition(node.getStart(this.file))
      const end = this.file.getLineAndCharacterOfPosition(node.end)
      return {
        type: 'CallExpression',
        _prettyPrint: node.getText(this.file),
        _meta: { nodehash: `${HEADER_CORS_CHECKER_ID}:${this.file.fileName}:${node.pos}:${node.end}` },
        loc: {
          sourcefile: this.file.fileName,
          start: { line: start.line + 1, column: start.character + 1 },
          end: { line: end.line + 1, column: end.character + 1 },
        },
      }
    }
    const node = outputNode(sink)
    const sourceNode = outputNode(source)
    this.findings.set(key, {
      type: HEADER_CORS_CHECKER_ID,
      subtype: cwe,
      issuecause: cwe,
      desc: `${cwe}: ${message}`,
      node,
      sourcefile: this.file.fileName,
      line: node.loc.start.line,
      severity: 7,
      sinkRule: cwe,
      sinkAttribute: [cwe],
      entrypoint: { filePath: this.file.fileName, functionName: '<local analysis>', attribute: HEADER_CORS_CHECKER_ID },
      sinkInfo: { ruleName: cwe, checkerId: HEADER_CORS_CHECKER_ID },
      trace: [
        {
          file: this.file.fileName,
          line: sourceNode.loc.start.line,
          node: sourceNode,
          str: `SOURCE: ${source.getText(this.file)}`,
          tag: 'SOURCE: ',
          affectedNodeName: source.getText(this.file),
        },
        {
          file: this.file.fileName,
          line: node.loc.start.line,
          node,
          str: `SINK: ${sink.getText(this.file)}`,
          tag: 'SINK: ',
          affectedNodeName: sink.getText(this.file),
        },
      ],
    })
  }
}

export function scanHeaderCors(
  source: string,
  filename: string,
  options: HeaderCorsOptions = DEFAULT_HEADER_CORS_RULE.headerCorsGuard
): TaintFinding[] {
  return new HeaderCorsScanner(source, filename, options).scan()
}

/** Opt-in: no default pack or shared interpreter changes are necessary. */
class JsHeaderCorsGuardChecker extends Checker {
  private readonly options: HeaderCorsOptions | undefined

  constructor(resultManager: unknown) {
    super(resultManager, HEADER_CORS_CHECKER_ID)
    const rule = this.checkerRuleConfigContent.headerCorsGuard
    if (rule !== undefined) this.options = headerCorsOptions(rule)
    else if (!Config.ruleConfigFile) this.options = headerCorsOptions(DEFAULT_HEADER_CORS_RULE.headerCorsGuard)
  }

  getStrategyId(): string[] {
    return [TaintOutputStrategy.outputStrategyId]
  }

  triggerAtStartOfAnalyze(analyzer: {
    fileManager?: Record<string, unknown>
    sourceCodeCache?: Map<string, string[]>
  }): void {
    if (Config.analyzer !== 'JavaScriptAnalyzer' || !this.options) return
    for (const filename of Object.keys(analyzer.fileManager || {})) {
      if (!/\.[cm]?[jt]sx?$/i.test(filename) || /\.d\.[cm]?ts$/i.test(filename)) continue
      const lines = analyzer.sourceCodeCache?.get(filename)
      const source = lines ? lines.join('\n') : fs.readFileSync(filename, 'utf8')
      for (const finding of scanHeaderCors(source, filename, this.options)) {
        this.resultManager.newFinding(finding, TaintOutputStrategy.outputStrategyId)
      }
    }
  }
}

module.exports = JsHeaderCorsGuardChecker
module.exports.scanHeaderCors = scanHeaderCors
