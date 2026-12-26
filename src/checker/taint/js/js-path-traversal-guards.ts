import * as ts from 'typescript'
import { posix, win32 } from 'path'

export const PATH_TRAVERSAL_SINKS = [
  'fs.readFile',
  'fs.readFileSync',
  'fs.writeFile',
  'fs.writeFileSync',
  'fs.createReadStream',
  'fs.createWriteStream',
  'fs.unlink',
  'fs.unlinkSync',
  'fs.rm',
  'fs.rmSync',
  'fs.open',
  'fs.promises.readFile',
  'fs.promises.writeFile',
  'fs.promises.unlink',
  'fs.promises.rm',
  'res.sendFile',
  'res.download',
] as const

export interface PathSinkInspection {
  sink?: string
  guarded: boolean
}

type Value = {
  id: string
  kind:
    | 'unknown'
    | 'string'
    | 'module'
    | 'method'
    | 'resolved'
    | 'joined'
    | 'basename'
    | 'relative'
    | 'list'
    | 'object'
    | 'choice'
  text?: string
  root?: Value
  parts?: Value[]
  target?: Value
  entries?: Map<string, Value>
}

type State = {
  env: Map<string, Value>
  mutable: Set<string>
  facts: Set<string>
  stopped: boolean
}

function copy(state: State): State {
  return {
    env: new Map(state.env),
    mutable: new Set(state.mutable),
    facts: new Set(state.facts),
    stopped: state.stopped,
  }
}

function unwrap(expression: ts.Expression): ts.Expression {
  while (
    ts.isParenthesizedExpression(expression) ||
    ts.isAsExpression(expression) ||
    ts.isNonNullExpression(expression) ||
    ts.isTypeAssertionExpression(expression) ||
    ts.isSatisfiesExpression(expression)
  ) {
    expression = expression.expression
  }
  return expression
}

function property(expression: ts.Expression): { object: ts.Expression; name: string } | undefined {
  expression = unwrap(expression)
  if (ts.isPropertyAccessExpression(expression)) return { object: expression.expression, name: expression.name.text }
  if (
    ts.isElementAccessExpression(expression) &&
    expression.argumentExpression &&
    ts.isStringLiteralLike(expression.argumentExpression)
  ) {
    return { object: expression.expression, name: expression.argumentExpression.text }
  }
  return undefined
}

function filename(value: string): boolean {
  return value.length > 0 && value !== '.' && value !== '..' && !/[\\/\0:]/.test(value)
}

function absoluteRoot(value: Value | undefined): boolean {
  if (value?.kind !== 'string' || !value.text) return false
  if (value.text === '/@dirname' || value.text.startsWith('/@dirname/')) return true
  const implementation = value.text.startsWith('/') ? posix : win32
  return implementation.isAbsolute(value.text) && implementation.normalize(value.text) === value.text
}

/** A deliberately small proof interpreter. Unknown syntax loses proofs instead of sanitizing taint. */
class GuardProof {
  private serial = 0
  private result: PathSinkInspection = { guarded: false }

  constructor(
    private readonly file: ts.SourceFile,
    private readonly target: ts.CallExpression
  ) {}

  private unknown(label: string): Value {
    return { id: `${label}:${this.serial++}`, kind: 'unknown' }
  }

  private contains(node: ts.Node): boolean {
    return node.pos <= this.target.pos && node.end >= this.target.end
  }

  private module(name: string): Value {
    return { id: `module:${name}`, kind: 'module', text: name }
  }

  private member(value: Value, name: string): Value {
    if (value.kind === 'module') {
      if (value.text === 'fs' && name === 'promises') return this.module('fs.promises')
      return { id: `${value.id}.${name}`, kind: 'method', text: `${value.text}.${name}` }
    }
    return { id: `${value.id}.${name}`, kind: 'unknown' }
  }

  private value(expression: ts.Expression | undefined, state: State): Value {
    if (!expression) return this.unknown('missing')
    expression = unwrap(expression)
    const id = `expr:${expression.getStart(this.file)}`
    if (ts.isStringLiteralLike(expression))
      return { id: `string:${expression.text}`, kind: 'string', text: expression.text }
    if (ts.isIdentifier(expression)) {
      if (state.env.has(expression.text)) return state.env.get(expression.text)!
      if (expression.text === '__dirname') return { id: 'dirname', kind: 'string', text: '/@dirname' }
      return { id: `global:${expression.text}`, kind: 'unknown' }
    }
    const access = property(expression)
    if (access) return this.member(this.value(access.object, state), access.name)
    if (ts.isArrayLiteralExpression(expression)) {
      return { id, kind: 'list', parts: expression.elements.map((element) => this.value(element, state)) }
    }
    if (ts.isObjectLiteralExpression(expression)) {
      const entries = new Map<string, Value>()
      for (const entry of expression.properties) {
        if (!ts.isPropertyAssignment(entry) || (!ts.isIdentifier(entry.name) && !ts.isStringLiteralLike(entry.name)))
          return { id, kind: 'unknown' }
        entries.set(entry.name.text, this.value(entry.initializer, state))
      }
      return { id, kind: 'object', entries }
    }
    if (
      ts.isNewExpression(expression) &&
      ts.isIdentifier(expression.expression) &&
      expression.expression.text === 'Set' &&
      !state.env.has('Set')
    ) {
      const elements = this.value(expression.arguments?.[0], state)
      if (elements.kind === 'list') return { ...elements, id }
    }
    if (ts.isBinaryExpression(expression) && expression.operatorToken.kind === ts.SyntaxKind.PlusToken) {
      const left = this.value(expression.left, state)
      const right = this.value(expression.right, state)
      if (left.kind === 'string' && right.kind === 'string')
        return { id: `string:${left.text! + right.text!}`, kind: 'string', text: left.text! + right.text! }
    }
    if (ts.isCallExpression(expression)) {
      if (
        ts.isIdentifier(expression.expression) &&
        expression.expression.text === 'require' &&
        !state.env.has('require') &&
        expression.arguments.length === 1 &&
        ts.isStringLiteralLike(expression.arguments[0])
      ) {
        const name = expression.arguments[0].text.replace(/^node:/, '')
        if (['path', 'fs', 'fs/promises'].includes(name))
          return this.module(name === 'fs/promises' ? 'fs.promises' : name)
      }
      const callee = this.value(expression.expression, state)
      const args = expression.arguments.map((arg) => this.value(arg, state))
      if (callee.kind === 'method') {
        if (callee.text === 'path.basename') return { id, kind: 'basename' }
        if (callee.text === 'path.relative') return { id, kind: 'relative', root: args[0], target: args[1] }
        if ((callee.text === 'path.resolve' || callee.text === 'path.join') && args.length > 0) {
          if (args.every((arg) => arg.kind === 'string') && absoluteRoot(args[0])) {
            const implementation = args[0].text!.startsWith('/') ? posix : win32
            const text =
              callee.text === 'path.resolve'
                ? implementation.resolve(...args.map((arg) => arg.text!))
                : implementation.join(...args.map((arg) => arg.text!))
            return { id: `string:${text}`, kind: 'string', text }
          }
          return {
            id,
            kind: callee.text === 'path.resolve' ? 'resolved' : 'joined',
            root: args[0],
            parts: args.slice(1),
          }
        }
      }
    }
    return { id, kind: 'unknown' }
  }

  private boundary(expression: ts.Expression, root: Value, state: State): boolean {
    expression = unwrap(expression)
    const value = this.value(expression, state)
    if (value.id === root.id && root.kind === 'string' && /[\\/]$/.test(root.text!)) return true
    if (ts.isBinaryExpression(expression) && expression.operatorToken.kind === ts.SyntaxKind.PlusToken) {
      const right = this.value(expression.right, state)
      return (
        this.value(expression.left, state).id === root.id &&
        (right.text === 'path.sep' || (right.kind === 'string' && right.text === '/'))
      )
    }
    return false
  }

  private stableCollection(collection: Value, state: State, methods = ['includes', 'has']): boolean {
    // A captured const array/Set can still be mutated after a handler is declared,
    // or through a closure/alias. Check the file before treating membership as finite.
    const aliases = copy(state)
    let changed = true
    while (changed) {
      changed = false
      const collect = (node: ts.Node): void => {
        if (
          ts.isVariableDeclaration(node) &&
          ts.isIdentifier(node.name) &&
          node.initializer &&
          this.value(node.initializer, aliases).id === collection.id &&
          aliases.env.get(node.name.text)?.id !== collection.id
        ) {
          aliases.env.set(node.name.text, collection)
          changed = true
        }
        ts.forEachChild(node, collect)
      }
      collect(this.file)
    }
    let stable = true
    const same = (expression: ts.Expression | undefined): boolean =>
      expression !== undefined && this.value(expression, aliases).id === collection.id
    const receiver = (expression: ts.Expression): ts.Expression | undefined => {
      expression = unwrap(expression)
      return ts.isPropertyAccessExpression(expression) || ts.isElementAccessExpression(expression)
        ? expression.expression
        : undefined
    }
    const visit = (node: ts.Node): void => {
      if (!stable) return
      if (ts.isCallExpression(node)) {
        const member = property(node.expression)
        if (same(receiver(node.expression)) && (!member || !methods.includes(member.name))) stable = false
        if (node !== this.target && node.arguments.some(same)) stable = false
      }
      if (
        ts.isBinaryExpression(node) &&
        node.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
        node.operatorToken.kind <= ts.SyntaxKind.LastAssignment &&
        (same(receiver(node.left)) || same(node.right))
      )
        stable = false
      if (
        (ts.isReturnStatement(node) && same(node.expression)) ||
        (ts.isPropertyAssignment(node) && same(node.initializer)) ||
        (ts.isSpreadElement(node) && same(node.expression))
      )
        stable = false
      ts.forEachChild(node, visit)
    }
    visit(this.file)
    return stable
  }

  private atomic(expression: ts.Expression, truth: boolean, state: State): Set<string> {
    const facts = new Set<string>()
    if (ts.isCallExpression(expression)) {
      const member = property(expression.expression)
      const arg = expression.arguments[0]
      if (member && arg) {
        const receiver = this.value(member.object, state)
        if (member.name === 'startsWith') {
          if (
            truth &&
            receiver.kind === 'resolved' &&
            absoluteRoot(receiver.root) &&
            this.boundary(arg, receiver.root!, state)
          )
            facts.add(`within:${receiver.id}`)
          if (
            !truth &&
            receiver.kind === 'relative' &&
            receiver.target?.kind === 'resolved' &&
            receiver.root?.id === receiver.target.root?.id &&
            this.value(arg, state).text === '..'
          )
            facts.add(`parent:${receiver.target.id}`)
        }
        if (
          truth &&
          (member.name === 'includes' || member.name === 'has') &&
          receiver.kind === 'list' &&
          receiver.parts?.length &&
          receiver.parts.every((part) => part.kind === 'string' && filename(part.text!)) &&
          this.stableCollection(receiver, state)
        )
          facts.add(`allow:${this.value(arg, state).id}`)
        if (truth && member.name === 'test' && ts.isRegularExpressionLiteral(unwrap(member.object))) {
          const regex = unwrap(member.object).getText(this.file)
          if (
            /^\/\^\[a-zA-Z0-9_\-\]\+\$\/[iu]*$/.test(regex) ||
            /^\/\^\[a-zA-Z0-9\]\[a-zA-Z0-9\._\-\]\*\$\/[iu]*$/.test(regex)
          )
            facts.add(`filename:${this.value(arg, state).id}`)
        }
      }
      const callee = this.value(expression.expression, state)
      const relative = this.value(arg, state)
      if (
        !truth &&
        callee.text === 'path.isAbsolute' &&
        relative.kind === 'relative' &&
        relative.target?.kind === 'resolved' &&
        relative.root?.id === relative.target.root?.id
      )
        facts.add(`absolute:${relative.target.id}`)
    }
    if (ts.isBinaryExpression(expression)) {
      const op = expression.operatorToken.kind
      const equality = op === ts.SyntaxKind.EqualsEqualsEqualsToken || op === ts.SyntaxKind.EqualsEqualsToken
      const inequality =
        op === ts.SyntaxKind.ExclamationEqualsEqualsToken || op === ts.SyntaxKind.ExclamationEqualsToken
      if (equality || inequality) {
        const left = this.value(expression.left, state)
        const right = this.value(expression.right, state)
        const equal = truth === equality
        for (const [candidate, other] of [
          [left, right],
          [right, left],
        ]) {
          if (equal && candidate.kind === 'resolved' && absoluteRoot(candidate.root) && candidate.root?.id === other.id)
            facts.add(`within:${candidate.id}`)
          if (!equal && (other.text === '.' || other.text === '..')) facts.add(`${other.text}:${candidate.id}`)
        }
      }
    }
    return facts
  }

  private condition(expression: ts.Expression, truth: boolean, state: State): State {
    expression = unwrap(expression)
    if (ts.isPrefixUnaryExpression(expression) && expression.operator === ts.SyntaxKind.ExclamationToken)
      return this.condition(expression.operand, !truth, state)
    if (ts.isBinaryExpression(expression)) {
      const op = expression.operatorToken.kind
      if (op === ts.SyntaxKind.AmpersandAmpersandToken || op === ts.SyntaxKind.BarBarToken) {
        if (truth === (op === ts.SyntaxKind.AmpersandAmpersandToken))
          return this.condition(expression.right, truth, this.condition(expression.left, truth, state))
        const first = this.condition(expression.left, truth, state)
        const second = this.condition(expression.right, truth, this.condition(expression.left, !truth, state))
        return this.merge([first, second], expression)
      }
    }
    const result = copy(state)
    for (const fact of this.atomic(expression, truth, state)) result.facts.add(fact)
    return result
  }

  private safe(value: Value, state: State): boolean {
    if (
      value.kind === 'string' ||
      value.kind === 'choice' ||
      state.facts.has(`allow:${value.id}`) ||
      state.facts.has(`filename:${value.id}`)
    )
      return true
    if (value.kind === 'resolved' && absoluteRoot(value.root))
      return (
        state.facts.has(`within:${value.id}`) ||
        (state.facts.has(`parent:${value.id}`) && state.facts.has(`absolute:${value.id}`))
      )
    if (value.kind === 'joined' && absoluteRoot(value.root) && value.parts?.length) {
      return value.parts.every(
        (part) =>
          (part.kind === 'string' && filename(part.text!)) ||
          (part.kind === 'choice' &&
            part.parts?.length &&
            part.parts.every((item) => item.kind === 'string' && filename(item.text!))) ||
          state.facts.has(`allow:${part.id}`) ||
          state.facts.has(`filename:${part.id}`) ||
          (part.kind === 'basename' && state.facts.has(`.:${part.id}`) && state.facts.has(`..:${part.id}`))
      )
    }
    return false
  }

  private inspect(state: State): void {
    const callee = this.value(this.target.expression, state)
    let sink = callee.kind === 'method' ? callee.text : undefined
    const member = property(this.target.expression)
    if (
      member &&
      /^(res|response)$/.test(member.object.getText(this.file)) &&
      ['sendFile', 'download'].includes(member.name)
    )
      sink = `res.${member.name}`
    if (!PATH_TRAVERSAL_SINKS.includes(sink as (typeof PATH_TRAVERSAL_SINKS)[number])) sink = undefined
    let guarded = this.safe(this.value(this.target.arguments[0], state), state)
    if (sink?.startsWith('res.')) {
      const optionIndex =
        sink === 'res.download' && this.value(this.target.arguments[1], state).kind !== 'object' ? 2 : 1
      const options = this.value(this.target.arguments[optionIndex], state)
      guarded ||=
        options.kind === 'object' && absoluteRoot(options.entries?.get('root')) && this.stableCollection(options, state)
    }
    if (
      guarded &&
      !this.stableCollection(this.module('path'), state, [
        'resolve',
        'join',
        'basename',
        'relative',
        'isAbsolute',
        'normalize',
        'dirname',
        'extname',
        'parse',
        'format',
      ])
    )
      guarded = false
    this.result = { sink, guarded: Boolean(sink && guarded && !state.stopped) }
  }

  private merge(states: State[], node: ts.Node): State {
    states = states.filter((state) => !state.stopped)
    if (!states.length) return { env: new Map(), mutable: new Set(), facts: new Set(), stopped: true }
    const result = copy(states[0])
    result.facts = new Set([...result.facts].filter((fact) => states.every((state) => state.facts.has(fact))))
    for (const name of new Set(states.flatMap((state) => [...state.env.keys()]))) {
      const values = states.map((state) => state.env.get(name))
      if (values.every((value) => value?.id === values[0]?.id)) continue
      if (values.every((value) => value?.kind === 'string' || value?.kind === 'choice')) {
        const choices = values.flatMap((value) => (value!.kind === 'choice' ? (value!.parts ?? []) : [value!]))
        result.env.set(name, {
          id: `choice:${node.pos}:${name}`,
          kind: 'choice',
          parts: [...new Map(choices.map((value) => [value.id, value])).values()],
        })
      } else result.env.set(name, this.unknown(`merge:${name}`))
    }
    for (const state of states) for (const name of state.mutable) result.mutable.add(name)
    return result
  }

  private bind(name: ts.BindingName, value: Value, state: State, mutable: boolean): void {
    if (ts.isIdentifier(name)) {
      state.env.set(name.text, value)
      if (mutable) state.mutable.add(name.text)
      else state.mutable.delete(name.text)
    } else if (ts.isObjectBindingPattern(name)) {
      for (const entry of name.elements) {
        if (entry.dotDotDotToken || entry.initializer) {
          this.bind(entry.name, this.unknown('destructure'), state, mutable)
          continue
        }
        const key = entry.propertyName || entry.name
        this.bind(
          entry.name,
          ts.isIdentifier(key) || ts.isStringLiteralLike(key) ? this.member(value, key.text) : this.unknown('key'),
          state,
          mutable
        )
      }
    } else {
      for (const entry of name.elements)
        if (ts.isBindingElement(entry)) this.bind(entry.name, this.unknown('destructure'), state, mutable)
    }
  }

  private invalidate(value: Value, state: State): void {
    for (const [name, current] of state.env)
      if (current.id === value.id) state.env.set(name, this.unknown(`mutation:${name}`))
    state.facts.clear()
  }

  private effects(node: ts.Node, state: State): void {
    if (ts.isFunctionLike(node)) return
    ts.forEachChild(node, (child) => this.effects(child, state))
    if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
      node.operatorToken.kind <= ts.SyntaxKind.LastAssignment
    ) {
      if (ts.isIdentifier(node.left))
        state.env.set(
          node.left.text,
          node.operatorToken.kind === ts.SyntaxKind.EqualsToken
            ? this.value(node.right, state)
            : this.unknown('assignment')
        )
      else this.invalidate(this.value(property(node.left)?.object, state), state)
    }
    if (
      (ts.isPrefixUnaryExpression(node) || ts.isPostfixUnaryExpression(node)) &&
      (node.operator === ts.SyntaxKind.PlusPlusToken || node.operator === ts.SyntaxKind.MinusMinusToken)
    ) {
      if (ts.isIdentifier(node.operand)) state.env.set(node.operand.text, this.unknown('update'))
      state.facts.clear()
    }
    if (ts.isCallExpression(node)) {
      const member = property(node.expression)
      const callee = this.value(node.expression, state)
      const pure =
        callee.text?.startsWith('path.') ||
        (ts.isIdentifier(node.expression) && node.expression.text === 'require' && !state.env.has('require')) ||
        (member && ['startsWith', 'includes', 'has', 'test'].includes(member.name))
      if (!pure) {
        state.facts.clear()
        if (member) {
          const receiver = this.value(member.object, state)
          if (receiver.kind === 'list' || receiver.kind === 'object') this.invalidate(receiver, state)
        }
        for (const arg of node.arguments) {
          const value = this.value(arg, state)
          if (value.kind === 'list' || value.kind === 'object') this.invalidate(value, state)
        }
        for (const name of state.mutable) state.env.set(name, this.unknown(`call:${name}`))
      }
    }
  }

  private expressionTarget(node: ts.Node, state: State): void {
    if (node === this.target) {
      this.inspect(state)
      return
    }
    if (ts.isFunctionLike(node)) {
      const nested = copy(state)
      nested.facts.clear()
      for (const name of nested.mutable) nested.env.set(name, this.unknown(`capture:${name}`))
      for (const parameter of node.parameters) this.bind(parameter.name, this.unknown('parameter'), nested, true)
      const body = (node as ts.FunctionLikeDeclaration).body
      if (body) {
        if (ts.isBlock(body)) this.statements(body.statements, nested)
        else this.expressionTarget(body, nested)
      }
      return
    }
    if (ts.isConditionalExpression(node)) {
      this.effects(node.condition, state)
      if (this.contains(node.whenTrue))
        this.expressionTarget(node.whenTrue, this.condition(node.condition, true, state))
      else if (this.contains(node.whenFalse))
        this.expressionTarget(node.whenFalse, this.condition(node.condition, false, state))
      else this.expressionTarget(node.condition, state)
      return
    }
    if (
      ts.isBinaryExpression(node) &&
      (node.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken ||
        node.operatorToken.kind === ts.SyntaxKind.BarBarToken) &&
      this.contains(node.right)
    ) {
      this.effects(node.left, state)
      this.expressionTarget(
        node.right,
        this.condition(node.left, node.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken, state)
      )
      return
    }
    let reached = false
    ts.forEachChild(node, (child) => {
      if (reached) return
      if (this.contains(child)) {
        this.expressionTarget(child, state)
        reached = true
      } else this.effects(child, state)
    })
  }

  private statements(statements: ts.NodeArray<ts.Statement>, initial: State): State {
    let state = initial
    // Establish lexical shadowing before evaluating initializers or guards.
    for (const statement of statements) {
      if (ts.isVariableStatement(statement))
        for (const declaration of statement.declarationList.declarations)
          this.bind(
            declaration.name,
            this.unknown('uninitialized'),
            state,
            !(statement.declarationList.flags & ts.NodeFlags.Const)
          )
      if ((ts.isFunctionDeclaration(statement) || ts.isClassDeclaration(statement)) && statement.name)
        state.env.set(statement.name.text, this.unknown('declaration'))
    }
    for (const statement of statements) {
      if (state.stopped) break
      state = this.statement(statement, state)
      if (this.contains(statement)) break
    }
    return state
  }

  private statement(statement: ts.Statement, state: State): State {
    if (ts.isBlock(statement)) {
      const result = this.statements(statement.statements, copy(state))
      for (const child of statement.statements) {
        if (ts.isVariableStatement(child) && child.declarationList.flags & ts.NodeFlags.BlockScoped) {
          for (const declaration of child.declarationList.declarations) {
            const restore = (name: ts.BindingName): void => {
              if (ts.isIdentifier(name)) {
                if (state.env.has(name.text)) result.env.set(name.text, state.env.get(name.text)!)
                else result.env.delete(name.text)
                if (state.mutable.has(name.text)) result.mutable.add(name.text)
                else result.mutable.delete(name.text)
              } else for (const entry of name.elements) if (ts.isBindingElement(entry)) restore(entry.name)
            }
            restore(declaration.name)
          }
        }
      }
      return result
    }
    if (ts.isIfStatement(statement)) {
      if (this.contains(statement.expression)) {
        this.expressionTarget(statement.expression, state)
        return state
      }
      this.effects(statement.expression, state)
      const yes = this.condition(statement.expression, true, state)
      const no = this.condition(statement.expression, false, state)
      if (this.contains(statement.thenStatement)) return this.statement(statement.thenStatement, yes)
      if (statement.elseStatement && this.contains(statement.elseStatement))
        return this.statement(statement.elseStatement, no)
      return this.merge(
        [
          this.statement(statement.thenStatement, yes),
          statement.elseStatement ? this.statement(statement.elseStatement, no) : no,
        ],
        statement
      )
    }
    if (ts.isVariableStatement(statement)) {
      for (const declaration of statement.declarationList.declarations) {
        if (declaration.initializer && this.contains(declaration.initializer)) {
          this.expressionTarget(declaration.initializer, state)
          return state
        }
        if (declaration.initializer) this.effects(declaration.initializer, state)
        this.bind(
          declaration.name,
          this.value(declaration.initializer, state),
          state,
          !(statement.declarationList.flags & ts.NodeFlags.Const)
        )
      }
      return state
    }
    if (ts.isImportDeclaration(statement) && ts.isStringLiteralLike(statement.moduleSpecifier)) {
      const name = statement.moduleSpecifier.text.replace(/^node:/, '')
      const module = ['path', 'fs', 'fs/promises'].includes(name)
        ? this.module(name === 'fs/promises' ? 'fs.promises' : name)
        : this.unknown('import')
      const clause = statement.importClause
      if (clause?.name) state.env.set(clause.name.text, module)
      if (clause?.namedBindings) {
        if (ts.isNamespaceImport(clause.namedBindings)) state.env.set(clause.namedBindings.name.text, module)
        else
          for (const entry of clause.namedBindings.elements)
            state.env.set(entry.name.text, this.member(module, (entry.propertyName || entry.name).text))
      }
      return state
    }
    if (ts.isFunctionDeclaration(statement)) {
      if (this.contains(statement)) this.expressionTarget(statement, state)
      else if (statement.name) state.env.set(statement.name.text, this.unknown('function'))
      return state
    }
    if (
      ts.isSwitchStatement(statement) &&
      !this.contains(statement) &&
      !statement.caseBlock.clauses.some((clause) => clause.statements.some(ts.isVariableStatement))
    ) {
      this.effects(statement.expression, state)
      const clauses = statement.caseBlock.clauses
      for (const clause of clauses) if (ts.isCaseClause(clause)) this.effects(clause.expression, state)
      const outcomes: State[] = clauses.some(ts.isDefaultClause) ? [] : [copy(state)]
      for (let start = 0; start < clauses.length; start++) {
        let branch = copy(state)
        let done = false
        for (let index = start; index < clauses.length && !done; index++) {
          for (const child of clauses[index].statements) {
            if (ts.isBreakStatement(child)) {
              done = true
              break
            }
            branch = this.statement(child, branch)
            if (branch.stopped) {
              done = true
              break
            }
          }
        }
        outcomes.push(branch)
      }
      return this.merge(outcomes, statement)
    }
    if (
      (ts.isForOfStatement(statement) ||
        ts.isForInStatement(statement) ||
        ts.isForStatement(statement) ||
        ts.isWhileStatement(statement) ||
        ts.isDoStatement(statement)) &&
      this.contains(statement)
    ) {
      const iteration = copy(state)
      iteration.facts.clear()
      for (const name of iteration.mutable) iteration.env.set(name, this.unknown('iteration'))
      if (
        (ts.isForOfStatement(statement) || ts.isForInStatement(statement) || ts.isForStatement(statement)) &&
        statement.initializer &&
        ts.isVariableDeclarationList(statement.initializer)
      ) {
        for (const declaration of statement.initializer.declarations)
          this.bind(declaration.name, this.unknown('iteration-variable'), iteration, true)
      }
      if (this.contains(statement.statement)) return this.statement(statement.statement, iteration)
      this.expressionTarget(statement, iteration)
      return state
    }
    if (this.contains(statement)) {
      // Unsupported exception/dynamic scopes cannot inherit static bindings or proofs.
      if (
        !ts.isExpressionStatement(statement) &&
        !ts.isReturnStatement(statement) &&
        !ts.isThrowStatement(statement) &&
        !ts.isClassDeclaration(statement)
      ) {
        state = copy(state)
        state.facts.clear()
        for (const [name, value] of state.env)
          if (value.kind !== 'module' && value.kind !== 'method') state.env.set(name, this.unknown('control'))
      }
      this.expressionTarget(statement, state)
      return state
    }
    if (ts.isReturnStatement(statement) || ts.isThrowStatement(statement)) {
      state.stopped = true
      return state
    }
    if (ts.isEmptyStatement(statement)) return state
    if (ts.isExpressionStatement(statement)) {
      this.effects(statement.expression, state)
      return state
    }
    // Unsupported preceding control flow may write any binding. Forget all derived values.
    for (const [name, value] of state.env)
      if (value.kind !== 'module' && value.kind !== 'method') state.env.set(name, this.unknown('control'))
    state.facts.clear()
    return state
  }

  run(): PathSinkInspection {
    this.statements(this.file.statements, { env: new Map(), mutable: new Set(), facts: new Set(), stopped: false })
    const diagnostics = (this.file as ts.SourceFile & { parseDiagnostics?: readonly ts.Diagnostic[] }).parseDiagnostics
    if (diagnostics?.length) this.result.guarded = false
    return this.result
  }
}

/** Accepts a source offset, so two calls on the same line cannot share a proof. */
export function inspectPathSink(file: ts.SourceFile, offset: number): PathSinkInspection {
  let target: ts.CallExpression | undefined
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node) && node.getStart(file) === offset) target = node
    ts.forEachChild(node, visit)
  }
  visit(file)
  return target ? new GuardProof(file, target).run() : { guarded: false }
}

export function parsePathSource(source: string, filename = 'input.ts'): ts.SourceFile {
  return ts.createSourceFile(
    filename,
    source,
    ts.ScriptTarget.Latest,
    true,
    /\.[jt]sx$/i.test(filename) ? ts.ScriptKind.TSX : ts.ScriptKind.TS
  )
}

/** Per-checker, per-run cache. The caller supplies original (including in-memory) source. */
export class JsPathTraversalGuards {
  private readonly files = new Map<
    string,
    { source: string; file: ts.SourceFile; results: Map<number, PathSinkInspection> }
  >()

  clear(): void {
    this.files.clear()
  }

  inspect(filename: string, source: string, line: number, column: number): PathSinkInspection {
    let cached = this.files.get(filename)
    if (!cached || cached.source !== source) {
      cached = { source, file: parsePathSource(source, filename), results: new Map() }
      this.files.set(filename, cached)
    }
    const lines = cached.file.getLineStarts()
    if (line < 1 || line > lines.length || column < 0) return { guarded: false }
    const offset = lines[line - 1] + column
    if (!cached.results.has(offset)) cached.results.set(offset, inspectPathSink(cached.file, offset))
    return cached.results.get(offset)!
  }
}
