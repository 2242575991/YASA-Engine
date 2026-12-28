/** Checker-local PHP configuration and intraprocedural guard analysis. */
export const PHP_CRYPTO_TLS_CHECKER_ID = 'taint_flow_php_crypto_tls_guard'

export const DEFAULT_PHP_CRYPTO_TLS_POLICY = {
  enabledCWEs: ['CWE-295', 'CWE-327', 'CWE-328', 'CWE-330', 'CWE-614'],
  curlOptions: ['CURLOPT_SSL_VERIFYPEER', 'CURLOPT_SSL_VERIFYHOST'],
  streamOptions: ['verify_peer', 'verify_peer_name'],
  guzzleClasses: ['guzzlehttp\\client', 'guzzlehttp\\clientinterface'],
  weakCipherPatterns: ['^(des|rc2|rc4|bf)(-|$)', '^aes-[0-9]+-ecb$'],
  weakHashFunctions: ['md5', 'sha1'],
  weakHashAlgorithms: ['md5', 'sha1'],
  strongHashAlgorithms: ['sha256', 'sha384', 'sha512', 'sha512/256', 'sha3-256', 'sha3-384', 'sha3-512'],
  weakRandomFunctions: ['rand', 'mt_rand', 'lcg_value', 'uniqid'],
  cookieFunctions: ['setcookie', 'setrawcookie'],
  securityContextPattern: '(password|passwd|secret|token|csrf|nonce|session|salt|(^|_)(pwd|sid|keys?)($|_))',
}

export type PhpCryptoTlsPolicy = typeof DEFAULT_PHP_CRYPTO_TLS_POLICY
export type PhpNode = { type: string; [key: string]: any }

export interface CryptoTlsIssue {
  cwe: string
  node: PhpNode
  detail: string
}

interface Value {
  literal?: string | number | boolean | null
  literals?: Array<string | number | boolean | null>
  fields?: Map<string, Value>
  origins?: CryptoTlsIssue[]
  tainted?: boolean
  sensitive?: boolean
  strongHash?: boolean
  guzzle?: boolean
}

type Environment = Map<string, Value>

/** Reject malformed overrides instead of silently disabling a rule family. */
export function loadPhpCryptoTlsPolicy(override?: unknown): PhpCryptoTlsPolicy {
  const policy = JSON.parse(JSON.stringify(DEFAULT_PHP_CRYPTO_TLS_POLICY)) as PhpCryptoTlsPolicy
  if (override === undefined) return policy
  if (!override || typeof override !== 'object' || Array.isArray(override)) {
    throw new Error('phpCryptoTlsGuard must be an object')
  }
  for (const [key, value] of Object.entries(override)) {
    if (!Object.prototype.hasOwnProperty.call(policy, key)) throw new Error(`Unknown phpCryptoTlsGuard option: ${key}`)
    if (key === 'securityContextPattern') {
      if (typeof value !== 'string') throw new Error(`${key} must be a string`)
      policy.securityContextPattern = value
    } else {
      if (!Array.isArray(value) || value.some((item) => typeof item !== 'string')) {
        throw new Error(`${key} must be an array of strings`)
      }
      ;(policy as unknown as Record<string, unknown>)[key] = [...value]
    }
  }
  new RegExp(policy.securityContextPattern, 'i')
  policy.weakCipherPatterns.forEach((pattern) => new RegExp(pattern, 'i'))
  return policy
}

function children(node: PhpNode): PhpNode[] {
  return Object.entries(node).flatMap(([key, value]) => {
    if (['parent', 'loc', '_meta', 'comments', 'tokens'].includes(key)) return []
    return (Array.isArray(value) ? value : [value]).filter((child) => child && typeof child.type === 'string')
  })
}

function combine(values: Value[]): Value {
  return {
    tainted: values.some((value) => value.tainted),
    sensitive: values.some((value) => value.sensitive),
    origins: [...new Set(values.flatMap((value) => value.origins || []))],
  }
}

function joinValue(left: Value, right: Value): Value {
  const value = combine([left, right])
  value.literals = [...new Set([...literalValues(left), ...literalValues(right)])]
  if ('literal' in left && 'literal' in right && left.literal === right.literal) value.literal = left.literal
  value.strongHash = !!left.strongHash && !!right.strongHash
  value.guzzle = !!left.guzzle || !!right.guzzle
  if (left.fields || right.fields) {
    value.fields = new Map()
    for (const key of new Set([...(left.fields?.keys() || []), ...(right.fields?.keys() || [])])) {
      value.fields.set(key, joinValue(left.fields?.get(key) || {}, right.fields?.get(key) || {}))
    }
  }
  return value
}

function mergeEnvironments(target: Environment, left: Environment, right: Environment): void {
  target.clear()
  for (const key of new Set([...left.keys(), ...right.keys()])) {
    target.set(key, joinValue(left.get(key) || {}, right.get(key) || {}))
  }
}

function replaceEnvironment(target: Environment, source: Environment): void {
  target.clear()
  source.forEach((value, key) => target.set(key, value))
}

function globalName(node?: PhpNode): string {
  if (node?.type !== 'Identifier') return ''
  const name = String(node.name || '').replace(/^\\/, '')
  return name.includes('\\') ? '' : name.toLowerCase()
}

function argument(node: PhpNode, index: number, name: string): PhpNode | undefined {
  const namedIndex = node.names?.indexOf(name) ?? -1
  if (namedIndex >= 0) return node.arguments?.[namedIndex]
  return node.names?.[index] ? undefined : node.arguments?.[index]
}

function disabled(value?: Value): boolean {
  return !!value && literalValues(value).some((literal) => literal === false || literal === 0)
}

function literalValues(value: Value): Array<string | number | boolean | null> {
  return 'literal' in value ? [value.literal!] : value.literals || []
}

/**
 * Scan parsed PHP UAST, including uncalled functions. Values and guard facts are
 * local to each function; this deliberately does not change the shared engine.
 */
export class PhpCryptoTlsGuardScanner {
  private readonly issues: CryptoTlsIssue[] = []
  private readonly reported = new Map<PhpNode, Set<string>>()
  private readonly aliases = new Map<string, string>()
  private readonly contextPattern: RegExp
  private readonly cipherPatterns: RegExp[]

  constructor(private readonly policy: PhpCryptoTlsPolicy = loadPhpCryptoTlsPolicy()) {
    this.contextPattern = new RegExp(policy.securityContextPattern, 'i')
    this.cipherPatterns = policy.weakCipherPatterns.map((pattern) => new RegExp(pattern, 'i'))
  }

  scan(root: PhpNode): CryptoTlsIssue[] {
    this.issues.length = 0
    this.reported.clear()
    this.aliases.clear()
    this.collectImports(root)
    this.walk(root, new Map(), '')
    return [...this.issues]
  }

  private collectImports(node: PhpNode): void {
    if (node.type === 'ImportExpression' && typeof node.from?.value === 'string') {
      const fullName = node.from.value.replace(/^\\/, '').toLowerCase()
      const alias = node.local?.name || fullName.split('\\').pop()
      if (alias) this.aliases.set(alias.toLowerCase(), fullName)
    }
    for (const child of children(node)) this.collectImports(child)
  }

  private sensitive(name: string): boolean {
    return this.contextPattern.test(name.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase())
  }

  private report(issue: CryptoTlsIssue): void {
    if (!this.policy.enabledCWEs.includes(issue.cwe)) return
    const categories = this.reported.get(issue.node) || new Set<string>()
    if (categories.has(issue.cwe)) return
    categories.add(issue.cwe)
    this.reported.set(issue.node, categories)
    this.issues.push(issue)
  }

  private use(value: Value, sensitive: boolean): void {
    if (sensitive || value.sensitive) value.origins?.forEach((origin) => this.report(origin))
  }

  private key(node: PhpNode | undefined, env: Environment): string | undefined {
    if (!node) return undefined
    if (node.type === 'Identifier' && !env.has(node.name)) return node.name
    const value = this.evaluate(node, env)
    return 'literal' in value ? String(value.literal) : undefined
  }

  private path(node: PhpNode | undefined, env: Environment): string[] | undefined {
    if (node?.type === 'Identifier') return [node.name]
    if (node?.type !== 'MemberAccess') return undefined
    const base = this.path(node.object, env)
    // Noop is the PHP parser's representation of an append subscript ([]).
    // Retain unknown writes as a field so they invalidate strong allowlists.
    const append = node.property?.type === 'Noop'
    const indices = append
      ? [...(this.evaluate(node.object, env).fields?.keys() || [])].filter((key) => /^\d+$/.test(key)).map(Number)
      : []
    const key = node.computed
      ? append
        ? String(Math.max(-1, ...indices) + 1)
        : (this.key(node.property, env) ?? '*dynamic*')
      : node.property?.name
    return base && key !== undefined ? [...base, key] : undefined
  }

  private assign(node: PhpNode, value: Value, env: Environment): void {
    const path = this.path(node, env)
    if (!path) return
    const update = (previous: Value, depth: number): Value => {
      if (depth === path.length) return path[depth - 1] === '*dynamic*' ? joinValue(previous, value) : value
      const fields = new Map(previous.fields)
      fields.set(path[depth], update(fields.get(path[depth]) || {}, depth + 1))
      return { ...combine([...fields.values()]), fields }
    }
    env.set(path[0], update(env.get(path[0]) || {}, 1))
    this.use(value, this.sensitive(path.join('_')))
  }

  private evaluate(node: PhpNode | undefined, env: Environment, context = ''): Value {
    if (!node) return {}
    let value: Value
    switch (node.type) {
      case 'Literal':
        value = { literal: node.value }
        break
      case 'Identifier':
        value = {
          ...(env.get(node.name) || (/^CURLOPT_/.test(node.name) ? { literal: node.name } : {})),
          tainted: env.get(node.name)?.tainted || /^_(GET|POST|REQUEST|COOKIE|SERVER|FILES)$/i.test(node.name),
          sensitive: env.get(node.name)?.sensitive || this.sensitive(node.name),
        }
        break
      case 'MemberAccess': {
        const object = this.evaluate(node.object, env)
        const key = node.computed ? this.key(node.property, env) : node.property?.name
        value = {
          ...(object.fields?.get(key) || combine([object])),
          sensitive: object.sensitive || this.sensitive(key || ''),
        }
        break
      }
      case 'ObjectExpression': {
        const fields = new Map<string, Value>()
        for (const property of node.properties || []) {
          const key = this.key(property.key, env)
          const item = this.evaluate(property.value || property.argument, env, key || context)
          fields.set(key ?? `*dynamic:${fields.size}*`, item)
        }
        value = { ...combine([...fields.values()]), fields }
        break
      }
      case 'AssignmentExpression':
      case 'VariableDeclaration': {
        const left = node.left || node.id
        const target = this.path(left, env)?.join('_') || context
        value = this.evaluate(node.right || node.init, env, target)
        if (node.operator && node.operator !== '=') value = combine([this.evaluate(left, env), value])
        if (left) this.assign(left, value, env)
        break
      }
      case 'CallExpression':
      case 'NewExpression':
        value = this.call(node, env)
        break
      case 'BinaryExpression': {
        const left = this.evaluate(node.left, env, context)
        if (['&&', '||', 'and', 'or'].includes(node.operator)) {
          const conjunction = ['&&', 'and'].includes(node.operator)
          const skipped = this.narrowed(env, node.left, !conjunction)
          const active = this.narrowed(env, node.left, conjunction)
          const right = this.evaluate(node.right, active, context)
          mergeEnvironments(env, skipped, active)
          value = combine([left, right])
          break
        }
        const right = this.evaluate(node.right, env, context)
        value = combine([left, right])
        // The PHP UAST normalizes the concatenation operator to '+'.
        if (
          ['.', '+'].includes(node.operator) &&
          typeof left.literal === 'string' &&
          typeof right.literal === 'string'
        ) {
          value.literal = left.literal + right.literal
        }
        break
      }
      case 'ConditionalExpression': {
        this.evaluate(node.test, env)
        const yes = this.narrowed(env, node.test, true)
        const no = this.narrowed(env, node.test, false)
        value = joinValue(this.evaluate(node.consequent, yes, context), this.evaluate(node.alternative, no, context))
        mergeEnvironments(env, yes, no)
        break
      }
      case 'FunctionDefinition':
        this.walk(node, env, context)
        return {}
      default:
        value = combine(children(node).map((child) => this.evaluate(child, env, context)))
    }
    this.use(value, this.sensitive(context))
    return value
  }

  private isGuzzleType(name = ''): boolean {
    const normalized = name.replace(/^\\/, '').toLowerCase()
    return this.policy.guzzleClasses.includes(this.aliases.get(normalized) || normalized)
  }

  private call(node: PhpNode, env: Environment): Value {
    const name = globalName(node.callee)
    const args = (node.arguments || []).map((arg: PhpNode) => this.evaluate(arg, env)) as Value[]
    const get = (index: number, param: string): Value => {
      const arg = argument(node, index, param)
      const offset = node.arguments?.indexOf(arg) ?? -1
      return args[offset] || {}
    }
    const issue = (cwe: string, detail: string): void => this.report({ cwe, node, detail })
    const value = combine(args)
    if (node.type === 'NewExpression') {
      value.guzzle = this.isGuzzleType(node.callee?.name)
      if (value.guzzle && disabled(get(0, 'config').fields?.get('verify'))) {
        issue('CWE-295', 'Guzzle certificate verification is explicitly disabled')
      }
      return value
    }
    if (node.callee?.type === 'MemberAccess') {
      const receiver = this.evaluate(node.callee.object, env)
      const method = String(node.callee.property?.name || '').toLowerCase()
      if (
        receiver.guzzle &&
        /^(request|requestasync|get|post|put|patch|delete|head|options|send|sendasync)$/.test(method)
      ) {
        if (args.some((arg) => disabled(arg.fields?.get('verify')))) {
          issue('CWE-295', 'Guzzle request certificate verification is explicitly disabled')
        }
      }
      this.use(value, this.sensitive(method))
      return value
    }
    if (name === 'curl_setopt') {
      const optionNode = argument(node, 1, 'option')
      const option = this.key(optionNode, env)
      if (this.policy.curlOptions.includes(option || '') && disabled(get(2, 'value'))) {
        issue('CWE-295', `${option} is explicitly disabled`)
      }
    }
    if (name === 'curl_setopt_array') {
      const options = get(1, 'options').fields
      if (this.policy.curlOptions.some((option) => disabled(options?.get(option)))) {
        issue('CWE-295', 'cURL TLS verification is explicitly disabled in the options array')
      }
    }
    if (name === 'stream_context_create') {
      const ssl = get(0, 'options').fields?.get('ssl')?.fields
      if (this.policy.streamOptions.some((option) => disabled(ssl?.get(option)))) {
        issue('CWE-295', 'Stream TLS peer verification is explicitly disabled')
      }
    }
    if (name === 'mcrypt_encrypt') issue('CWE-327', 'Legacy mcrypt encryption is used')
    if (name === 'openssl_encrypt' || name === 'openssl_decrypt') {
      const cipher = literalValues(get(1, 'cipher_algo')).find(
        (candidate) => typeof candidate === 'string' && this.cipherPatterns.some((pattern) => pattern.test(candidate))
      )
      if (typeof cipher === 'string') {
        issue('CWE-327', `Weak cipher or mode: ${cipher}`)
      }
    }
    const algorithm = get(0, 'algo')
    const weakHash =
      this.policy.weakHashFunctions.includes(name) ||
      (name === 'hash' &&
        literalValues(algorithm).some(
          (candidate) =>
            typeof candidate === 'string' && this.policy.weakHashAlgorithms.includes(candidate.toLowerCase())
        ))
    if (weakHash) {
      value.origins = [
        ...(value.origins || []),
        { cwe: 'CWE-328', node, detail: 'Weak hash used in a password, secret, or token context' },
      ]
    }
    if (
      name === 'hash' &&
      algorithm.tainted &&
      !algorithm.strongHash &&
      !(
        typeof algorithm.literal === 'string' &&
        this.policy.strongHashAlgorithms.includes(algorithm.literal.toLowerCase())
      )
    ) {
      issue('CWE-328', 'Untrusted hash algorithm without a strict strong-algorithm allowlist')
    }
    if (this.policy.weakRandomFunctions.includes(name)) {
      value.origins = [
        ...(value.origins || []),
        { cwe: 'CWE-330', node, detail: 'Predictable randomness used for a token, nonce, session ID, key, or salt' },
      ]
    }
    if (this.policy.cookieFunctions.includes(name)) {
      const options = get(2, 'expires_or_options').fields
      if (
        disabled(options?.get('secure')) ||
        disabled(options?.get('httponly')) ||
        disabled(get(5, 'secure')) ||
        disabled(get(6, 'httponly'))
      ) {
        issue('CWE-614', 'Cookie secure or httponly flag is explicitly disabled')
      }
      this.use(get(1, 'value'), this.sensitive(String(get(0, 'name').literal || '')))
    }
    if (name === 'filter_input') value.tainted = true
    this.use(value, this.sensitive(name))
    return value
  }

  /** Facts hold only on the selected branch; loose comparisons are not guards. */
  private guardFacts(node: PhpNode | undefined, truth: boolean, env: Environment): Set<string> {
    if (!node) return new Set()
    if (node.type === 'UnaryExpression' && node.operator === '!') return this.guardFacts(node.argument, !truth, env)
    if (node.type === 'BinaryExpression' && ['&&', '||', 'and', 'or'].includes(node.operator)) {
      const left = this.guardFacts(node.left, truth, env)
      const right = this.guardFacts(node.right, truth, env)
      const bothRequired = ['&&', 'and'].includes(node.operator) === truth
      return bothRequired ? new Set([...left, ...right]) : new Set([...left].filter((name) => right.has(name)))
    }
    if (
      node.type === 'BinaryExpression' &&
      ((node.operator === '===' && truth) || (node.operator === '!==' && !truth))
    ) {
      for (const [identifier, literal] of [
        [node.left, node.right],
        [node.right, node.left],
      ]) {
        if (identifier?.type === 'Identifier') {
          const candidate = this.guardValue(literal, env).literal
          if (typeof candidate === 'string' && this.policy.strongHashAlgorithms.includes(candidate.toLowerCase()))
            return new Set([identifier.name])
        }
      }
    }
    if (truth && node.type === 'CallExpression' && globalName(node.callee) === 'in_array') {
      const needle = argument(node, 0, 'needle')
      const allowed = this.guardValue(argument(node, 1, 'haystack'), env).fields
      const strict = this.guardValue(argument(node, 2, 'strict'), env).literal === true
      if (
        needle?.type === 'Identifier' &&
        strict &&
        allowed &&
        allowed.size > 0 &&
        [...allowed.values()].every(
          (item) =>
            typeof item.literal === 'string' && this.policy.strongHashAlgorithms.includes(item.literal.toLowerCase())
        )
      ) {
        return new Set([needle.name])
      }
    }
    return new Set()
  }

  private narrowed(env: Environment, test: PhpNode, truth: boolean): Environment {
    const branch = new Map(env)
    const modified = this.assignedNames(test)
    for (const name of this.guardFacts(test, truth, env)) {
      if (modified.has(name)) continue
      const validated = { ...(branch.get(name) || {}), strongHash: true }
      delete validated.literal
      delete validated.literals
      branch.set(name, validated)
    }
    return branch
  }

  /** Guard inspection must never execute condition expressions a second time. */
  private guardValue(node: PhpNode | undefined, env: Environment): Value {
    if (node?.type === 'Literal') return { literal: node.value }
    if (node?.type === 'Identifier') return env.get(node.name) || {}
    if (node?.type === 'ObjectExpression') {
      return {
        fields: new Map(
          (node.properties || []).map((property: PhpNode, index: number) => [
            String(index),
            this.guardValue(property.value, env),
          ])
        ),
      }
    }
    return {}
  }

  private assignedNames(node: PhpNode): Set<string> {
    const result = new Set<string>()
    if (['AssignmentExpression', 'VariableDeclaration', 'UpdateExpression'].includes(node.type)) {
      let target = node.left || node.id || node.argument
      while (target?.type === 'MemberAccess') target = target.object
      if (target?.type === 'Identifier') result.add(target.name)
    }
    for (const child of children(node)) for (const name of this.assignedNames(child)) result.add(name)
    return result
  }

  /** Return true when this path cannot reach the next statement. */
  private walk(node: PhpNode | undefined, env: Environment, returnContext: string): boolean {
    if (!node) return false
    if (node.type === 'FunctionDefinition') {
      const local: Environment = new Map()
      for (const parameter of node.parameters || []) {
        const typeName = parameter.varType?.id?.name || ''
        local.set(parameter.id?.name, { tainted: true, guzzle: this.isGuzzleType(typeName) })
      }
      this.walk(node.body, local, node.id?.name || '')
      return false
    }
    if (node.type === 'IfStatement') {
      this.evaluate(node.test, env)
      const yes = this.narrowed(env, node.test, true)
      const no = this.narrowed(env, node.test, false)
      const yesStops = this.walk(node.consequent, yes, returnContext)
      const noStops = this.walk(node.alternative, no, returnContext)
      if (yesStops && noStops) return true
      if (yesStops || noStops) replaceEnvironment(env, yesStops ? no : yes)
      else mergeEnvironments(env, yes, no)
      return false
    }
    if (['ReturnStatement', 'ThrowStatement'].includes(node.type)) {
      this.evaluate(node.argument, env, node.type === 'ReturnStatement' ? returnContext : '')
      return true
    }
    if (['WhileStatement', 'ForStatement', 'ForEachStatement', 'DoWhileStatement'].includes(node.type)) {
      const before = new Map(env)
      const body = new Map(env)
      for (const child of children(node)) this.walk(child, body, returnContext)
      mergeEnvironments(env, before, body)
      return false
    }
    if (node.type === 'ExpressionStatement') {
      this.evaluate(node.expression, env)
      return false
    }
    if (['CompileUnit', 'ScopedStatement', 'ClassDefinition'].includes(node.type)) {
      for (const child of node.body || []) if (this.walk(child, env, returnContext)) return true
      return false
    }
    this.evaluate(node, env)
    return false
  }
}
