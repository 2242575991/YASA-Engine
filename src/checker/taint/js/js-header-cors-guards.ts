import ts from 'typescript'

export const HEADER_CORS_CHECKER_ID = 'taint_flow_js_header_cors_guard'

export const DEFAULT_HEADER_CORS_RULE = {
  checkerIds: [HEADER_CORS_CHECKER_ID],
  headerCorsGuard: {
    requestNames: ['req', 'request'],
    responseNames: ['res', 'response', 'reply'],
    contextNames: ['ctx', 'context'],
    inputProperties: ['query', 'params', 'body', 'headers', 'cookies', 'url', 'originalUrl'],
    headerMethods: ['setHeader', 'header', 'set', 'append'],
    cookieMethods: ['cookie', 'setCookie'],
    sensitiveCookieNames: ['auth', 'sess', 'session', 'token', 'jwt', 'sid'],
    sanitizers: ['encodeURIComponent', 'Number', 'parseInt'],
    checkHeaders: true,
    checkCookies: true,
    checkCors: true,
  },
}

export type HeaderCorsOptions = typeof DEFAULT_HEADER_CORS_RULE.headerCorsGuard

export function headerCorsOptions(value: unknown): HeaderCorsOptions {
  if (!value || typeof value !== 'object') throw new Error('headerCorsGuard must be an object')
  const options = { ...DEFAULT_HEADER_CORS_RULE.headerCorsGuard, ...value }
  for (const key of Object.keys(DEFAULT_HEADER_CORS_RULE.headerCorsGuard) as (keyof HeaderCorsOptions)[]) {
    const item = options[key]
    if (typeof DEFAULT_HEADER_CORS_RULE.headerCorsGuard[key] === 'boolean') {
      if (typeof item !== 'boolean') throw new Error(`headerCorsGuard.${key} must be a boolean`)
    } else if (!Array.isArray(item) || !item.every((entry) => typeof entry === 'string' && entry.length > 0)) {
      throw new Error(`headerCorsGuard.${key} must be a string array`)
    }
  }
  return options
}

export function unwrap(node: ts.Expression): ts.Expression {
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

export function member(node: ts.Expression): { object: ts.Expression; name: string } | undefined {
  node = unwrap(node)
  if (ts.isPropertyAccessExpression(node)) return { object: node.expression, name: node.name.text }
  if (
    ts.isElementAccessExpression(node) &&
    node.argumentExpression &&
    ts.isStringLiteralLike(node.argumentExpression)
  ) {
    return { object: node.expression, name: node.argumentExpression.text }
  }
  return undefined
}

// Only recognize a small, explicit regular-expression grammar. Testing a regexp
// on CR and LF alone would incorrectly accept patterns such as /[\r\n]evil/g.
export function crlfCharacters(pattern: ts.Expression, global: boolean): number {
  pattern = unwrap(pattern)
  if (ts.isStringLiteralLike(pattern)) {
    if (global) return 0
    return pattern.text === '\r' ? 1 : pattern.text === '\n' ? 2 : 0
  }
  if (!ts.isRegularExpressionLiteral(pattern)) return 0
  const match = /^\/(.*)\/([a-z]*)$/.exec(pattern.text)
  if (!match || (global && !match[2].includes('g'))) return 0
  let body = match[1]
  const characterClass = body.startsWith('[') && body.endsWith(']')
  if (characterClass) body = body.slice(1, -1)
  const tokens = body.match(/\\(?:r|n|x0[dDaA]|u000[dDaA])/g)
  if (!tokens || tokens.join('') !== body || (!characterClass && tokens.length !== 1)) return 0
  return tokens.reduce((mask, token) => mask | (/r|[dD]$/.test(token) ? 1 : 2), 0)
}

export function isExactOrigin(value: string): boolean {
  if (/[\r\n*]/.test(value)) return false
  try {
    const url = new URL(value)
    return (url.protocol === 'https:' || url.protocol === 'http:') && url.origin === value
  } catch {
    return false
  }
}

export type GuardProof = { id: string; crlf: number; origin: boolean }
type GuardReader = {
  id: (node: ts.Expression) => string
  constant: (node: ts.Expression) => unknown
  origins: (node: ts.Expression, method: string) => boolean
}

function combine(a: GuardProof[], b: GuardProof[], intersection: boolean): GuardProof[] {
  const proofs = new Map(a.map((proof) => [proof.id, { ...proof }]))
  for (const proof of b) {
    const previous = proofs.get(proof.id)
    if (previous) {
      previous.crlf = intersection ? previous.crlf & proof.crlf : previous.crlf | proof.crlf
      previous.origin = intersection ? previous.origin && proof.origin : previous.origin || proof.origin
    } else if (!intersection) proofs.set(proof.id, { ...proof })
  }
  if (intersection) for (const id of proofs.keys()) if (!b.some((proof) => proof.id === id)) proofs.delete(id)
  return [...proofs.values()]
}

/** Facts that hold on one edge of a condition, including De Morgan cases. */
export function conditionProofs(node: ts.Expression, truth: boolean, reader: GuardReader): GuardProof[] {
  node = unwrap(node)
  if (ts.isPrefixUnaryExpression(node) && node.operator === ts.SyntaxKind.ExclamationToken) {
    return conditionProofs(node.operand, !truth, reader)
  }
  if (ts.isBinaryExpression(node)) {
    const op = node.operatorToken.kind
    if (op === ts.SyntaxKind.BarBarToken || op === ts.SyntaxKind.AmpersandAmpersandToken) {
      const both = (op === ts.SyntaxKind.AmpersandAmpersandToken) === truth
      return combine(conditionProofs(node.left, truth, reader), conditionProofs(node.right, truth, reader), !both)
    }
    const equality = op === ts.SyntaxKind.EqualsEqualsEqualsToken || op === ts.SyntaxKind.EqualsEqualsToken
    const inequality = op === ts.SyntaxKind.ExclamationEqualsEqualsToken || op === ts.SyntaxKind.ExclamationEqualsToken
    if (equality || inequality) {
      const positive = equality === truth
      for (const [expression, literal] of [
        [node.left, node.right],
        [node.right, node.left],
      ]) {
        const value = reader.constant(literal)
        if (typeof value === 'boolean') return conditionProofs(expression, positive === value, reader)
        if (positive && typeof value === 'string' && isExactOrigin(value)) {
          return [{ id: reader.id(expression), crlf: 3, origin: true }]
        }
      }
    }
  }
  if (!ts.isCallExpression(node) || !node.arguments.length) return []
  const access = member(node.expression)
  if (!access) return []
  const argument = node.arguments[0]
  if (truth && reader.origins(access.object, access.name)) {
    return [{ id: reader.id(argument), crlf: 3, origin: true }]
  }
  if (truth) return []
  if (access.name === 'includes' && node.arguments.length === 1) {
    const mask = crlfCharacters(argument, false)
    if (mask) return [{ id: reader.id(access.object), crlf: mask, origin: false }]
  }
  if (access.name === 'test') {
    const mask = crlfCharacters(access.object, false)
    if (mask) return [{ id: reader.id(argument), crlf: mask, origin: false }]
  }
  return []
}
