const logger = require('../../util/logger')(__filename)

interface ASTNode {
  type: string
  loc?: any
  extra?: any
  [key: string]: any
}

type FieldMap = Record<string, string[]>

/**
 * sanity check for other languages converted to UAST
 * @param node
 * @returns {*}
 */
function nodeSanity(node: ASTNode): void {
  const fields = requiredFields[node.type]
  if (!fields) return

  const keys = Object.keys(node)
  for (const field of fields) {
    if (keys.indexOf(field) === -1) if (logger.isDebugEnabled()) logger.debug('Missing:', field)
  }
  for (const key of keys) {
    if (key === 'type' || key === 'loc') continue
    // extra / _meta are internal metadata containers and should not be counted as 'Extra'
    if (key === 'extra' || key === '_meta') continue
    if (fields.indexOf(key) === -1) {
      const optional = optionalFields[node.type]
      if (optional) {
        if (optional.indexOf(key) !== -1) continue
      }
      if (logger.isDebugEnabled()) logger.debug('Extra:', key)
    }
  }
}

// ***

const requiredFields: FieldMap = {
  SourceUnit: ['body'],
  FunctionDefinition: ['name', 'parameters', 'returnParameters', 'body'],

  ElementaryTypeNameExpression: ['typeName'],
  ArrayTypeName: ['baseTypeName', 'length'],
  ElementaryTypeName: ['name'],
  FunctionTypeName: ['parameterTypes', 'returnTypes'],
  UserDefinedTypeName: ['namePath'],

  ReturnStatement: ['expression'],
  FunctionCall: ['expression', 'arguments'],
  StructDefinition: ['members'],
  VariableDeclaration: ['typeName', 'name'],
  WhileStatement: ['condition', 'body'],
  DoWhileStatement: ['condition', 'body'],
  IfStatement: ['condition', 'trueBody'],
  BlockStatement: ['body'],
  ExpressionStatement: ['expression'],

  Literal: ['value'],
  NumberLiteral: ['number'],
  Mapping: ['keyType', 'valueType'],

  NewExpression: ['expression'],
  UnaryOperation: ['operator', 'subExpression', 'isPrefix'],
  TupleExpression: ['components'],
  // MemberAccess: [ 'expression', 'memberName' ],
  MemberAccess: ['expression', 'property'],
  BinaryExpression: ['operator', 'left', 'right'],
  IndexAccess: ['base', 'index'],
  Conditional: ['condition', 'trueExpression', 'falseExpression'],
  ForStatement: ['initExpression', 'conditionExpression', 'loopExpression', 'body'],
  VariableDeclarationStatement: ['variables', 'typeName'],
  SwitchStatement: ['discriminant', 'cases'],

  Identifier: ['name'],
  ParameterList: ['parameters'],
  Parameter: ['typeName'],
  TryStatement: ['block', 'handler', 'finalizer'],
  ClassDeclaration: ['name', 'body', 'id'],
  ClassProperty: ['key', 'value'],
  MethodDeclaration: ['parameters', 'name', 'id', 'body', 'returnParameters'],
  Super: ['name'],
}

const optionalFields: FieldMap = {
  SourceUnit: ['directives'],
  Block: ['directives'],
  FunctionDefinition: ['receiver', 'visibility', 'modifiers', 'isConstructor', 'stateMutability', 'async', 'generator'],
  ElementaryTypeName: ['stateMutability'],
  FunctionTypeName: ['visibility', 'stateMutability'],
  FunctionCall: ['names'],
  VariableDeclaration: ['expression', 'storageLocation', 'isDeclaredConst', 'isStateVar', 'isIndexed'],
  TupleExpression: ['isArray'],
  VariableDeclarationStatement: ['initialValue'],
  StructDefinition: ['name'],
  IfStatement: ['falseBody'],
  NewExpression: ['typeName', 'arguments'],

  MemberAccess: ['computed'],
  NumberLiteral: ['subdenomination'],

  Parameter: ['name', 'storageLocation', 'isStateVar', 'isIndexed'],
  Identifier: ['typeAnnotation'],
  MethodDeclaration: ['isConstructor', 'computed', 'kind', 'decorators'],
  ClassDeclaration: ['superClass'],
  ClassProperty: ['computed', 'typeName', 'isStatic', 'isPrivate'],
}

/**
 * simple sanity of the AST tree
 * @param node
 */
function sanityCheck(node: ASTNode | ASTNode[] | null | undefined, visited: Set<object> = new Set()): void {
  if (!node || typeof node !== 'object') return
  if (visited.has(node)) return
  visited.add(node)

  if (Array.isArray(node)) {
    for (const child of node) {
      sanityCheck(child, visited)
    }
    return
  }

  if (!node.type) return

  // if (!node.loc) {
  //     logger.warn('No LOC: ', node.type);
  // }
  nodeSanity(node)

  for (const prop in node) {
    if (prop !== 'parent' && Object.prototype.hasOwnProperty.call(node, prop)) {
      const val = node[prop]
      sanityCheck(val, visited)
    }
  }
}

// ***
module.exports = {
  sanityCheck,
}
