const util = require('util')
const logger = require('../../../util/logger')(__filename)
const {
  ValueUtil: { PrimitiveValue },
} = require('../../util/value-util')
const ASTUtil = require('../../../util/ast-util')
const { handleException } = require('./exception-handler')

/**
 * resolve native function calls (as in JIT evaluation)
 */

//* ***************************** utility **************************************

/**
 *
 * @param v
 * @param parent
 * @returns {{ast: *, parent: *}|{type: string, value: *}}
 */
function mkLiteral(v: any, parent: any): any {
  let res
  switch (typeof v) {
    case 'function':
      res = { ast: v, parent }
      break
    default: {
      const printed = ASTUtil.prettyPrint(v)
      const sid = printed || (v === '' ? '""' : String(v))
      res = new PrimitiveValue(parent?.qid ?? '', sid, v, null, 'Literal')
      res.parent = parent
    }
  }
  return res
}

//* ***************************** native calls **************************************

/**
 * native support for built-in functions
 * @param obj
 * @param f
 * @param argvalues
 * @returns {*}
 */
function nativeCall(obj: any, f: any, argvalues: any[]): any {
  if (!obj || typeof f !== 'function') return
  const safeArgs = Array.isArray(argvalues) ? argvalues : []
  const fname = f.name
  // array operations
  if (Array.isArray(obj)) {
    switch (fname) {
      case 'push': {
        return obj.push(...safeArgs)
      }
    }
  } else if (obj.type === 'Literal') {
    const val = obj.value

    const args: any[] = []
    for (let i = 0; i < safeArgs.length; i++) {
      if (safeArgs[i] && safeArgs[i].type === 'Literal')
        args.push(safeArgs[i].value) // concrete value
      else return
    }

    const res = f.apply(val, args)
    if (res !== undefined) return mkLiteral(res, obj)
  }
}

//* ***************************** native calls **************************************

/**
 * process native functions
 * @param node
 * @param fclos
 * @param argvalues
 * @param state
 * @returns {*}
 */
function processNativeFunction(this: any, node: any, fclos: any, argvalues: any[], state: any): any {
  if (!fclos || !fclos.sid) return

  const { parent } = fclos
  if (!parent) return
  const safeArgs = Array.isArray(argvalues) ? argvalues : []

  // array related native functions
  try {
    const res = nativeCall(parent, fclos.ast?.node, safeArgs)
    if (res !== undefined) return res
  } catch (e) {}

  switch (fclos.sid) {
    case '__delete__': {
      const cval = safeArgs[0] // container value
      const key: any = safeArgs[1] // key
      if (typeof this?._removeMemberValueDirect === 'function') {
        this._removeMemberValueDirect(cval, key, state)
      }
      break
    }
  }

  // other native functions, e.g. global functions
  switch (parent.sid) {
    case 'Array': {
      switch (fclos.sid) {
        case 'isArray': {
          const val = safeArgs.length == 0 ? false : Array.isArray(safeArgs[0])
          return new PrimitiveValue(parent.qid ?? '', '<isArray_res>', val, null, 'Literal')
        }
      }
      break
    }
    case '__': {
      const fid = fclos.sid
      if (!fid) break
      switch (fid) {
        case 'log':
          for (const arg of safeArgs) logger.info(util.inspect(arg, { depth: 6 }))
          return true
        case 'debug':
          return true
        case 'assertEqual':
          if (safeArgs.length < 2 || safeArgs[0]?.value !== safeArgs[1]?.value) {
            handleException(
              new Error('assertEqual fails!'),
              'Error in processNativeFunction,assertEqual fails!',
              'Error in processNativeFunction,assertEqual fails!'
            )
          }
          return true
      }
      if (fid.startsWith('print_')) {
        const fd = fid.substring(6)
        for (const arg of safeArgs) logger.info(util.inspect(arg?.[fd], { depth: 6 }))
        return true
      }
    }
  }
}

// ***

module.exports = {
  processNativeFunction,
}
