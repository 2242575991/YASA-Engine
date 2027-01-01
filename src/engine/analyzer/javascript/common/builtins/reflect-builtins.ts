const {
  valueUtil: {
    ValueUtil: { ObjectValue },
  },
} = require('../../../common')
const SourceLineReflect = require('../../../common/source-line')
function resolveReflectPropertyKey(propertyKey: any): string | undefined {
  if (propertyKey == null) return undefined
  if (typeof propertyKey === 'string' || typeof propertyKey === 'number' || typeof propertyKey === 'symbol') {
    return String(propertyKey)
  }
  if (propertyKey.vtype === 'primitive' || propertyKey.type === 'Literal') {
    const raw = propertyKey.raw_value !== undefined ? propertyKey.raw_value : propertyKey.value
    if (raw !== undefined && raw !== null) return String(raw)
  }
  if (typeof propertyKey.sid === 'string' && propertyKey.sid.length > 0) return propertyKey.sid
  if (propertyKey.value !== undefined && propertyKey.value !== null && typeof propertyKey.value !== 'object') {
    return String(propertyKey.value)
  }
  return undefined
}

/**
 *
 * 针对Reflect.get  target 可以多层非常复杂，但是property只能一层
 * @param fclos
 * @param argvalues
 * @param state
 * @param node
 * @param scope
 * @returns {*}
 */
function processReflectGetBuiltins(fclos: any, argvalues: any, state: any, node: any, scope: any) {
  if (Array.isArray(argvalues) && argvalues.length >= 2) {
    const target = argvalues[0]
    if (!target || typeof target !== 'object') return undefined
    const key = resolveReflectPropertyKey(argvalues[1])
    if (key === undefined) return undefined
    if (target.members && typeof target.members.get === 'function' && target.members.has(key)) {
      return target.members.get(key)
    }
    if (typeof target.getFieldValue === 'function') {
      return target.getFieldValue(key, false)
    }
  }
}

/**
 * Reflect.set(target, propertyKey, value)
 * 在一个对象上设置一个属性
 *
 * @param fclos
 * @param argvalues
 * @param state
 * @param node
 * @param scope
 * @returns {*}
 */
function processReflectSetBuiltins(fclos: any, argvalues: any, state: any, node: any, scope: any) {
  if (Array.isArray(argvalues) && argvalues.length >= 3) {
    const target = argvalues[0]
    if (!target || typeof target !== 'object' || typeof target.setFieldValue !== 'function') return target
    const index = resolveReflectPropertyKey(argvalues[1])
    if (index === undefined) return target
    const value = argvalues[2]
    const new_value = SourceLineReflect.addSrcLineInfo(
      value,
      node,
      node?.loc && node.loc.sourcefile,
      'Reflect.set Pass: ',
      target.sid ?? ''
    )
    target.setFieldValue(
      index,
      new ObjectValue(target.qid ?? '', {
        sid: index,
        parent: target,
        value: new_value,
      })
    )
    // qid = target.index
    return target
  }
}
/**
 *
 * @param fclos
 * @param argvalues
 * @param state
 * @param node
 * @param scope
 */
function processReflectDeleteBuiltins(fclos: any, argvalues: any, state: any, node: any, scope: any) {
  if (Array.isArray(argvalues) && argvalues.length >= 2) {
    const target = argvalues[0]
    const index = resolveReflectPropertyKey(argvalues[1])
    if (
      index !== undefined &&
      target?.members &&
      typeof target.members.has === 'function' &&
      target.members.has(index)
    ) {
      target.members.delete(index)
    }
  }
}

module.exports = {
  processReflectGet: processReflectGetBuiltins,
  processReflectSet: processReflectSetBuiltins,
  processReflectDelete: processReflectDeleteBuiltins,
}
