const _ = require('lodash')
const AstUtil = require('../../../../../util/ast-util')

export {}

/**
 * get main entryPoints
 * @param packageManager
 * @returns {*[]}
 */
function getMainEntryPoints(packageManager: any) {
  if (!packageManager) {
    return []
  }
  const mainEntryPoints = AstUtil.satisfy(
    packageManager,
    (n: any) => n?.ast?.node?.id?.name === 'main' && n.vtype === 'fclos',
    (_node: any, prop: any) => prop === '_field',
    null,
    true
  )
  if (!Array.isArray(mainEntryPoints) || mainEntryPoints.length === 0) {
    return []
  }
  return _.uniqBy(mainEntryPoints, (n: any) => n?.ast?.fdef ?? n?.ast?.node ?? n)
}

module.exports = {
  getMainEntryPoints,
}
