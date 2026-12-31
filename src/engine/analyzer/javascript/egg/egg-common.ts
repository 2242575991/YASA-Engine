/**
 *
 * @param obj
 */
function refreshCtx(obj: Record<string, any> | null | undefined): void {
  if (!obj || typeof obj !== 'object') {
    return
  }
  for (const key in obj) {
    if (!Object.prototype.hasOwnProperty.call(obj, key)) {
      continue
    }
    if (key !== 'controller' && key !== 'service' && key !== 'rpc' && key !== 'modules' && key !== 'common') {
      delete obj[key]
    }
  }
}

export = {
  refreshCtx,
}
