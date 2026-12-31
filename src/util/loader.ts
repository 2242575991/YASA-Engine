const is = require('is-type-of')

type CaseStyle = 'lower' | 'upper' | 'camel' | ((filepath: string) => string[])

// convert file path to an array of properties
// a/b/c.js => ['a', 'b', 'c']
/**
 *
 * @param filepath
 * @param root0
 * @param root0.caseStyle
 */
function getFilePathProperties(filepath: string, { caseStyle }: { caseStyle: CaseStyle }): string[] {
  if (typeof caseStyle === 'function') {
    const result = caseStyle(filepath)
    if (!is.array(result)) {
      throw new Error(`caseStyle expect an array, but got ${result}`)
    }
    return result
  }
  return defaultCamelize(filepath, caseStyle)
}

/**
 *
 * @param filepath
 * @param caseStyle
 */
function defaultCamelize(filepath: string, caseStyle: 'lower' | 'upper' | 'camel'): string[] {
  if (typeof filepath !== 'string' || filepath.trim() === '') {
    return []
  }
  const segments = filepath
    .replace(/\\/g, '/')
    .split('/')
    .filter((seg) => seg.length > 0)
  if (segments.length === 0) {
    return []
  }
  const lastSeg = segments[segments.length - 1]
  const lastDot = lastSeg.lastIndexOf('.')
  if (lastDot > 0) {
    segments[segments.length - 1] = lastSeg.substring(0, lastDot)
  }

  return segments.map((rawProperty) => {
    let property = rawProperty
    if (!/^[a-z0-9][a-z0-9._-]*$/i.test(property)) {
      throw new Error(`File path does not match naming convention: ${property} in ${filepath}`)
    }

    property = property.replace(/[_-][a-z]/gi, (s) => s?.substring(1).toUpperCase())
    let first = property[0]
    switch (caseStyle) {
      case 'lower':
        first = first.toLowerCase()
        break
      case 'upper':
        first = first.toUpperCase()
        break
      case 'camel':
      default:
    }
    return first + property.substring(1)
  })
}

// convert packageName to an array of properties
// com.alipay.a.b.c => ['com','alipay','a', 'b','c']
/**
 *
 * @param packageName
 */
function getPackageNameProperties(packageName: string): string[] {
  if (typeof packageName !== 'string' || packageName.trim() === '') {
    return []
  }
  return packageName
    .replace(/\\/g, '/')
    .replace(/\//g, '.')
    .split('.')
    .filter((part) => part.length > 0)
}

export { getFilePathProperties, getPackageNameProperties }
