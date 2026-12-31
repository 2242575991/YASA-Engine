/**
 * 匹配qid
 * @param qid
 * @param pattern 支持**和*的通配符
 * @returns {boolean} 是否匹配
 */
function matchPattern(qid: string, pattern: string): boolean {
  if (typeof qid !== 'string' || typeof pattern !== 'string') {
    return false
  }
  const qidList = qid.split('.')
  const patternList = pattern.split('.')
  const qLen = qidList.length
  const pLen = patternList.length
  const visited = new Set<number>()

  function dfs(qi: number, pi: number): boolean {
    while (pi < pLen && patternList[pi] === '**' && pi + 1 < pLen && patternList[pi + 1] === '**') {
      pi += 1
    }
    if (pi === pLen) {
      return qi === qLen
    }
    const stateKey = qi * (pLen + 1) + pi
    if (visited.has(stateKey)) {
      return false
    }
    visited.add(stateKey)

    const pat = patternList[pi]
    if (pat === '**') {
      if (pi === pLen - 1) {
        return true
      }
      // '**' matches 0 segments (advance pi) or >=1 segments (advance qi)
      if (dfs(qi, pi + 1)) {
        return true
      }
      return qi < qLen && dfs(qi + 1, pi)
    }

    if (qi >= qLen) {
      return false
    }
    if (pat === '*' || qidList[qi] === pat) {
      return dfs(qi + 1, pi + 1)
    }
    return false
  }

  return dfs(0, 0)
}

module.exports = {
  matchPattern,
}
