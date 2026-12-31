/**
 *
 * @param fileName
 * @param funcName
 * @param funcAst
 * @param paramIndexArray
 */
function findSourceOfFuncParam(fileName: any, funcName: any, funcAst: any, paramIndexArray?: number[] | null) {
  const sourceArray: any[] = []

  if (!funcAst || !Array.isArray(funcAst.parameters)) {
    return sourceArray
  }

  for (let index = 0; index < funcAst.parameters.length; index++) {
    const param = funcAst.parameters[index]
    if (!param || typeof param !== 'object') {
      continue
    }
    if (param.type !== 'VariableDeclaration' && param.id?.type !== 'Identifier') {
      continue
    }
    const paramName = param.id?.name
    if (typeof paramName !== 'string' || paramName.length === 0) {
      continue
    }

    let indexMatch = false
    if (!paramIndexArray) {
      indexMatch = true
    } else if (paramIndexArray.includes(index)) {
      indexMatch = true
    }
    if (!indexMatch) {
      continue
    }

    const source = {
      introPoint: 4,
      kind: 'PYTHON_INPUT',
      path: paramName,
      scopeFunc: funcName,
      scopeFile: fileName,
      locStart: funcAst.loc?.start?.line,
      locEnd: funcAst.loc?.end?.line,
      locColumnStart: funcAst.loc?.start?.column,
      locColumnEnd: funcAst.loc?.end?.column,
    }
    sourceArray.push(source)
  }

  return sourceArray
}

export = {
  findSourceOfFuncParam,
}
