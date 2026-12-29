/**
 * Resolve historical Spring names to the registered Spring-only Java checker.
 * Keep its runtime ID stable for checkpoint dispatch and finding processing.
 */
export function resolveCheckerIdAlias(checkerId: unknown): unknown {
  if (checkerId === 'taint_flow_spring' || checkerId === 'taint_flow_spring_input') {
    return 'taint_flow_java_input_inner'
  }
  return checkerId
}
