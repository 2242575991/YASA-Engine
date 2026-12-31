import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

const EggInitializer = require('../../src/engine/analyzer/javascript/egg/egg-initializer')
const SpringInitializer = require('../../src/engine/analyzer/java/spring/spring-initializer')
const {
  valueUtil: {
    ValueUtil: { Scoped },
  },
} = require('../../src/engine/analyzer/common')

describe('EggInitializer assignConfig/Leoric/reset guards and SpringInitializer XML loop continuation', () => {
  it('populates app.value.config without throwing when topScope.value.app is lazily initialized by assignConfig', () => {
    const topScope = new Scoped('root', { sid: 'top' })
    assert.strictEqual(topScope.value.app, undefined)

    EggInitializer.assignConfig(topScope, { keys: 'secret_cookie_key', env: 'prod' })
    assert.ok(topScope.value.app)
    assert.ok(topScope.value.config)
    assert.strictEqual(topScope.value.app.value.config, topScope.value.config)
    assert.strictEqual(topScope.value.config.members.get('env'), 'prod')
  })

  it('preserves ASTBinding wrapper on initLeoric stub classes instead of overwriting .ast', () => {
    const moduleManager = new Scoped('global', { sid: 'modules' })
    EggInitializer.initLeoric(moduleManager)
    const leoric = moduleManager.getFieldValue('leoric')
    const bone = leoric.getFieldValue('Bone')
    assert.strictEqual(typeof bone.ast._clone, 'function')
    assert.strictEqual(typeof bone.ast.getDecl, 'function')
    assert.doesNotThrow(() => bone.clone())
  })

  it('guards nullish scope or nullish field entries in EggInitializer.resetInitVariables', () => {
    let cleared = false
    const scope = {
      value: {
        emptySlot: null,
        undefSlot: undefined,
        taintedVar: {
          taint: {
            clearTrace() {
              cleared = true
            },
          },
        },
      },
    }
    assert.doesNotThrow(() => EggInitializer.resetInitVariables(null))
    assert.doesNotThrow(() => EggInitializer.resetInitVariables(scope))
    assert.strictEqual(cleared, true)
  })

  it('continues scanning subsequent Spring XML files after encountering a comment-only XML with <bean comment and skips anonymous empty IDs', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-spring-xml-'))
    try {
      // File 1 contains '<bean' inside an XML comment so xml2js parses result === null
      fs.writeFileSync(path.join(tmpDir, '01-comment-only.xml'), '<!-- <bean id="ignored" /> -->', 'utf8')
      // File 2 contains a valid bean and an anonymous bean without id
      fs.writeFileSync(
        path.join(tmpDir, '02-beans.xml'),
        [
          '<beans>',
          '  <bean class="com.example.AnonymousHelper" />',
          '  <bean id="orderService" class="com.example.OrderServiceImpl" init-method="init" />',
          '  <sofa:service ref="orderService" interface="com.example.OrderService" unique-id="v1" />',
          '</beans>',
        ].join('\n'),
        'utf8'
      )

      const topScope: any = {}
      await SpringInitializer.initBeans(topScope, tmpDir)
      assert.strictEqual(topScope.spring.beanMap.has(''), false)
      assert.strictEqual(topScope.spring.beanMap.get('orderService')?.className, 'com.example.OrderServiceImpl')
      assert.strictEqual(topScope.spring.beanMap.get('orderService')?.initMethodName, 'init')
      assert.strictEqual(topScope.spring.sofaServiceUniqueIdMap.get('v1')?.ref, 'orderService')
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })
})
