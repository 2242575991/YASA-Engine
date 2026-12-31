import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

const Loader = require('../../src/util/loader')
const FrameworkUtil = require('../../src/util/framework-util')
const QidUnifyUtil = require('../../src/util/qid-unify-util')

describe('Loader, FrameworkUtil, and QidUnifyUtil cross-platform & detection guards', function () {
  it('camelizes Windows backslash paths, extensionless modules, and dotted parent directories in Loader', function () {
    assert.deepStrictEqual(Loader.getFilePathProperties('controller\\admin\\user_profile.js', { caseStyle: 'lower' }), [
      'controller',
      'admin',
      'userProfile',
    ])
    assert.deepStrictEqual(Loader.getFilePathProperties('service/order_manager', { caseStyle: 'camel' }), [
      'service',
      'orderManager',
    ])
    assert.deepStrictEqual(Loader.getFilePathProperties('api/v1.0/account_info.ts', { caseStyle: 'upper' }), [
      'Api',
      'V1.0',
      'AccountInfo',
    ])
    assert.deepStrictEqual(Loader.getPackageNameProperties(''), [])
    assert.deepStrictEqual(Loader.getPackageNameProperties('com/example/demo'), ['com', 'example', 'demo'])
  })

  it('detects SpringAnalyzer from build.gradle.kts and EggAnalyzer from standard egg/tegg package.json dependencies', function () {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-fw-util-'))
    try {
      const springKtsDir = path.join(tmpRoot, 'spring-kts')
      fs.mkdirSync(springKtsDir, { recursive: true })
      fs.writeFileSync(
        path.join(springKtsDir, 'build.gradle.kts'),
        'dependencies { implementation("org.springframework.boot:spring-boot-starter-web:3.2.0") }\n',
        'utf8'
      )
      assert.strictEqual(FrameworkUtil.detectAnalyzer('java', springKtsDir), 'SpringAnalyzer')

      const eggDir = path.join(tmpRoot, 'egg-app')
      fs.mkdirSync(path.join(eggDir, 'app'), { recursive: true })
      fs.mkdirSync(path.join(eggDir, 'config'), { recursive: true })
      fs.writeFileSync(
        path.join(eggDir, 'package.json'),
        JSON.stringify({ name: 'portal', dependencies: { egg: '^3.17.0' } }),
        'utf8'
      )
      assert.strictEqual(FrameworkUtil.detectAnalyzer('javascript', eggDir), 'EggAnalyzer')
      assert.strictEqual(FrameworkUtil.detectAnalyzer('typescript', eggDir), 'EggAnalyzer')
      assert.strictEqual(FrameworkUtil.detectAnalyzer('go', eggDir), 'GoAnalyzer')
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true })
    }
  })

  it('unifies Windows paths and multi-occurrence <global>./Egg.* prefixes in QidUnifyUtil', function () {
    assert.strictEqual(
      QidUnifyUtil.qidUnifyForQL('C:\\workspace\\app\\service\\order.submit(req)'),
      'workspace.app.service.order.submit'
    )
    assert.strictEqual(
      QidUnifyUtil.qidUnifyForQL('<global>.Egg.Context.service.<global>.Egg.Context.helper'),
      'ctx.service.ctx.helper'
    )
    assert.strictEqual(
      QidUnifyUtil.qidUnifyByRemoveAngleAndPrefix('<global>.pkg.syslib_from.urllib.request.<global>.urlopen'),
      'pkg.urllib.request.urlopen'
    )
  })

  it('handles non-string or empty symbol QIDs safely without throwing', function () {
    assert.strictEqual(QidUnifyUtil.qidUnifyForQL(undefined), '')
    assert.strictEqual(QidUnifyUtil.qidUnifyForQL({ qid: undefined, vtype: 'object' }), '')
    assert.deepStrictEqual(Loader.getFilePathProperties('', { caseStyle: 'lower' }), [])
  })
})
