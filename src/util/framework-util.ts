import path from 'path'
import fs from 'fs-extra'

const logger = require('./logger')(__filename)
const FileUtil = require('./file-util')

function hasEggPackageEvidence(content: string): boolean {
  if (!content || content.trim() === '') {
    return false
  }
  try {
    const pkg = JSON.parse(content) as {
      dependencies?: Record<string, unknown>
      devDependencies?: Record<string, unknown>
      peerDependencies?: Record<string, unknown>
      egg?: unknown
    }
    if (pkg && typeof pkg === 'object') {
      if (pkg.egg && typeof pkg.egg === 'object') {
        return true
      }
      const depNames = [
        ...Object.keys(pkg.dependencies || {}),
        ...Object.keys(pkg.devDependencies || {}),
        ...Object.keys(pkg.peerDependencies || {}),
      ]
      if (
        depNames.some(
          (dep) =>
            dep === 'egg' ||
            dep === 'egg-bin' ||
            dep === 'egg-core' ||
            dep === 'chair' ||
            dep === 'eggjs' ||
            dep.startsWith('@eggjs/')
        )
      ) {
        return true
      }
    }
  } catch (_e) {
    // fall through to substring check for non-strict package manifests
  }
  return content.includes('egg-bin') || content.includes('chair') || content.includes('eggjs')
}

/**
 egg sanity check, must follow the convention below
 | - app
 |    - controller (required)
 |    - service
 |    - model
 |    - midware
 |    - current-entrypoint.js
 | - config
 |    - config.x.js
 * @param appEntryDir
 * */
function eggSanityCheck(appEntryDir: string): boolean {
  if (typeof appEntryDir !== 'string' || !appEntryDir || !fs.existsSync(appEntryDir)) {
    return false
  }

  // 传统 egg 目录结构：app/ + config/
  const appDir = path.join(appEntryDir, 'app')
  const configDir = path.join(appEntryDir, 'config')
  if (fs.existsSync(appDir) && fs.existsSync(configDir)) {
    return true
  }

  // tegg 新目录结构：src/ + module.yml
  const srcDir = path.join(appEntryDir, 'src')
  const moduleYml = path.join(appEntryDir, 'module.yml')
  if (fs.existsSync(srcDir) && fs.existsSync(moduleYml)) {
    return true
  }

  return false
}

/**
 * 自动识别YASA目前支持的analyzer
 * YASA support EggAnalyzer|JavaScriptAnalyzer|JavaAnalyzer|SpringAnalyzer|GoAnalyzer|PythonAnalyzer
 * @param language
 * @param dir
 */
function detectAnalyzer(language: string, dir: string): string {
  let analyzer = ''

  if (typeof language !== 'string' || language.trim() === '' || typeof dir !== 'string' || dir.trim() === '') {
    return analyzer
  }

  const normalizedLang = language.trim().toLowerCase()

  if (normalizedLang === 'java') {
    // 检查 Maven / Gradle (Groovy + Kotlin DSL) 配置文件
    const mavenOrGradleFiles = FileUtil.loadAllFileTextGlobby(
      ['**/pom.xml', '**/build.gradle', '**/build.gradle.kts'],
      dir
    )
    for (const mavenOrGradleFile of mavenOrGradleFiles) {
      try {
        const { content } = mavenOrGradleFile
        if (
          content &&
          content.trim() !== '' &&
          ((content.includes('org.springframework') &&
            (content.includes('spring-web') || content.includes('spring-boot'))) ||
            (content.includes('com.alipay.sofa') &&
              (content.includes('sofaboot') || content.includes('sofa-boot') || content.includes('sofa.web.mvc'))))
        ) {
          analyzer = 'SpringAnalyzer'
          break
        }
      } catch (_e) {}
    }
    if (analyzer === '') {
      analyzer = 'JavaAnalyzer'
    }
  } else if (
    normalizedLang === 'javascript' ||
    normalizedLang === 'js' ||
    normalizedLang === 'typescript' ||
    normalizedLang === 'ts'
  ) {
    const pkgPath = path.join(dir, 'package.json')
    try {
      const content = fs.readFileSync(pkgPath, 'utf8')
      if (hasEggPackageEvidence(content) && eggSanityCheck(dir)) {
        analyzer = 'EggAnalyzer'
      }
    } catch (_e) {
      logger.info("detect Javascript's Analyzer failed, use default JavaScriptAnalyzer")
    }

    if (analyzer === '') {
      analyzer = 'JavaScriptAnalyzer'
    }
  } else if (normalizedLang === 'golang' || normalizedLang === 'go') {
    analyzer = 'GoAnalyzer'
  } else if (normalizedLang === 'python' || normalizedLang === 'py') {
    analyzer = 'PythonAnalyzer'
  }

  return analyzer
}

export { eggSanityCheck, detectAnalyzer }
