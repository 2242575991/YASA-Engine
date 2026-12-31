import fs from 'fs'
import path from 'path'

const DEFAULT_IGNORED_DIRS = new Set(['.git', 'node_modules', 'deps', 'dist', 'build', '.venv', 'venv', '__pycache__'])
const DEFAULT_SOURCE_EXTENSIONS = new Set([
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.ts',
  '.tsx',
  '.mts',
  '.cts',
  '.go',
  '.py',
  '.java',
  '.php',
  '.vue',
])

export function collectProjectSourceFiles(rootDir: string): Map<string, string> {
  const files = new Map<string, string>()
  if (!rootDir || typeof rootDir !== 'string') return files
  collectSourceFiles(rootDir, files, new Set<string>())
  return files
}

function collectSourceFiles(currentPath: string, files: Map<string, string>, visitedDirs: Set<string>): void {
  let stat: fs.Stats
  try {
    stat = fs.statSync(currentPath)
  } catch (_err) {
    return
  }
  if (stat.isFile()) {
    collectSourceFile(currentPath, files)
    return
  }
  if (!stat.isDirectory()) return
  const baseName = path.basename(currentPath)
  if (DEFAULT_IGNORED_DIRS.has(baseName)) return
  let realDir: string
  try {
    realDir = fs.realpathSync(currentPath)
  } catch (_err) {
    return
  }
  if (visitedDirs.has(realDir)) return
  visitedDirs.add(realDir)

  let children: string[]
  try {
    children = fs.readdirSync(currentPath)
  } catch (_err) {
    return
  }
  for (const child of children) collectSourceFiles(path.join(currentPath, child), files, visitedDirs)
}

function collectSourceFile(filePath: string, files: Map<string, string>): void {
  if (!DEFAULT_SOURCE_EXTENSIONS.has(path.extname(filePath).toLowerCase())) return
  try {
    files.set(filePath, fs.readFileSync(filePath, 'utf8'))
  } catch (_err) {
    return
  }
}
