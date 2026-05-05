/**
 * Code Analysis: Import Graph Module (Z89-C)
 *
 * Builds a structural dependency graph of a code repository from file imports.
 * Implements:
 *   1. Import extraction via LanguagePlugin.importExtractor
 *   2. Path resolution (relative → absolute)
 *   3. Tarjan's SCC to collapse circular dependencies
 *   4. In-degree computation (how many files import each file)
 *   5. Structural depth assignment (leaf=0, entry point=max)
 *
 * The ImportGraph is the foundation for cascade risk analysis:
 *   cascade_risk(file) = code_source_score(file) × ln(1 + in_degree(file))
 *
 * Z89-C Sprint — 2026-03-30
 */

import * as path from 'path'
import * as fs from 'fs'
import { detectPlugin } from './plugin'

// ── Types ─────────────────────────────────────────────────────────────────────

export interface FileNode {
  /** Absolute path to the file */
  filePath: string
  /** Files this file imports (absolute paths, resolved) */
  imports: string[]
  /** Files that import this file */
  importedBy: string[]
  /** Number of files that import this file (direct) */
  inDegree: number
  /** Structural depth: 0 = leaf (imports nothing), max = entry point (imported by nothing) */
  depth: number
  /** SCC id — files in the same strongly connected component (circular deps) */
  sccId: number
  /** Whether this file is part of a circular dependency */
  isCircular: boolean
  /** Language plugin id that handles this file */
  pluginId: string | undefined
}

export interface ImportGraph {
  /** All file nodes, keyed by absolute path */
  nodes: Map<string, FileNode>
  /** Ordered by structural depth ascending (leaves first) */
  filesByDepth: string[]
  /** Total file count */
  fileCount: number
  /** Files with in-degree = 0 (entry points — nothing imports them) */
  entryPoints: string[]
  /** Files with out-degree = 0 (leaves — import nothing) */
  leaves: string[]
  /** Strongly connected components (circular dep clusters) */
  sccs: string[][]
  /** Repository root path */
  repoRoot: string
}

// ── Path Resolution ───────────────────────────────────────────────────────────

const TS_EXTENSIONS = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs']

function resolveImportPath(fromFile: string, importPath: string, repoRoot: string): string | null {
  const fromDir = path.dirname(fromFile)
  const candidate = path.resolve(fromDir, importPath)

  // Try exact match first
  if (fs.existsSync(candidate)) return candidate

  // Try with extensions
  for (const ext of TS_EXTENSIONS) {
    const withExt = candidate + ext
    if (fs.existsSync(withExt)) return withExt
  }

  // Try as directory index
  for (const ext of TS_EXTENSIONS) {
    const indexFile = path.join(candidate, `index${ext}`)
    if (fs.existsSync(indexFile)) return indexFile
  }

  // Path not found in repo — external dependency, ignore
  void repoRoot
  return null
}

// ── Tarjan's SCC ─────────────────────────────────────────────────────────────

interface TarjanState {
  index: number
  stack: string[]
  onStack: Set<string>
  indices: Map<string, number>
  lowLinks: Map<string, number>
  sccs: string[][]
}

function tarjanDFS(
  node: string,
  graph: Map<string, string[]>,
  state: TarjanState
): void {
  state.indices.set(node, state.index)
  state.lowLinks.set(node, state.index)
  state.index++
  state.stack.push(node)
  state.onStack.add(node)

  const neighbors = graph.get(node) ?? []
  for (const neighbor of neighbors) {
    if (!state.indices.has(neighbor)) {
      tarjanDFS(neighbor, graph, state)
      const lowLink = Math.min(
        state.lowLinks.get(node)!,
        state.lowLinks.get(neighbor)!
      )
      state.lowLinks.set(node, lowLink)
    } else if (state.onStack.has(neighbor)) {
      const lowLink = Math.min(
        state.lowLinks.get(node)!,
        state.indices.get(neighbor)!
      )
      state.lowLinks.set(node, lowLink)
    }
  }

  if (state.lowLinks.get(node) === state.indices.get(node)) {
    const scc: string[] = []
    let w: string
    do {
      w = state.stack.pop()!
      state.onStack.delete(w)
      scc.push(w)
    } while (w !== node)
    state.sccs.push(scc)
  }
}

function computeSCCs(adjacency: Map<string, string[]>): string[][] {
  const state: TarjanState = {
    index: 0,
    stack: [],
    onStack: new Set(),
    indices: new Map(),
    lowLinks: new Map(),
    sccs: [],
  }
  for (const node of adjacency.keys()) {
    if (!state.indices.has(node)) {
      tarjanDFS(node, adjacency, state)
    }
  }
  return state.sccs
}

// ── Depth Assignment ──────────────────────────────────────────────────────────

function assignDepths(
  nodes: Map<string, FileNode>,
  adjacency: Map<string, string[]>
): void {
  // BFS from leaves (in-degree = 0 in REVERSE graph = nodes that are never imported)
  // Depth 0 = file that imports nothing (pure leaf)
  // We use the import direction: depth increases as we move toward entry points
  const depths = new Map<string, number>()

  // Initialize all depths to 0
  for (const file of nodes.keys()) depths.set(file, 0)

  // Propagate: if A imports B, then depth(A) = max(depth(A), depth(B) + 1)
  // Topological-ish order (post-SCC, so no true cycles remain at this level)
  const sorted = topologicalSort(adjacency)
  for (const file of sorted) {
    const node = nodes.get(file)
    if (!node) continue
    for (const imported of node.imports) {
      const importedNode = nodes.get(imported)
      if (!importedNode) continue
      const newDepth = (depths.get(file) ?? 0) + 1
      if (newDepth > (depths.get(imported) ?? 0)) {
        depths.set(imported, newDepth)
      }
    }
  }

  for (const [file, depth] of depths) {
    const node = nodes.get(file)
    if (node) node.depth = depth
  }
}

function topologicalSort(adjacency: Map<string, string[]>): string[] {
  const visited = new Set<string>()
  const result: string[] = []

  function dfs(node: string): void {
    if (visited.has(node)) return
    visited.add(node)
    for (const neighbor of (adjacency.get(node) ?? [])) {
      dfs(neighbor)
    }
    result.push(node)
  }

  for (const node of adjacency.keys()) dfs(node)
  return result.reverse()
}

// ── Main: Build Import Graph ─────────────────────────────────────────────────

export function buildImportGraph(
  files: string[],
  repoRoot: string
): ImportGraph {
  const nodes = new Map<string, FileNode>()
  const adjacency = new Map<string, string[]>()

  // Initialize all nodes
  for (const file of files) {
    const plugin = detectPlugin(file)
    nodes.set(file, {
      filePath: file,
      imports: [],
      importedBy: [],
      inDegree: 0,
      depth: 0,
      sccId: -1,
      isCircular: false,
      pluginId: plugin?.id,
    })
    adjacency.set(file, [])
  }

  // Extract imports and resolve paths
  for (const file of files) {
    const plugin = detectPlugin(file)
    if (!plugin) continue

    let content: string
    try {
      content = fs.readFileSync(file, 'utf8')
    } catch {
      continue
    }

    const rawImports = plugin.importExtractor.extract(content, file)
    const resolvedImports: string[] = []

    for (const rawImport of rawImports) {
      const resolved = resolveImportPath(file, rawImport, repoRoot)
      if (resolved && nodes.has(resolved)) {
        resolvedImports.push(resolved)
        nodes.get(resolved)!.importedBy.push(file)
        nodes.get(resolved)!.inDegree++
      }
    }

    nodes.get(file)!.imports = resolvedImports
    adjacency.set(file, resolvedImports)
  }

  // Compute SCCs (handle circular deps)
  const sccs = computeSCCs(adjacency)
  sccs.forEach((scc, idx) => {
    for (const file of scc) {
      const node = nodes.get(file)
      if (node) {
        node.sccId = idx
        node.isCircular = scc.length > 1
      }
    }
  })

  // Assign structural depths
  assignDepths(nodes, adjacency)

  // Classify entry points and leaves
  const entryPoints = files.filter(f => nodes.get(f)!.inDegree === 0)
  const leaves = files.filter(f => nodes.get(f)!.imports.length === 0)

  // Sort by depth ascending (leaves first, entry points last)
  const filesByDepth = [...files].sort(
    (a, b) => (nodes.get(a)!.depth) - (nodes.get(b)!.depth)
  )

  return {
    nodes,
    filesByDepth,
    fileCount: files.length,
    entryPoints,
    leaves,
    sccs: sccs.filter(s => s.length > 1), // only non-trivial SCCs
    repoRoot,
  }
}

// ── Utilities ─────────────────────────────────────────────────────────────────

/** Compute cascade risk: score × log(1 + inDegree) */
export function cascadeRisk(score: number, inDegree: number): number {
  return score * Math.log1p(inDegree)
}

/** Get all files in a repo matching the given language plugins */
export function collectRepoFiles(
  repoRoot: string,
  extensions: string[],
  excludePatterns: RegExp[] = []
): string[] {
  const results: string[] = []
  const defaultExcludes = [
    /node_modules/, /\.git/, /dist\//, /build\//, /\.d\.ts$/,
    /coverage\//, /\.min\.js$/, /vendor\//
  ]
  const allExcludes = [...defaultExcludes, ...excludePatterns]

  function walk(dir: string): void {
    let entries: fs.Dirent[]
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true })
    } catch {
      return
    }
    for (const entry of entries) {
      const fullPath = path.join(dir, entry.name)
      if (allExcludes.some(re => re.test(fullPath))) continue
      if (entry.isDirectory()) {
        walk(fullPath)
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name)
        if (extensions.includes(ext)) {
          results.push(fullPath)
        }
      }
    }
  }

  walk(repoRoot)
  return results
}
