/**
 * Code Analysis: Language Plugin Architecture (Z89-B)
 *
 * Three-slot interface for per-language code analysis:
 *   1. importExtractor — builds adjacency list from file content
 *   2. thrivingMarkers — HEALTHY vocabulary (language-specific)
 *   3. deadEndMarkers  — AT_RISK vocabulary (language-specific)
 *
 * The universal layer (code-universal domain) provides baseline discrimination.
 * Language plugins add precision on top.
 *
 * Z89-B Sprint — 2026-03-30
 */

export interface ImportExtractor {
  /** Extract all local import paths from a file's content. Returns relative paths as written. */
  extract(fileContent: string, filePath: string): string[]
}

export interface LanguagePlugin {
  /** Unique language identifier */
  id: string
  /** Domain key used for scoring (e.g. 'code-typescript', 'code-python') */
  domainKey: string
  /** File extensions handled by this plugin */
  fileExtensions: string[]
  /** Import/dependency extractor — builds the adjacency list for ImportGraph */
  importExtractor: ImportExtractor
  /** Language-specific HEALTHY vocabulary markers */
  thrivingMarkers: string[]
  /** Language-specific AT_RISK vocabulary markers */
  deadEndMarkers: string[]
  /** Regex to identify test files (by path pattern) */
  testFilePattern: RegExp
  /** Path to calibration corpus */
  corpusPath: string
}

// ── Plugin Registry ──────────────────────────────────────────────────────────

const _plugins = new Map<string, LanguagePlugin>()

export function registerLanguagePlugin(plugin: LanguagePlugin): void {
  _plugins.set(plugin.id, plugin)
}

export function getLanguagePlugin(id: string): LanguagePlugin | undefined {
  return _plugins.get(id)
}

export function getAllLanguagePlugins(): LanguagePlugin[] {
  return Array.from(_plugins.values())
}

/** Detect which plugin handles a given file extension */
export function detectPlugin(filePath: string): LanguagePlugin | undefined {
  const ext = filePath.slice(filePath.lastIndexOf('.'))
  return getAllLanguagePlugins().find(p => p.fileExtensions.includes(ext))
}

// ── TypeScript Plugin (reference implementation) ─────────────────────────────

const typescriptImportExtractor: ImportExtractor = {
  extract(fileContent: string): string[] {
    const imports: string[] = []
    // Static imports: import ... from './path'
    const staticImport = /(?:import|export)\s+(?:type\s+)?(?:\{[^}]*\}|\*\s+as\s+\w+|\w+)\s+from\s+['"]([^'"]+)['"]/g
    let m: RegExpExecArray | null
    while ((m = staticImport.exec(fileContent)) !== null) {
      if (m[1] && (m[1].startsWith('./') || m[1].startsWith('../'))) {
        imports.push(m[1])
      }
    }
    // Dynamic imports: import('./path')
    const dynamicImport = /import\s*\(\s*['"]([^'"]+)['"]\s*\)/g
    while ((m = dynamicImport.exec(fileContent)) !== null) {
      if (m[1] && (m[1].startsWith('./') || m[1].startsWith('../'))) {
        imports.push(m[1])
      }
    }
    // require('./path')
    const requireImport = /require\s*\(\s*['"]([^'"]+)['"]\s*\)/g
    while ((m = requireImport.exec(fileContent)) !== null) {
      if (m[1] && (m[1].startsWith('./') || m[1].startsWith('../'))) {
        imports.push(m[1])
      }
    }
    return imports
  }
}

registerLanguagePlugin({
  id: 'typescript',
  domainKey: 'code-source',
  fileExtensions: ['.ts', '.tsx'],
  importExtractor: typescriptImportExtractor,
  thrivingMarkers: [
    'describe(', 'it(', 'expect(', 'vitest', 'jest',
    'readonly', 'export type', 'import type',
    'Result<', 'satisfies', 'never', 'zod',
    'eslint', 'lint', 'test coverage', 'semver', 'changelog',
  ],
  deadEndMarkers: [
    'catch (e)', 'catch(e)', 'console.warn(', 'console.error(',
    ': any', 'as any', 'var ', '@ts-ignore', '@ts-nocheck',
    'vibe coding', 'built with claude', 'ai-generated',
    '// TODO:', '// FIXME',
  ],
  testFilePattern: /\.(spec|test)\.(ts|tsx)$|__tests__/,
  corpusPath: 'data/benchmarks/code-source/corpus.jsonl',
})

registerLanguagePlugin({
  id: 'javascript',
  domainKey: 'code-javascript',
  fileExtensions: ['.js', '.jsx', '.mjs', '.cjs'],
  importExtractor: typescriptImportExtractor, // same syntax
  thrivingMarkers: [
    'describe(', 'it(', 'expect(', 'jest', 'mocha',
    'eslint', 'use strict', 'jsdoc', '@param', '@return',
    'lint', 'coverage', 'changelog', 'semver',
  ],
  deadEndMarkers: [
    'catch (e)', 'catch(e)', 'console.warn(', 'console.error(',
    'var ', '==', '@ts-ignore', '// TODO:', '// FIXME',
    'vibe coding', 'ai-generated',
  ],
  testFilePattern: /\.(spec|test)\.(js|jsx|mjs)$|__tests__/,
  corpusPath: 'data/benchmarks/code-javascript/corpus.jsonl',
})

registerLanguagePlugin({
  id: 'python',
  domainKey: 'code-python',
  fileExtensions: ['.py'],
  importExtractor: {
    extract(fileContent: string): string[] {
      const imports: string[] = []
      const relImport = /from\s+(\.+[\w.]*)\s+import/g
      let m: RegExpExecArray | null
      while ((m = relImport.exec(fileContent)) !== null) {
        if (m[1]) imports.push(m[1])
      }
      return imports
    }
  },
  thrivingMarkers: [
    'def test_', 'pytest', 'unittest', 'assertEqual', 'assert ',
    'mypy', 'pyproject.toml', 'typing.', 'Optional[', 'Union[',
    'dataclass', 'Protocol', 'TypeVar', 'coverage', 'pylint', 'flake8',
    '@staticmethod', 'raise ValueError', 'raise TypeError',
  ],
  deadEndMarkers: [
    'except:', 'except Exception', 'print(', 'pass  #',
    '# type: ignore', 'global ', 'eval(', 'exec(',
    '# TODO', '# FIXME', '# HACK',
    'vibe coding', 'generated by ai',
  ],
  testFilePattern: /test_.*\.py$|.*_test\.py$/,
  corpusPath: 'data/benchmarks/code-python/corpus.jsonl',
})

registerLanguagePlugin({
  id: 'rust',
  domainKey: 'code-rust',
  fileExtensions: ['.rs'],
  importExtractor: {
    extract(fileContent: string): string[] {
      const imports: string[] = []
      const useLocal = /use\s+(?:super|self|crate)::([\w:]+)/g
      let m: RegExpExecArray | null
      while ((m = useLocal.exec(fileContent)) !== null) {
        if (m[1]) imports.push(m[1])
      }
      const modDecl = /\bmod\s+(\w+)\s*;/g
      while ((m = modDecl.exec(fileContent)) !== null) {
        if (m[1]) imports.push(m[1])
      }
      return imports
    }
  },
  thrivingMarkers: [
    '#[test]', '#[cfg(test)]', 'assert_eq!', 'assert!',
    'Result<', 'Option<', '#[derive(', '#[must_use]',
    'impl Error', 'thiserror', 'anyhow', 'clippy',
    '/// ', 'pub fn', '#[allow(dead_code)]',
  ],
  deadEndMarkers: [
    '.unwrap()', '.expect("', 'panic!(', 'todo!()', 'unimplemented!()',
    'unsafe {', '// TODO', '// FIXME', '// HACK',
    '#[allow(unused', 'println!(', 'eprintln!(',
  ],
  testFilePattern: /#\[cfg\(test\)\]|_test\.rs$/,
  corpusPath: 'data/benchmarks/code-rust/corpus.jsonl',
})

registerLanguagePlugin({
  id: 'go',
  domainKey: 'code-go',
  fileExtensions: ['.go'],
  importExtractor: {
    extract(fileContent: string): string[] {
      const imports: string[] = []
      const importBlock = /import\s*\(([^)]+)\)/gs
      let m: RegExpExecArray | null
      while ((m = importBlock.exec(fileContent)) !== null) {
        const lines = m[1].split('\n')
        for (const line of lines) {
          const pathMatch = /"([^"]+)"/.exec(line)
          if (pathMatch && !pathMatch[1].startsWith('github.com') && !pathMatch[1].match(/^[a-z]/)) {
            imports.push(pathMatch[1])
          }
        }
      }
      return imports
    }
  },
  thrivingMarkers: [
    'func Test', 't.Run(', 'assert.', 'require.',
    'errors.Is(', 'errors.As(', 'errors.New(',
    'context.Context', 'defer ', 'go.mod',
    'golangci', '//nolint:', 'if err != nil',
  ],
  deadEndMarkers: [
    '_ = err', 'log.Fatal(', 'os.Exit(', 'panic(',
    'interface{}', '// TODO', '// FIXME', '// HACK',
    'fmt.Println(', 'fmt.Printf(', '// nolint',
  ],
  testFilePattern: /_test\.go$/,
  corpusPath: 'data/benchmarks/code-go/corpus.jsonl',
})

registerLanguagePlugin({
  id: 'java',
  domainKey: 'code-java',
  fileExtensions: ['.java'],
  importExtractor: {
    extract(fileContent: string): string[] {
      const imports: string[] = []
      const localImport = /import\s+([\w.]+\.\w+)\s*;/g
      let m: RegExpExecArray | null
      while ((m = localImport.exec(fileContent)) !== null) {
        if (m[1] && !m[1].startsWith('java.') && !m[1].startsWith('javax.')) {
          imports.push(m[1])
        }
      }
      return imports
    }
  },
  thrivingMarkers: [
    '@Test', '@BeforeEach', 'assertEquals(', 'assertThat(',
    'Optional<', 'final ', 'private final', 'slf4j', 'Logger',
    'throws ', '@Deprecated', '/** ', '@param', '@return',
    'Mockito', 'JUnit', 'checkstyle',
  ],
  deadEndMarkers: [
    'catch (Exception e)', 'e.printStackTrace()', 'System.out.println(',
    'catch (Throwable', '} catch (', 'new RuntimeException(',
    '// TODO', '// FIXME', '// HACK', 'Thread.sleep(',
    '@SuppressWarnings', 'instanceof Object',
  ],
  testFilePattern: /Test\.java$|IT\.java$/,
  corpusPath: 'data/benchmarks/code-java/corpus.jsonl',
})

registerLanguagePlugin({
  id: 'csharp',
  domainKey: 'code-csharp',
  fileExtensions: ['.cs'],
  importExtractor: {
    extract(fileContent: string): string[] {
      const imports: string[] = []
      const usingLocal = /using\s+([\w.]+)\s*;/g
      let m: RegExpExecArray | null
      while ((m = usingLocal.exec(fileContent)) !== null) {
        if (m[1] && !m[1].startsWith('System') && !m[1].startsWith('Microsoft')) {
          imports.push(m[1])
        }
      }
      return imports
    }
  },
  thrivingMarkers: [
    '[Fact]', '[Test]', '[TestMethod]', 'Assert.Equal(', 'Assert.That(',
    'async Task', 'ILogger<', 'IOptions<', 'record ', 'readonly ',
    'nullable enable', '?? throw', 'using var', 'await using',
    'xunit', 'NUnit', 'Moq', '/// <summary>',
  ],
  deadEndMarkers: [
    'catch { }', 'catch (Exception)', 'Console.WriteLine(',
    'async void ', 'Thread.Sleep(', '.Result;', '.Wait();',
    '// TODO', '// FIXME', '// HACK',
    '#pragma warning disable', 'var x = ',
  ],
  testFilePattern: /Tests?\.cs$|Spec\.cs$/,
  corpusPath: 'data/benchmarks/code-csharp/corpus.jsonl',
})

registerLanguagePlugin({
  id: 'c',
  domainKey: 'code-c',
  fileExtensions: ['.c', '.h'],
  importExtractor: {
    extract(fileContent: string): string[] {
      const imports: string[] = []
      const localInclude = /#include\s+"([^"]+)"/g
      let m: RegExpExecArray | null
      while ((m = localInclude.exec(fileContent)) !== null) {
        if (m[1]) imports.push(m[1])
      }
      return imports
    }
  },
  thrivingMarkers: [
    'assert(', 'assert_', 'TEST(', 'CU_ASSERT',
    'const ', 'static const', 'size_t', 'NULL check',
    'free(', 'valgrind', 'sanitize', '/** ', '/*! ',
    'errno', 'strerror(',
  ],
  deadEndMarkers: [
    'gets(', 'strcpy(', 'sprintf(', 'strcat(',
    '// TODO', '/* TODO', '// FIXME', '/* FIXME',
    'goto ', 'exit(1)', 'exit(EXIT_FAILURE)',
    '(void)', 'printf(', 'fprintf(stderr,',
  ],
  testFilePattern: /test_.*\.[ch]$|.*_test\.[ch]$|.*_spec\.[ch]$/,
  corpusPath: 'data/benchmarks/code-c/corpus.jsonl',
})

registerLanguagePlugin({
  id: 'cpp',
  domainKey: 'code-cpp',
  fileExtensions: ['.cpp', '.cc', '.cxx', '.hpp', '.hxx'],
  importExtractor: {
    extract(fileContent: string): string[] {
      const imports: string[] = []
      const localInclude = /#include\s+"([^"]+)"/g
      let m: RegExpExecArray | null
      while ((m = localInclude.exec(fileContent)) !== null) {
        if (m[1]) imports.push(m[1])
      }
      return imports
    }
  },
  thrivingMarkers: [
    'TEST(', 'TEST_F(', 'EXPECT_EQ(', 'ASSERT_EQ(',
    'unique_ptr<', 'shared_ptr<', 'make_unique<',
    '[[nodiscard]]', 'const ', 'constexpr', 'noexcept',
    'std::optional', 'std::expected', 'override', 'final',
    '/// ', '/** ', 'catch2', 'googletest',
  ],
  deadEndMarkers: [
    'new ', 'delete ', 'catch (...)', 'reinterpret_cast<',
    '// TODO', '/* TODO', '// FIXME', '/* FIXME',
    'printf(', 'goto ', 'malloc(', 'free(',
    '#define ', 'using namespace std;',
  ],
  testFilePattern: /test_.*\.(cpp|cc)$|.*_test\.(cpp|cc)$|.*spec\.(cpp|cc)$/,
  corpusPath: 'data/benchmarks/code-cpp/corpus.jsonl',
})

registerLanguagePlugin({
  id: 'sql',
  domainKey: 'code-sql',
  fileExtensions: ['.sql', '.pgsql', '.psql'],
  importExtractor: {
    // SQL dependency graph comes from schema analysis (JOIN/VIEW/PROCEDURE), not file imports
    // This extractor handles procedure/view references
    extract(fileContent: string): string[] {
      const deps: string[] = []
      const viewRef = /(?:FROM|JOIN)\s+([\w.]+)/gi
      let m: RegExpExecArray | null
      while ((m = viewRef.exec(fileContent)) !== null) {
        if (m[1] && !m[1].match(/^(SELECT|WHERE|AND|OR|NOT|NULL|TRUE|FALSE)$/i)) {
          deps.push(m[1])
        }
      }
      return deps
    }
  },
  thrivingMarkers: [
    'BEGIN TRANSACTION', 'COMMIT', 'ROLLBACK',
    'CREATE INDEX', 'EXPLAIN ANALYZE',
    'parameterized', '$1', '$2', ':param',
    'flyway', 'liquibase', 'alembic',
    'CHECK (', 'FOREIGN KEY', 'NOT NULL',
    '-- migration', 'schema_migrations',
  ],
  deadEndMarkers: [
    'SELECT *', 'NOLOCK', 'WITH (NOLOCK)', 'NOCHECK',
    '-- TODO', '-- FIXME', '-- HACK',
    'DROP TABLE IF EXISTS', 'TRUNCATE TABLE',
    'EXECUTE (', 'EXEC sp_executesql',
    "password = '", "api_key = '",
  ],
  testFilePattern: /test_.*\.sql$|.*_test\.sql$/,
  corpusPath: 'data/benchmarks/code-sql/corpus.jsonl',
})

registerLanguagePlugin({
  id: 'ruby',
  domainKey: 'code-ruby',
  fileExtensions: ['.rb'],
  importExtractor: {
    extract(fileContent: string): string[] {
      const imports: string[] = []
      const relRequire = /require_relative\s+['"]([^'"]+)['"]/g
      let m: RegExpExecArray | null
      while ((m = relRequire.exec(fileContent)) !== null) {
        if (m[1]) imports.push(m[1])
      }
      return imports
    }
  },
  thrivingMarkers: [
    'describe ', 'it ', 'expect(', 'RSpec', 'Minitest',
    'before {', 'let(', 'subject {',
    'frozen_string_literal: true', 'attr_reader', 'attr_accessor',
    'rescue StandardError', 'raise ArgumentError',
    'rubocop', 'bundler', 'gemspec',
  ],
  deadEndMarkers: [
    'rescue => e', 'rescue Exception', 'puts ', 'p(',
    '# TODO', '# FIXME', '# HACK', '# rubocop:disable',
    'eval(', 'send(', 'method_missing',
  ],
  testFilePattern: /_spec\.rb$|_test\.rb$/,
  corpusPath: 'data/benchmarks/code-ruby/corpus.jsonl',
})

registerLanguagePlugin({
  id: 'php',
  domainKey: 'code-php',
  fileExtensions: ['.php'],
  importExtractor: {
    extract(fileContent: string): string[] {
      const imports: string[] = []
      const requireLocal = /(?:require|include)(?:_once)?\s*['"]([^'"]+)['"]/g
      let m: RegExpExecArray | null
      while ((m = requireLocal.exec(fileContent)) !== null) {
        if (m[1] && (m[1].startsWith('./') || m[1].startsWith('../'))) {
          imports.push(m[1])
        }
      }
      return imports
    }
  },
  thrivingMarkers: [
    '<?php declare(strict_types=1)',
    'function test', 'PHPUnit', 'assertEquals(',
    'PDO', 'prepare(', 'bindParam(',
    'declare(strict_types', 'readonly ', 'final class',
    'phpstan', 'psalm', 'phpcs',
    '/** ', '@param ', '@return ', '@throws ',
  ],
  deadEndMarkers: [
    'mysql_query(', 'mysql_connect(', '@$',
    '// TODO', '// FIXME', '// HACK',
    'eval(', 'extract(', 'register_globals',
    "password = '", "mysql_real_escape_string",
  ],
  testFilePattern: /Test\.php$|Spec\.php$/,
  corpusPath: 'data/benchmarks/code-php/corpus.jsonl',
})

registerLanguagePlugin({
  id: 'kotlin',
  domainKey: 'code-kotlin',
  fileExtensions: ['.kt', '.kts'],
  importExtractor: {
    extract(fileContent: string): string[] {
      const imports: string[] = []
      const importLine = /import\s+([\w.]+)\s/g
      let m: RegExpExecArray | null
      while ((m = importLine.exec(fileContent)) !== null) {
        if (m[1] && !m[1].startsWith('kotlin.') && !m[1].startsWith('java.')) {
          imports.push(m[1])
        }
      }
      return imports
    }
  },
  thrivingMarkers: [
    '@Test', 'assertEquals(', 'assertThat(', 'kotest',
    'Result<', 'runCatching', 'getOrThrow', 'getOrElse',
    'data class', 'sealed class', 'val ', 'suspend fun',
    'coroutine', 'Flow<', 'StateFlow<', 'SharedFlow<',
    'ktlint', 'detekt',
  ],
  deadEndMarkers: [
    '!!', '.get()!!', 'TODO()', '// TODO', '// FIXME',
    'catch (e: Exception)', 'e.printStackTrace()',
    'System.out.println(', 'Thread.sleep(',
    '@Suppress(', 'as! ',
  ],
  testFilePattern: /Test\.kt$|Spec\.kt$/,
  corpusPath: 'data/benchmarks/code-kotlin/corpus.jsonl',
})

registerLanguagePlugin({
  id: 'swift',
  domainKey: 'code-swift',
  fileExtensions: ['.swift'],
  importExtractor: {
    extract(_fileContent: string): string[] {
      // Swift imports are module-level; relative imports not applicable
      return []
    }
  },
  thrivingMarkers: [
    'XCTest', 'func test', 'XCTAssertEqual(', 'XCTAssert(',
    'Result<', 'throws ', 'try ', 'catch {',
    'guard let', 'guard else', 'struct ', 'enum ',
    'SwiftLint', 'private let', 'private var',
    '/// ', '@discardableResult',
  ],
  deadEndMarkers: [
    '!', 'try!', 'as!', 'fatalError(', 'preconditionFailure(',
    '// TODO', '// FIXME', '// HACK',
    'print(', 'NSLog(', 'force unwrap',
    'catch { }', '_ = try',
  ],
  testFilePattern: /Tests?\.swift$|Spec\.swift$/,
  corpusPath: 'data/benchmarks/code-swift/corpus.jsonl',
})

registerLanguagePlugin({
  id: 'solidity',
  domainKey: 'code-solidity',
  fileExtensions: ['.sol'],
  importExtractor: {
    extract(fileContent: string): string[] {
      const imports: string[] = []
      const importLine = /import\s+['"]([^'"]+)['"]/g
      let m: RegExpExecArray | null
      while ((m = importLine.exec(fileContent)) !== null) {
        if (m[1] && (m[1].startsWith('./') || m[1].startsWith('../'))) {
          imports.push(m[1])
        }
      }
      return imports
    }
  },
  thrivingMarkers: [
    'require(', 'revert ', 'emit ', 'event ',
    'modifier ', 'nonReentrant', 'SafeMath', 'SafeERC20',
    'SPDX-License-Identifier', 'pragma solidity',
    '/// @notice', '/// @param', '/// @dev',
    'Ownable', 'AccessControl', 'Pausable',
  ],
  deadEndMarkers: [
    'selfdestruct(', 'suicide(', 'tx.origin',
    'assert(false', 'revert()', '// TODO', '/* TODO',
    'unchecked {', 'assembly {', 'delegatecall(',
    '// FIXME', '// HACK',
  ],
  testFilePattern: /[Tt]est.*\.sol$|.*[Ss]pec\.sol$/,
  corpusPath: 'data/bounty-targets',
})
