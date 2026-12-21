'use strict';

// Lightweight, dependency-free repository index for developer tooling.
// Regex-based on purpose: it never executes, imports, or evaluates the code
// it indexes, and it tolerates malformed input (fuzz-tested). It is a
// navigation aid ("where is X defined / who imports Y / what might break"),
// not a compiler — dynamic requires, re-exports through barrels, and
// metaprogramming can be missed, and call edges are name-based.

const MAX_SOURCE_CHARS = 1024 * 1024;
const MAX_FILES = 5000;
const KEYWORDS = new Set([
  'if', 'for', 'while', 'switch', 'catch', 'return', 'typeof', 'function',
  'new', 'delete', 'void', 'in', 'of', 'instanceof', 'await', 'yield',
  'require', 'print', 'len', 'str', 'int', 'list', 'dict', 'set', 'super',
]);

function asText(value) {
  return typeof value === 'string' ? value.slice(0, MAX_SOURCE_CHARS) : '';
}

function normalizePath(p) {
  return String(p || '').replace(/\\/g, '/').replace(/^\.\//, '').replace(/^\/+/, '');
}

/** Symbols defined in one source file: functions, classes, const arrows. */
function extractSymbols(source, path = '') {
  const text = asText(source);
  const symbols = [];
  const seen = new Set();
  const exported = new Set();
  for (const m of text.matchAll(/module\.exports\s*=\s*\{([^}]*)\}/g)) {
    for (const part of m[1].split(',')) {
      const name = part.split(':')[0].trim();
      if (/^[A-Za-z_$][\w$]*$/.test(name)) exported.add(name);
    }
  }
  for (const m of text.matchAll(/exports\.([A-Za-z_$][\w$]*)\s*=/g)) exported.add(m[1]);

  const lines = text.split('\n');
  const patterns = [
    { kind: 'function', re: /^\s*(?:export\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(/ },
    { kind: 'class', re: /^\s*(?:export\s+)?(?:default\s+)?class\s+([A-Za-z_$][\w$]*)/ },
    { kind: 'function', re: /^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)/ },
    { kind: 'function', re: /^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(/ },
    { kind: 'class', re: /^\s*class\s+([A-Za-z_]\w*)\s*[:(]/ },
    { kind: 'function', re: /^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\(/ },
  ];
  lines.forEach((line, i) => {
    for (const { kind, re } of patterns) {
      const m = line.match(re);
      if (!m) continue;
      const key = `${m[1]}@${i + 1}`;
      if (seen.has(key)) break;
      seen.add(key);
      symbols.push({
        name: m[1],
        kind,
        path: normalizePath(path),
        line: i + 1,
        exported: exported.has(m[1]) || /^\s*export\b/.test(line),
      });
      break;
    }
  });
  return symbols;
}

/** Import/require specifiers in one source file (raw, unresolved). */
function extractImports(source) {
  const text = asText(source);
  const out = [];
  const seen = new Set();
  const push = (specifier, kind) => {
    if (!specifier || specifier.length > 300) return;
    const key = `${kind}:${specifier}`;
    if (seen.has(key)) return;
    seen.add(key);
    out.push({ specifier, kind });
  };
  for (const m of text.matchAll(/\brequire\s*\(\s*['"]([^'"]+)['"]\s*\)/g)) push(m[1], 'require');
  for (const m of text.matchAll(/\bimport\s*\(\s*['"]([^'"]+)['"]\s*\)/g)) push(m[1], 'dynamic-import');
  for (const m of text.matchAll(/^\s*import\s+(?:[^'"]*?\sfrom\s+)?['"]([^'"]+)['"]/gm)) push(m[1], 'import');
  for (const m of text.matchAll(/^\s*export\s+[^'"]*?\sfrom\s+['"]([^'"]+)['"]/gm)) push(m[1], 're-export');
  for (const m of text.matchAll(/^\s*from\s+([.\w]+)\s+import\b/gm)) push(m[1], 'python-from');
  for (const m of text.matchAll(/^\s*import\s+([A-Za-z_][\w.]*)/gm)) push(m[1], 'python-import');
  return out;
}

function resolveSpecifier(fromPath, specifier, knownPaths) {
  if (!specifier.startsWith('.')) return null; // external package / builtin
  const dir = normalizePath(fromPath).split('/').slice(0, -1);
  for (const part of specifier.split('/')) {
    if (part === '.' || part === '') continue;
    if (part === '..') dir.pop();
    else dir.push(part);
  }
  const base = dir.join('/');
  const candidates = [
    base, `${base}.js`, `${base}.mjs`, `${base}.cjs`, `${base}.ts`, `${base}.tsx`,
    `${base}.py`, `${base}/index.js`, `${base}/index.ts`, `${base}/__init__.py`,
  ];
  return candidates.find((c) => knownPaths.has(c)) || null;
}

/**
 * Build the index from [{path, content}] (content may be missing).
 * Returns plain JSON-serialisable data: files, symbols, imports,
 * importedBy (reverse edges), externalImports, and callEdges.
 */
function buildIndex(files) {
  const list = (Array.isArray(files) ? files : []).slice(0, MAX_FILES)
    .filter((f) => f && typeof f.path === 'string' && f.path.length > 0);
  const knownPaths = new Set(list.map((f) => normalizePath(f.path)));
  const index = {
    files: [], symbols: [], imports: {}, importedBy: {}, externalImports: {}, callEdges: [],
  };
  const symbolOwners = new Map(); // name -> [paths]

  for (const file of list) {
    const path = normalizePath(file.path);
    const content = asText(file.content);
    index.files.push(path);
    index.imports[path] = [];
    index.importedBy[path] = index.importedBy[path] || [];
    index.externalImports[path] = [];
    for (const sym of extractSymbols(content, path)) {
      index.symbols.push(sym);
      if (!symbolOwners.has(sym.name)) symbolOwners.set(sym.name, []);
      symbolOwners.get(sym.name).push(path);
    }
    for (const imp of extractImports(content)) {
      const resolved = resolveSpecifier(path, imp.specifier, knownPaths);
      if (resolved && resolved !== path) {
        if (!index.imports[path].includes(resolved)) index.imports[path].push(resolved);
      } else if (!resolved) {
        if (!index.externalImports[path].includes(imp.specifier)) {
          index.externalImports[path].push(imp.specifier);
        }
      }
    }
  }
  for (const [path, deps] of Object.entries(index.imports)) {
    for (const dep of deps) {
      index.importedBy[dep] = index.importedBy[dep] || [];
      if (!index.importedBy[dep].includes(path)) index.importedBy[dep].push(path);
    }
  }

  // Call-graph-lite: name-based edges from the enclosing symbol (nearest
  // preceding definition in the same file) to symbols defined elsewhere or
  // later in the same file. Approximate by design; see header.
  for (const file of list) {
    const path = normalizePath(file.path);
    const content = asText(file.content);
    if (!content) continue;
    const localSymbols = index.symbols.filter((s) => s.path === path)
      .sort((a, b) => a.line - b.line);
    const seenEdge = new Set();
    content.split('\n').forEach((line, i) => {
      for (const m of line.matchAll(/(?<![\w$.])([A-Za-z_$][\w$]*)\s*\(/g)) {
        const callee = m[1];
        if (KEYWORDS.has(callee) || !symbolOwners.has(callee)) continue;
        let caller = null;
        for (const sym of localSymbols) {
          if (sym.line <= i + 1) caller = sym.name;
          else break;
        }
        if (caller === callee) continue; // recursion is not an edge here
        for (const targetPath of symbolOwners.get(callee)) {
          const key = `${path}#${caller}->${targetPath}#${callee}`;
          if (seenEdge.has(key)) continue;
          seenEdge.add(key);
          index.callEdges.push({
            fromPath: path, fromSymbol: caller, toPath: targetPath, toSymbol: callee, line: i + 1,
          });
        }
      }
    });
  }
  index.files.sort();
  return index;
}

function searchSymbols(index, query, limit = 50) {
  const q = String(query || '').toLowerCase();
  if (!q || !index || !Array.isArray(index.symbols)) return [];
  return index.symbols
    .filter((s) => s.name.toLowerCase().includes(q))
    .sort((a, b) => (a.name.toLowerCase() === q ? -1 : 0) - (b.name.toLowerCase() === q ? -1 : 0)
      || a.name.localeCompare(b.name))
    .slice(0, Math.max(1, Math.min(500, Number(limit) || 50)));
}

/**
 * Files that (transitively) import any of `changedPaths` — the review /
 * retest blast radius. BFS over reverse import edges.
 */
function blastRadius(index, changedPaths, options = {}) {
  const maxDepth = Math.max(1, Math.min(20, Number(options.maxDepth) || 10));
  const changed = [...new Set((Array.isArray(changedPaths) ? changedPaths : [])
    .map(normalizePath).filter(Boolean))];
  const depthByPath = new Map();
  let frontier = changed;
  for (let depth = 1; depth <= maxDepth && frontier.length > 0; depth += 1) {
    const next = [];
    for (const path of frontier) {
      for (const dependent of (index && index.importedBy && index.importedBy[path]) || []) {
        if (changed.includes(dependent) || depthByPath.has(dependent)) continue;
        depthByPath.set(dependent, depth);
        next.push(dependent);
      }
    }
    frontier = next;
  }
  const affected = [...depthByPath.entries()]
    .map(([path, depth]) => ({ path, depth }))
    .sort((a, b) => a.depth - b.depth || a.path.localeCompare(b.path));
  return {
    changed,
    affected,
    directDependents: affected.filter((a) => a.depth === 1).map((a) => a.path),
    totalAffected: affected.length,
  };
}

module.exports = {
  extractSymbols, extractImports, buildIndex, searchSymbols, blastRadius, normalizePath,
};
