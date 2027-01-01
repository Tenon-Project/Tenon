#!/usr/bin/env node
/**
 * 宿主固定工具链插件前端预编译器（Vite 8 / Rolldown + @vitejs/plugin-vue）。
 *
 * 安全约束：
 * - 绝不执行插件目录内的任何 package.json / scripts / vite.config / 第三方脚本。
 * - 仅允许导入宿主白名单依赖与插件 frontend/ 目录内的相对模块。
 * - 先输出到独立暂存目录，完成完整性与哈希清单生成后原子替换目标 dist 目录。
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const REPO_ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const WEB_NODE_MODULES = process.env.TENON_PLUGIN_COMPILER_ROOT ||
  path.join(REPO_ROOT, "web_develop", "node_modules");

const { build: viteBuild } = await import(
  pathToFileURL(path.join(WEB_NODE_MODULES, "vite", "dist", "node", "index.js")).href
);
const vuePluginModule = await import(
  pathToFileURL(path.join(WEB_NODE_MODULES, "@vitejs", "plugin-vue", "dist", "index.mjs")).href
);
const vuePlugin = vuePluginModule.default || vuePluginModule;

const HOST_ALLOWED_EXTERNALS = new Set([
  "vue",
  "axios",
  "@tenon/plugin-sdk",
  "@tenon/plugin-ui",
  "pluginSDK",
  "vuetify",
  "vuetify/components",
  "@vuetify-components",
  "vue-i18n",
  "vue-router",
  "pinia",
  "viewerjs",
  "moment",
  "echarts",
  "crypto-js",
  "file-saver",
  "jszip",
  "@/shared/two-factor/TwoFactorVerifier.vue",
  "@/shared/two-factor/model",
  "@/shared/api/two_factor",
]);

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (!token.startsWith("--")) continue;
    const key = token.slice(2);
    const next = argv[i + 1];
    if (!next || next.startsWith("--")) {
      args[key] = true;
    } else {
      args[key] = next;
      i += 1;
    }
  }
  return args;
}

function sha256Buffer(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function shortHash(buf) {
  return sha256Buffer(buf).slice(0, 10);
}

function toPosix(p) {
  return p.split(path.sep).join("/");
}

function normalizeEntryRel(rel) {
  return String(rel || "")
    .replace(/\\/g, "/")
    .replace(/^\.?\//, "")
    .replace(/^frontend\//, "")
    .trim();
}

function assertInside(rootDir, targetPath, label) {
  const resolvedRoot = fs.realpathSync(rootDir);
  const resolvedTarget = fs.realpathSync(targetPath);
  const rel = path.relative(resolvedRoot, resolvedTarget);
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new Error(`${label} 越过插件前端根目录: ${targetPath}`);
  }
  return resolvedTarget;
}

function collectFilesRecursive(dir, baseDir = dir) {
  const results = [];
  if (!fs.existsSync(dir)) return results;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isSymbolicLink()) continue;
    if (entry.isDirectory()) {
      results.push(...collectFilesRecursive(full, baseDir));
    } else if (entry.isFile()) {
      results.push(toPosix(path.relative(baseDir, full)));
    }
  }
  results.sort();
  return results;
}

function createEntryKey(relPath) {
  return relPath
    .replace(/\.[^.]+$/, "")
    .replace(/[^A-Za-z0-9_/-]/g, "_")
    .replace(/\//g, "__");
}

/**
 * 解析插件内相对/@/~ 路径与严格白名单外部模块，拒绝一切越界或未授权第三方依赖。
 */
function createPluginBoundaryResolver(frontendRoot) {
  const realFrontendRoot = fs.realpathSync(frontendRoot);
  const extensions = ["", ".ts", ".tsx", ".vue", ".mjs", ".js", ".jsx", ".json", ".css"];

  function tryResolveLocal(baseAbs) {
    for (const ext of extensions) {
      const candidate = baseAbs + ext;
      if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
        return assertInside(realFrontendRoot, candidate, "模块引用");
      }
    }
    for (const idx of ["index.ts", "index.js", "index.vue"]) {
      const candidate = path.join(baseAbs, idx);
      if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
        return assertInside(realFrontendRoot, candidate, "模块索引引用");
      }
    }
    return null;
  }

  return {
    name: "tenon-plugin-boundary-resolver",
    enforce: "pre",
    resolveId(source, importer) {
      if (!source || source.startsWith("\0")) return null;
      if (HOST_ALLOWED_EXTERNALS.has(source)) {
        return { id: source, external: true };
      }
      if (source.startsWith("@/") || source.startsWith("~/")) {
        const sub = source.slice(2);
        const resolved = tryResolveLocal(path.resolve(realFrontendRoot, sub));
        if (resolved) return resolved;
        throw new Error(`找不到插件内部模块: ${source} (from ${importer || "entry"})`);
      }
      if (source.startsWith(".") || path.isAbsolute(source)) {
        // 绝对路径仅允许 Vite/Vue 内部已解析且位于 frontendRoot 内的路径
        const target = path.isAbsolute(source)
          ? source
          : path.resolve(importer ? path.dirname(importer.split("?")[0]) : realFrontendRoot, source);
        const resolved = tryResolveLocal(target);
        if (resolved) return resolved;
        return null;
      }
      // 拒绝任何非白名单裸包导入（同时不从插件或宿主 node_modules 意外打包未授权依赖）
      throw new Error(
        `插件前端导入了不在宿主白名单内的外部依赖 "${source}" (from ${importer || "entry"})`
      );
    },
  };
}

/**
 * 将预编译后的动态 import("./chunk-xxx.js") 改写为宿主受控异步加载器调用
 * __tenonLoadChunk("./chunk-xxx.js")，避免浏览器走原生无认证 <script> 拉取。
 */
function createDynamicImportRewritePlugin() {
  const dynamicImportRe = /\bimport\s*\(\s*(['"`])(\.[^'"`]+?)\1\s*\)/g;
  return {
    name: "tenon-rewrite-dynamic-import",
    renderChunk(code) {
      code = code.replace(
        /Promise\.resolve\(\)\.then\(\s*\(\)\s*=>\s*require\((["'])(\.[^'"]+)\1\)\s*\)/g,
        (_, quote, spec) => `__tenonLoadChunk(${quote}${spec}${quote})`,
      );
      const rewritten = code.replace(dynamicImportRe, (_match, quote, spec) => {
        return `__tenonLoadChunk(${quote}${spec}${quote})`;
      });
      return { code: rewritten, map: null };
    },
  };
}

async function buildSinglePlugin({ pluginId, pluginDir, outDir, spec }) {
  const started = Date.now();
  const realPluginDir = fs.realpathSync(pluginDir);
  const frontendDir = path.join(realPluginDir, "frontend");
  if (!fs.existsSync(frontendDir) || !fs.statSync(frontendDir).isDirectory()) {
    throw new Error(`插件 ${pluginId} 不存在 frontend/ 目录`);
  }

  const rawEntries = Array.isArray(spec.entries) ? spec.entries : [];
  const entries = [...new Set(rawEntries.map(normalizeEntryRel).filter(Boolean))];
  if (entries.length === 0) {
    throw new Error(`插件 ${pluginId} 未发现任何前端入口`);
  }

  const entryKeyToRel = new Map();
  const rollupInput = {};
  for (const rel of entries) {
    const abs = path.resolve(frontendDir, rel);
    if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) {
      throw new Error(`插件 ${pluginId} 声明的前端入口不存在: ${rel}`);
    }
    const safeAbs = assertInside(frontendDir, abs, `入口 ${rel}`);
    let key = createEntryKey(rel);
    while (Object.prototype.hasOwnProperty.call(rollupInput, key)) {
      key += "_dup";
    }
    rollupInput[key] = safeAbs;
    entryKeyToRel.set(key, rel);
  }

  const finalOutDir = path.resolve(outDir || path.join(frontendDir, "dist"));
  const stagingOutDir = `${finalOutDir}.__staging_${process.pid}_${Date.now()}`;
  fs.rmSync(stagingOutDir, { recursive: true, force: true });
  fs.mkdirSync(stagingOutDir, { recursive: true });

  try {
    const buildOutput = await viteBuild({
      configFile: false,
      envFile: false,
      publicDir: false,
      css: { postcss: { plugins: [] } },
      root: frontendDir,
      base: "./",
      logLevel: "silent",
      plugins: [
        createPluginBoundaryResolver(frontendDir),
        vuePlugin({
          isProduction: true,
        }),
        createDynamicImportRewritePlugin(),
      ],
      resolve: {
        extensions: [".ts", ".tsx", ".vue", ".mjs", ".js", ".jsx", ".json"],
      },
      define: {
        "process.env.NODE_ENV": JSON.stringify("production"),
      },
      build: {
        outDir: stagingOutDir,
        emptyOutDir: true,
        sourcemap: false,
        minify: true,
        cssCodeSplit: true,
        assetsInlineLimit: 4096,
        reportCompressedSize: false,
        rollupOptions: {
          input: rollupInput,
          preserveEntrySignatures: "exports-only",
          external: (id) => HOST_ALLOWED_EXTERNALS.has(id),
          output: {
            format: "cjs",
            exports: "named",
            entryFileNames: "assets/[name].[hash].js",
            chunkFileNames: "assets/chunk-[name].[hash].js",
            assetFileNames: "assets/[name].[hash][extname]",
          },
        },
      },
    });

    const outputs = Array.isArray(buildOutput) ? buildOutput : [buildOutput];
    const chunksByFile = new Map();
    const cssByChunk = new Map();
    const entryMeta = {};

    for (const bundle of outputs) {
      if (!bundle || !Array.isArray(bundle.output)) continue;
      for (const item of bundle.output) {
        if (item.type === "chunk") {
          const fileName = toPosix(item.fileName);
          const importedCss = item.viteMetadata?.importedCss
            ? [...item.viteMetadata.importedCss].map(toPosix).sort()
            : [];
          cssByChunk.set(fileName, importedCss);
          chunksByFile.set(fileName, item);
        }
      }
    }

    // 收集每个 chunk 递归静态依赖的 chunk、css 与宿主外部模块
    function collectTransitive(
      chunkFile,
      visitedChunks = new Set(),
      collectedCss = new Set(),
      collectedExternals = new Set(),
    ) {
      const chunk = chunksByFile.get(chunkFile);
      if (!chunk) return { imports: [], css: [], externals: [] };
      for (const cssFile of cssByChunk.get(chunkFile) || []) {
        collectedCss.add(cssFile);
      }
      for (const imp of chunk.imports || []) {
        if (HOST_ALLOWED_EXTERNALS.has(imp)) {
          collectedExternals.add(imp);
          continue;
        }
        const norm = toPosix(imp);
        if (!chunksByFile.has(norm) || visitedChunks.has(norm)) continue;
        visitedChunks.add(norm);
        collectTransitive(norm, visitedChunks, collectedCss, collectedExternals);
      }
      return {
        imports: [...visitedChunks].sort(),
        css: [...collectedCss].sort(),
        externals: [...collectedExternals].sort(),
      };
    }

    const manifestChunks = {};
    for (const [fileName, chunk] of chunksByFile.entries()) {
      const abs = path.join(stagingOutDir, fileName);
      const buf = fs.readFileSync(abs);
      manifestChunks[fileName] = {
        imports: collectTransitive(fileName).imports,
        dynamic_imports: (chunk.dynamicImports || []).map(toPosix).filter((f) => chunksByFile.has(f)).sort(),
        css: collectTransitive(fileName).css,
        sha256: sha256Buffer(buf),
        size: buf.length,
      };
      if (chunk.isEntry && entryKeyToRel.has(chunk.name)) {
        const relEntry = entryKeyToRel.get(chunk.name);
        const transitive = collectTransitive(fileName);
        entryMeta[relEntry] = {
          js: fileName,
          imports: transitive.imports,
          dynamic_imports: (chunk.dynamicImports || []).map(toPosix).filter((f) => chunksByFile.has(f)).sort(),
          css: transitive.css,
          externals: transitive.externals,
        };
      }
    }

    for (const rel of entries) {
      if (!entryMeta[rel]) {
        throw new Error(`插件 ${pluginId} 构建结果缺失入口映射: ${rel}`);
      }
    }

    // 复制额外声明的 styles 文件（带内容指纹）
    const stylesMap = {};
    const extraStyles = [...new Set((spec.styles || []).map(normalizeEntryRel).filter(Boolean))];
    for (const relStyle of extraStyles) {
      const srcAbs = assertInside(frontendDir, path.resolve(frontendDir, relStyle), `样式 ${relStyle}`);
      const buf = fs.readFileSync(srcAbs);
      const ext = path.extname(relStyle) || ".css";
      const stem = path.basename(relStyle, ext).replace(/[^A-Za-z0-9_-]/g, "_");
      const targetRel = `assets/style-${stem}.${shortHash(buf)}${ext}`;
      const targetAbs = path.join(stagingOutDir, targetRel);
      fs.mkdirSync(path.dirname(targetAbs), { recursive: true });
      fs.writeFileSync(targetAbs, buf);
      stylesMap[relStyle] = targetRel;
    }

    // 复制 i18n/*.json（带内容指纹）
    const i18nMap = {};
    const i18nDir = path.join(frontendDir, "i18n");
    if (fs.existsSync(i18nDir) && fs.statSync(i18nDir).isDirectory()) {
      for (const name of fs.readdirSync(i18nDir).sort()) {
        if (!name.endsWith(".json")) continue;
        const srcAbs = assertInside(frontendDir, path.join(i18nDir, name), `i18n ${name}`);
        const buf = fs.readFileSync(srcAbs);
        // 校验 JSON 合法性
        JSON.parse(buf.toString("utf-8"));
        const locale = name.slice(0, -".json".length);
        const targetRel = `i18n/${locale}.${shortHash(buf)}.json`;
        const targetAbs = path.join(stagingOutDir, targetRel);
        fs.mkdirSync(path.dirname(targetAbs), { recursive: true });
        fs.writeFileSync(targetAbs, buf);
        i18nMap[locale] = {
          file: targetRel,
          sha256: sha256Buffer(buf),
          size: buf.length,
        };
      }
    }

    // 复制 wasm 等运行时静态二进制资产（带内容指纹）
    const assetsMap = {};
    const wasmDir = path.join(frontendDir, "wasm");
    if (fs.existsSync(wasmDir) && fs.statSync(wasmDir).isDirectory()) {
      for (const relWasm of collectFilesRecursive(wasmDir)) {
        if (!relWasm.endsWith(".wasm")) continue;
        const srcAbs = assertInside(frontendDir, path.join(wasmDir, relWasm), `wasm ${relWasm}`);
        const buf = fs.readFileSync(srcAbs);
        const stem = path.basename(relWasm, ".wasm").replace(/[^A-Za-z0-9_-]/g, "_");
        const targetRel = `assets/${stem}.${shortHash(buf)}.wasm`;
        const targetAbs = path.join(stagingOutDir, targetRel);
        fs.mkdirSync(path.dirname(targetAbs), { recursive: true });
        fs.writeFileSync(targetAbs, buf);
        assetsMap[`wasm/${relWasm}`] = {
          file: targetRel,
          sha256: sha256Buffer(buf),
          size: buf.length,
        };
      }
    }

    // 汇总全部产出文件的完整性索引与确定性 build_hash
    const allFiles = collectFilesRecursive(stagingOutDir);
    const filesIndex = {};
    const hashInput = [];
    for (const relFile of allFiles) {
      if (relFile === "frontend-manifest.json") continue;
      const buf = fs.readFileSync(path.join(stagingOutDir, relFile));
      const digest = sha256Buffer(buf);
      filesIndex[relFile] = { sha256: digest, size: buf.length };
      hashInput.push(`${relFile}:${digest}`);
    }
    const buildHash = sha256Buffer(Buffer.from(hashInput.join("\n"), "utf-8"));

    const manifest = {
      schema_version: 1,
      format: "tenon-cjs-v1",
      plugin_id: pluginId,
      build_hash: buildHash,
      built_at: new Date().toISOString(),
      entries: entryMeta,
      chunks: manifestChunks,
      styles: stylesMap,
      i18n: i18nMap,
      assets: assetsMap,
      files: filesIndex,
    };

    fs.writeFileSync(
      path.join(stagingOutDir, "frontend-manifest.json"),
      JSON.stringify(manifest, null, 2) + "\n",
      "utf-8"
    );

    // 原子替换目标输出目录
    const backupDir = `${finalOutDir}.__old_${process.pid}_${Date.now()}`;
    fs.mkdirSync(path.dirname(finalOutDir), { recursive: true });
    let hadExisting = false;
    if (fs.existsSync(finalOutDir)) {
      hadExisting = true;
      fs.renameSync(finalOutDir, backupDir);
    }
    try {
      fs.renameSync(stagingOutDir, finalOutDir);
    } catch (swapErr) {
      if (hadExisting && fs.existsSync(backupDir)) {
        fs.renameSync(backupDir, finalOutDir);
      }
      throw swapErr;
    }
    if (hadExisting && fs.existsSync(backupDir)) {
      fs.rmSync(backupDir, { recursive: true, force: true });
    }

    return {
      ok: true,
      plugin_id: pluginId,
      build_hash: buildHash,
      entries_count: Object.keys(entryMeta).length,
      chunks_count: Object.keys(manifestChunks).length,
      files_count: Object.keys(filesIndex).length,
      duration_ms: Date.now() - started,
      out_dir: finalOutDir,
    };
  } catch (err) {
    fs.rmSync(stagingOutDir, { recursive: true, force: true });
    throw err;
  }
}

const args = parseArgs(process.argv.slice(2));
if (!args["plugin-id"] || !args["plugin-dir"] || !args["spec-json"]) {
  console.error(
    "Usage: build_plugin_frontend.mjs --plugin-id <id> --plugin-dir <dir> --spec-json <path> [--out-dir <dir>]"
  );
  process.exit(2);
}

try {
  const spec = JSON.parse(fs.readFileSync(args["spec-json"], "utf-8"));
  const result = await buildSinglePlugin({
    pluginId: String(args["plugin-id"]),
    pluginDir: String(args["plugin-dir"]),
    outDir: args["out-dir"] ? String(args["out-dir"]) : undefined,
    spec,
  });
  process.stdout.write(JSON.stringify(result) + "\n");
} catch (error) {
  const message = error instanceof Error ? error.message : String(error);
  process.stderr.write(JSON.stringify({ ok: false, error: message }) + "\n");
  process.exit(1);
}
