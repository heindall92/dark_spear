#!/usr/bin/env node
/**
 * Interfaz del panel y exportación de informes.
 * Parte estática: sin dependencias. Parte en navegador: necesita Playwright y un
 * Chrome (PW_CHROMIUM=/ruta/al/chrome); si falta, se avisa y se omite.
 */
import { readFileSync, readdirSync, existsSync, statSync, mkdtempSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import http from "node:http";
import vm from "node:vm";

const root = new URL("..", import.meta.url).pathname.replace(/\/$/, "");
const panel = join(root, "panel");
const read = (f) => readFileSync(join(panel, f), "utf8");
const pages = readdirSync(panel).filter((f) => f.endsWith(".html"));
let fail = 0;
function check(cond, msg) {
  if (cond) return console.log("ok  ", msg);
  fail += 1;
  console.error("FAIL", msg);
}

/* ---------- Estático ---------- */
const remote = [];
for (const p of pages) {
  const html = read(p);
  for (const m of html.matchAll(/<(?:script|link|img|source|video)\b[^>]*\b(?:src|href)="(https?:)?\/\/[^"]+"/g)) remote.push(p + ": " + m[0].slice(0, 90));
  for (const m of html.matchAll(/<(?:script|link|img|source)\b[^>]*\b(?:src|href)="(vendor\/[^"?#]+)/g)) {
    if (!existsSync(join(panel, m[1]))) remote.push(p + " no existe " + m[1]);
  }
}
check(!remote.length, "ninguna página carga recursos externos ni inexistentes " + remote.slice(0, 3).join(" | "));

const src = read("vendor/i18n.js");
const dict = {};
{
  const store = new Map();
  const el = { classList: { add() {}, remove() {}, toggle() {}, contains: () => false }, setAttribute() {}, removeAttribute() {}, getAttribute: () => null, lang: "es" };
  const document = { documentElement: el, addEventListener() {}, querySelectorAll: () => [], querySelector: () => null, readyState: "loading", title: "" };
  const ctx = { document, console, location: { pathname: "/index.html" }, localStorage: { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, v), removeItem: (k) => store.delete(k) } };
  ctx.window = ctx;
  ctx.window.addEventListener = () => {};
  // el diccionario es privado: se lee del literal
  const start = src.indexOf("{", src.search(/(?:var|const) (?:DICT|STRINGS|I18N|MESSAGES|dict)\b/));
  let depth = 0, end = start, str = "";
  for (; end < src.length; end++) {
    const c = src[end];
    if (str) { if (c === "\\") end++; else if (c === str) str = ""; continue; }
    if (c === '"' || c === "'" || c === "`") str = c;
    else if (c === "{") depth++;
    else if (c === "}" && --depth === 0) break;
  }
  Object.assign(dict, vm.runInNewContext("(" + src.slice(start, end + 1) + ")"));
}
const es = Object.keys(dict.es || {}), en = Object.keys(dict.en || {});
check(es.length > 900 && es.length === en.length && es.every((k) => k in dict.en), `ES y EN tienen las mismas claves (${es.length}/${en.length})`);
const used = new Set();
for (const p of pages) for (const m of read(p).matchAll(/data-i18n(?:-[a-z]+)?="([^"]+)"/g)) used.add(m[1]);
for (const m of read("vendor/panel-live.js").matchAll(/\bt(?:Key|Metrics)\("([a-zA-Z0-9.]+)"/g)) used.add(m[1]);
const missing = [...used].filter((k) => !(k in dict.es) && !(k + ".one" in dict.es));
check(!missing.length, "no hay claves de texto sin traducir " + missing.slice(0, 6).join(", "));

/* ---------- Navegador ---------- */
const require = createRequire(import.meta.url);
let chromium;
for (const m of ["playwright", "playwright-core", process.env.PW_MODULE]) {
  try { if (m) ({ chromium } = require(m)); } catch { /* siguiente */ }
  if (chromium) break;
}
const exe = [process.env.PW_CHROMIUM, "/usr/bin/google-chrome", "/usr/bin/chromium"].find((p) => p && existsSync(p));
if (!chromium) {
  console.log("skip navegador (falta Playwright)");
  finish();
}

const now = Date.now() / 1000;
const F = (id, title, severity, asset, description, remediation) => ({ id, title, severity, asset, description, remediation, status: "accepted", created_at: now - 3600 });
const FINDINGS = [
  F("F-001", "Tenant endpoint exposes a Cognito User Pool", "critical", "https://api.lab.test/tenant-config", "GET /api/tenants returns userPoolId.", "Protect the endpoint."),
  F("F-002", "SQL injection in the id parameter", "high", "https://shop.lab.test/detail?id=10", "The response changes with a boolean condition.", "Use parameterised queries."),
  F("F-003", "Session cookie without HttpOnly", "medium", "https://shop.lab.test", "Set-Cookie: session=...; Path=/", "Add HttpOnly."),
  F("F-004", "Server header discloses the version", "low", "https://lab.test", "Server: nginx/1.18.0", "server_tokens off."),
  F("F-005", "WAF in front of the host", "info", "https://lab.test", "There is a filter in front of the host.", "Keep the WAF."),
];
const TYPES = { js: "text/javascript", css: "text/css", png: "image/png", html: "text/html; charset=utf-8", woff2: "font/woff2", mp4: "video/mp4", svg: "image/svg+xml" };
const server = http.createServer((q, r) => {
  const p = new URL(q.url, "http://x").pathname.replace(/^\/bridge/, "");
  const json = (o) => { r.writeHead(200, { "content-type": "application/json" }); r.end(JSON.stringify(o)); };
  if (p === "/session") return json({ token: "t" });
  if (p === "/status") return json({ active: false });
  if (p === "/engagements/list") return json({ engagements: [{ id: "eng-1", engagement_dir: "eng-1", name: "Lab", target: "https://lab.test", scope: "web", status: "done", findings_count: FINDINGS.length, active: false, created_at: now - 7200 }] });
  if (p === "/engagements/findings" || p === "/findings/list") return json({ findings: FINDINGS });
  const f = join(panel, p === "/" ? "index.html" : p);
  if (!f.startsWith(panel) || !existsSync(f) || statSync(f).isDirectory()) { r.writeHead(404); return r.end(); }
  r.writeHead(200, { "content-type": TYPES[f.split(".").pop()] || "text/plain" });
  r.end(readFileSync(f));
});
await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
const base = `http://127.0.0.1:${server.address().port}/`;
const browser = await chromium.launch(exe ? { executablePath: exe } : {});
const tmp = mkdtempSync(join(tmpdir(), "ds-ui-"));

async function open(opts = {}) {
  const ctx = await browser.newContext({ viewport: { width: opts.w || 1440, height: opts.h || 900 }, hasTouch: !!opts.touch, acceptDownloads: true, reducedMotion: opts.reduced ? "reduce" : "no-preference" });
  const external = [], errors = [];
  await ctx.route(/^https?:\/\/(?!127\.0\.0\.1)/, (r) => { external.push(r.request().url()); return r.abort(); });
  await ctx.route(/splash\.js/, (r) => r.fulfill({ contentType: "text/javascript", body: "" }));
  await ctx.addInitScript(([t, l]) => {
    window.print = () => { window.__printed = (window.__printed || 0) + 1; };
    if (localStorage.getItem("ds-lang")) return;
    localStorage.setItem("ds-theme", t);
    localStorage.setItem("ds-lang", l);
    sessionStorage.setItem("ds-engine-url", location.origin);
    sessionStorage.setItem("ds-engine-token", "t");
  }, [opts.theme || "light", opts.lang || "es"]);
  const page = await ctx.newPage();
  page.on("pageerror", (e) => errors.push(e.message));
  const go = async (u, wait = 350) => { await page.goto(base + u); await page.waitForTimeout(wait); };
  return { ctx, page, go, external, errors };
}

try {
  // Todas las páginas, móvil y escritorio, los dos temas
  await Promise.all([["móvil claro ES", { w: 390, h: 844, touch: true }], ["escritorio oscuro EN", { theme: "dark", lang: "en" }]].map(async ([name, o]) => {
    const s = await open(o);
    const wide = [], raw = [];
    for (const p of pages) {
      await s.go(p + "?scan=eng-1");
      const r = await s.page.evaluate(() => ({ over: document.documentElement.scrollWidth - innerWidth, main: (document.querySelector("#main-content, main") || document.body).getBoundingClientRect().width, raw: (document.body.innerText.match(/\b(?:nav|comp|exec|preview|settings|verify|common|scan|finding|metrics|maturity)\.[a-z][A-Za-z0-9]+\b(?!\.)/g) || []).slice(0, 3) }));
      if (r.over > 1 || (o.touch && r.main < 340)) wide.push(`${p} (${r.over}, ${Math.round(r.main)})`);
      if (r.raw.length) raw.push(p + ": " + r.raw);
    }
    check(!wide.length, `${name}: ${pages.length} páginas sin desbordar ni estrecharse ${wide.join(" ")}`);
    check(!raw.length, `${name}: ningún texto muestra su clave ${raw.join(" ")}`);
    check(!s.errors.length, `${name}: sin errores de JavaScript ${s.errors.slice(0, 2)}`);
    check(!s.external.length, `${name}: ninguna petición fuera del equipo ${s.external.slice(0, 2)}`);
    await s.ctx.close();
  }));

  // Interacciones
  {
    const s = await open();
    await s.go("index.html", 900);
    await s.page.keyboard.press("Control+k");
    await s.page.keyboard.type("SQL inj");
    await s.page.waitForTimeout(500);
    check((await s.page.locator(".k-pal li").first().innerText()).includes("SQL injection"), "Ctrl K encuentra un hallazgo");
    await s.page.keyboard.press("Enter");
    await s.page.waitForURL(/finding-detail\.html/, { timeout: 4000 }).catch(() => {});
    check(/finding-detail\.html/.test(s.page.url()), "Intro abre la ficha del hallazgo");
    await s.go("index.html", 500);
    await s.page.locator('[popovertarget="k-help"]').click();
    check(await s.page.locator("#k-help").isVisible(), "la ayuda de la página se abre");
    await s.page.keyboard.press("Escape");
    check(!(await s.page.locator("#k-help").isVisible()), "Escape cierra la ayuda");
    await s.go("settings.html", 500);
    check(await s.page.locator("#about").count() === 1, "Ajustes tiene Acerca de");
    await s.page.locator('.k-accents button[aria-label="Carmesí"]').click();
    await s.go("index.html");
    check(await s.page.evaluate(() => document.documentElement.getAttribute("data-accent")) === "crimson", "el acento se recuerda en otra página");
    // Contraste del botón principal y del texto de acento en los dos temas
    const low = [];
    for (const theme of ["light", "dark"]) {
      for (const a of ["blue", "crimson", "cyan", "violet", "emerald", "amber", "graphite"]) {
        await s.page.evaluate(([t, a]) => { localStorage.setItem("ds-theme", t); a === "blue" ? localStorage.removeItem("ds-accent") : localStorage.setItem("ds-accent", a); }, [theme, a]);
        await s.go("index.html", 300);
        const c = await s.page.evaluate(() => {
          const cv = document.createElement("canvas").getContext("2d", { willReadFrequently: true });
          const solid = (v) => /rgba\(.*, 0\)|transparent/.test(v) ? getComputedStyle(document.documentElement).colorScheme.includes("dark") ? "#0f1216" : "#ebeef2" : v;
          const rgb = (v) => { cv.clearRect(0, 0, 1, 1); cv.fillStyle = v; cv.fillRect(0, 0, 1, 1); return [...cv.getImageData(0, 0, 1, 1).data]; };
          const lum = (c) => c.slice(0, 3).map((x) => (x /= 255) <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4).reduce((s, x, i) => s + x * [0.2126, 0.7152, 0.0722][i], 0);
          const ratio = (a, b) => { const [x, y] = [lum(rgb(a)), lum(rgb(b))].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };
          const btn = getComputedStyle(document.querySelector('[data-app-nav] a[href="start-engagement.html"]'));
          const t = document.createElement("p"); t.className = "text-primary"; document.body.append(t);
          return [ratio(btn.color, btn.backgroundColor), ratio(getComputedStyle(t).color, solid(getComputedStyle(document.body).backgroundColor))];
        });
        if (Math.min(...c) < 4.5) low.push(`${theme}/${a} ${c.map((x) => x.toFixed(2))}`);
      }
    }
    check(!low.length, "los 7 acentos llegan a 4,5:1 en claro y oscuro " + low.join(" "));
    await s.ctx.close();
  }
  {
    const s = await open({ w: 390, h: 844, touch: true });
    await s.go("index.html", 600);
    await s.page.locator(".k-menu").click();
    await s.page.waitForTimeout(500);
    const x = await s.page.evaluate(() => document.querySelector("[data-app-nav]").getBoundingClientRect().left);
    check(Math.abs(x) < 2, "el menú móvil entra en pantalla");
    await s.page.keyboard.press("Escape");
    await s.page.waitForTimeout(500);
    check(await s.page.evaluate(() => document.querySelector("[data-app-nav]").getBoundingClientRect().right <= 1 && document.activeElement.classList.contains("k-menu")), "Escape lo cierra y devuelve el foco");
    await s.go("report-preview.html?scan=eng-1", 900);
    await s.page.locator(".rpt-sheet-open").click();
    await s.page.waitForTimeout(500);
    check(await s.page.evaluate(() => { const r = document.querySelector("#preview-config").getBoundingClientRect(); return r.top < innerHeight - 200; }), "las opciones del informe se abren en móvil");
    await s.ctx.close();
  }

  // Exportaciones: en oscuro y en inglés, el caso que fallaba
  await Promise.all([["report-preview.html", "dark", "en"], ["comprehensive-report.html", "dark", "en"], ["comprehensive-report.html", "light", "es"]].map(async ([pageName, theme, lang], n) => {
    const tag = `${pageName} ${theme} ${lang}`;
    const s = await open({ theme, lang });
    // el último lanzado es otro: el informe debe llevar el objetivo del análisis abierto
    await s.go("index.html", 100);
    await s.page.evaluate(() => { const r = JSON.stringify({ target: "https://otro.test" }); sessionStorage.setItem("ds-run", r); localStorage.setItem("ds-run", r); });
    await s.go(pageName + "?scan=eng-1", 1300);
    const run = (k) => s.page.evaluate((k) => {
      const b = document.getElementById("btn-generate-fmt");
      if (!b) return void DarkSpearExport.run(k, { target: "https://lab.test" });
      document.getElementById("fmt").selectedIndex = { html: 0, json: 1, pdf: 2 }[k];
      b.click();
    }, k);
    const down = s.page.waitForEvent("download", { timeout: 8000 });
    await run("html");
    const d = await down;
    const file = join(tmp, n + ".html");
    await d.saveAs(file);
    check(/^dark-spear_lab\.test_\d{4}-\d\d-\d\d\.html$/.test(d.suggestedFilename()), `${tag}: nombre ${d.suggestedFilename()}`);
    const out = readFileSync(file, "utf8");
    check(!/(?:src|href)="(?!#|https?:\/\/(?!127)|data:|mailto:)/.test(out) && !/127\.0\.0\.1|localhost|fonts\.googleapis|cdn\./.test(out.replace(/<pre[\s\S]*?<\/pre>/g, "")), `${tag}: el HTML no depende de nada externo`);
    const c2 = await browser.newContext({ viewport: { width: 390, height: 844 }, offline: true });
    const v = await c2.newPage();
    await v.goto("file://" + file);
    const seen = await v.evaluate(() => ({ imgs: [...document.images].every((i) => i.naturalWidth > 0), over: document.documentElement.scrollWidth - innerWidth, text: document.body.innerText, bg: getComputedStyle(document.querySelector(".pdf-doc")).backgroundColor }));
    check(seen.imgs && seen.over <= 1 && seen.bg === "rgb(255, 255, 255)", `${tag}: se abre sin red, con logo, en blanco y sin desbordar en móvil`);
    check(!/\[(?:Logo cliente|Client logo)\]/.test(seen.text), `${tag}: sin marcadores de relleno`);
    if (lang === "en") {
      const left = seen.text.match(/\b(?:hallazgos?|cierre|según|Medio|Bajo|Alto|crítico|días|semanas|Remediación|medidas)\b/gi) || [];
      check(!left.length, `${tag}: el informe en inglés no mezcla español ${[...new Set(left)]}`);
    }
    await c2.close();
    const j = s.page.waitForEvent("download", { timeout: 8000 });
    await run("json");
    const jf = join(tmp, n + ".json");
    await (await j).saveAs(jf);
    check(JSON.parse(readFileSync(jf, "utf8")).engagement === "https://lab.test", `${tag}: el JSON lleva el objetivo del análisis exportado`);
    await run("pdf");
    await s.page.waitForTimeout(700);
    check(await s.page.evaluate(() => window.__printed) === 1, `${tag}: el PDF abre el diálogo una sola vez`);
    await s.page.emulateMedia({ media: "print" });
    const print = await s.page.evaluate(() => {
      const vis = (e) => e && e.getClientRects().length > 0;
      const paper = document.querySelector(".pdf-doc");
      const lum = (v) => { const m = v.match(/[\d.]+/g).map(Number); return (m[0] + m[1] + m[2]) / 3; };
      const faint = [...paper.querySelectorAll("p,li,td,h1,h2,h3,h4")].filter((e) => vis(e) && !e.closest(".rpt-term") && lum(getComputedStyle(e).color) > 150).length;
      return { faint, dark: [document.documentElement, document.body].map((e) => getComputedStyle(e)).filter((c) => c.backgroundImage !== "none" || !/^rgba\(0, 0, 0, 0\)$|^rgb\(255, 255, 255\)$/.test(c.backgroundColor)).map((c) => c.backgroundColor + " " + c.backgroundImage.slice(0, 40)), chrome: [...document.querySelectorAll("[data-app-nav],[data-app-header],#preview-actionbar,#preview-config,#comp-toc,.rpt-missing")].filter(vis).length, sec8: vis([...paper.querySelectorAll("h2,h3")].find((h) => /^08\b/.test(h.innerText))) };
    });
    check(print.faint === 0 && !print.dark.length, `${tag}: PDF con texto oscuro sobre blanco (${print.faint} claros, fondo ${print.dark})`);
    check(print.chrome === 0, `${tag}: el PDF no incluye menús ni botones`);
    check(print.sec8, `${tag}: el PDF conserva el título de la sección 08`);
    check(!s.errors.length, `${tag}: sin errores ${s.errors.slice(0, 2)}`);
    await s.ctx.close();
  }));
} finally {
  await browser.close();
  server.close();
  rmSync(tmp, { recursive: true, force: true });
}
finish();

function finish() {
  if (fail) console.error(`\n${fail} fallos`);
  else console.log("\npanel-ui: todo correcto");
  process.exit(fail ? 1 : 0);
}
