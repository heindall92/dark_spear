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
import { spawnSync } from "node:child_process";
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

{
  const dead = [];
  const files = [...pages, ...readdirSync(join(panel, "vendor")).filter((f) => f.endsWith(".js") && !f.startsWith("engine")).map((f) => "vendor/" + f)];
  for (const f of files) for (const m of read(f).matchAll(/(?:href=|go\(|action=|location(?:\.href)? = )\\?["']([a-z-]+\.html)\b/g)) if (!existsSync(join(panel, m[1]))) dead.push(f + " → " + m[1]);
  check(!dead.length, "ningún enlace lleva a una página que no existe " + [...new Set(dead)].slice(0, 5).join(", "));
}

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
const missing = [...used].filter((k) => !k.endsWith(".") && !(k in dict.es) && !(k + ".one" in dict.es));
check(!missing.length, "no hay claves de texto sin traducir " + missing.slice(0, 6).join(", "));

{
  const shell = spawnSync("python3", [join(root, "scripts/sync-shell.py"), "--check"], { encoding: "utf8" });
  if (shell.error) console.log("skip menú único (falta python3)");
  else check(shell.status === 0, "todas las páginas llevan el mismo menú " + shell.stdout.trim());
}

{
  const ctx = vm.createContext({});
  vm.runInContext(read("vendor/compare.js"), ctx);
  const f = (title, asset, severity = "high", status = "accepted", extra = {}) => ({ title, asset, severity, status, ...extra });
  const run = (a, b) => { const d = ctx.DarkSpearCompare.diff(a, b); return `${d.fresh.length} nuevos, ${d.same.length} siguen, ${d.gone.length} fuera, ${d.dismissed} descartados`; };
  const eq = (got, want, msg) => check(got === want, `comparar: ${msg} (${got})`);
  eq(run([f("SQLi", "https://a.test/x/")], [f("sqli ", "http://a.test/x")]), "0 nuevos, 1 siguen, 0 fuera, 0 descartados", "mismo fallo aunque cambien mayúsculas, http/https o la barra final");
  eq(run([f("nginx 1.18.0 desactualizado", "a.test")], [f("nginx 1.20.1 desactualizado", "a.test")]), "0 nuevos, 1 siguen, 0 fuera, 0 descartados", "otra versión del mismo servicio no es un fallo nuevo");
  eq(run([f("Puerto 80 abierto", "a.test")], [f("Puerto 445 abierto", "a.test")]), "1 nuevos, 0 siguen, 1 fuera, 0 descartados", "otro puerto sí es otro hallazgo");
  eq(run([f("Relay contra 10.0.0.1", "lab")], [f("Relay contra 10.0.0.2", "lab")]), "1 nuevos, 0 siguen, 1 fuera, 0 descartados", "una IP en el título no se confunde con una versión");
  eq(run([f("XSS", "10.0.0.1")], [f("XSS", "10.0.0.2")]), "1 nuevos, 0 siguen, 1 fuera, 0 descartados", "el mismo fallo en otra IP es otro hallazgo");
  eq(run([f("XSS", "a", "high", "accepted", { fingerprint: "k1" })], [f("Cross-site scripting", "a", "high", "accepted", { fingerprint: "K1" })]), "0 nuevos, 1 siguen, 0 fuera, 0 descartados", "la huella manda sobre el título");
  eq(run([f("XSS", "a"), f("XSS", "a")], [f("XSS", "a")]), "0 nuevos, 1 siguen, 1 fuera, 0 descartados", "cada hallazgo se empareja una sola vez");
  eq(run([f("XSS", "a")], [f("XSS", "a", "high", "rejected")]), "0 nuevos, 0 siguen, 0 fuera, 1 descartados", "un falso positivo no cuenta como arreglado");
  eq(run([f("XSS", "a", "high", "rejected")], []), "0 nuevos, 0 siguen, 0 fuera, 0 descartados", "lo que ya estaba descartado no aparece como arreglado");
  eq(run([f("XSS", "a")], [f("XSS", "a", "high", "remediated")]), "0 nuevos, 0 siguen, 1 fuera, 0 descartados", "lo marcado como remediado sale de abiertos");
  const back = ctx.DarkSpearCompare.diff([f("XSS", "a", "high", "closed")], [f("XSS", "a")]);
  check(back.fresh.length === 1 && back.fresh[0].back, "comparar: un fallo cerrado que reaparece se marca como «ha vuelto»");
  check(ctx.DarkSpearCompare.diff([f("XSS", "a", "medium")], [f("XSS", "a", "high")]).same[0].was === "medium", "comparar: recuerda la severidad anterior");
}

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
FINDINGS[2].created_at = now - 20 * 86400;
// tres escaneos del mismo objetivo: uno viejo, el que lo sigue y otro cortado a medias
const RUNS = [["r-old", 9, "done", 5], ["r-new", 2, "done", 4], ["r-cut", 1, "stopped", 1]].map(([id, d, status, n]) => ({ id, engagement_dir: id, name: "Lab", target: "https://lab.test", scope: "web", status, findings_count: n, active: false, started_at: now - d * 86400 }));
const RUN_FINDINGS = {
  "r-old": FINDINGS,
  "r-new": [FINDINGS[1], { ...FINDINGS[2], severity: "high" }, FINDINGS[4], F("F-009", "Open directory listing", "medium", "https://lab.test/files", "Index of /files", "Turn it off.")],
  "r-cut": [FINDINGS[4]],
};
const TYPES = { js: "text/javascript", css: "text/css", png: "image/png", html: "text/html; charset=utf-8", woff2: "font/woff2", mp4: "video/mp4", svg: "image/svg+xml" };
let scenario = "";
let site = ""; // copia pública de la demo, servida en /dark_spear/ como en GitHub Pages
const server = http.createServer((q, r) => {
  const p = new URL(q.url, "http://x").pathname.replace(/^\/bridge/, "");
  const json = (o) => { r.writeHead(200, { "content-type": "application/json" }); r.end(JSON.stringify(o)); };
  if (p === "/session") return json({ token: "t" });
  if (p === "/status") return json(scenario === "live" ? { active: true, engagement_dir: "eng-1", name: "Lab", target: "https://lab.test", scope: "web", phase: 2, max_phase: 4, step_count: 7, progress_pct: 38, elapsed_seconds: 60, started_at: now - 60, current_activity: "nmap" } : { active: false });
  if (scenario === "empty" && p === "/engagements/list") return json({ engagements: [] });
  if (scenario === "empty" && (p === "/engagements/findings" || p === "/findings/list")) return json({ findings: [] });
  if (scenario === "runs" && p === "/engagements/list") return json({ engagements: RUNS });
  if (scenario === "runs" && p === "/engagements/findings") {
    let body = "";
    q.on("data", (d) => { body += d; });
    return q.on("end", () => json({ findings: RUN_FINDINGS[JSON.parse(body).engagement_dir] || [] }));
  }
  if (p === "/engagements/list") return json({ engagements: [{ id: "eng-1", engagement_dir: "eng-1", name: "Lab", target: "https://lab.test", scope: "web", status: "done", findings_count: FINDINGS.length, active: false, created_at: now - 7200 }] });
  if (p === "/engagements/findings" || p === "/findings/list") return json({ findings: scenario === "late" ? FINDINGS.map((f) => ({ ...f, created_at: now - 40 * 86400 })) : FINDINGS });
  const open = p.startsWith("/dark_spear/"), dir = open ? site : panel, rel = open ? p.slice("/dark_spear".length) : p;
  const f = join(dir, rel === "/" ? "index.html" : rel);
  if (!f.startsWith(dir) || !existsSync(f) || statSync(f).isDirectory()) { r.writeHead(404); return r.end(); }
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
          const btn = getComputedStyle(document.querySelector('.ds-new'));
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
    const bar = await s.page.evaluate(() => {
      const r = document.querySelector(".ds-tabs").getBoundingClientRect();
      const small = [...document.querySelectorAll(".ds-tabs > *, .ds-top a, .ds-top button")].filter((e) => e.offsetWidth && (e.offsetHeight < 34 || e.offsetWidth < 34)).length;
      return { n: document.querySelectorAll(".ds-tabs > *").length, gap: innerHeight - r.bottom, side: getComputedStyle(document.querySelector(".ds-side")).display, small, cur: document.querySelector(".ds-tabs [aria-current]").innerText.trim() };
    });
    check(bar.n === 5 && bar.gap >= 0 && bar.gap < 24 && bar.side === "none" && !bar.small && bar.cur === "Inicio", "móvil: cinco pestañas abajo, sin barra lateral " + JSON.stringify(bar));
    await s.page.locator("[data-more-open]").tap();
    await s.page.waitForTimeout(500);
    const reach = await s.page.evaluate(() => {
      const base = (a) => a.getAttribute("href").split("#")[0];
      const have = new Set([...document.querySelectorAll(".ds-tabs a, .ds-more a")].map(base));
      return { open: document.querySelector(".ds-more").open, lost: [...document.querySelectorAll(".ds-side a, .ds-top a")].map(base).filter((h) => !have.has(h) && !document.querySelector(`.ds-top a[href="${h}"]`)?.offsetWidth) };
    });
    check(reach.open && !reach.lost.length, "«Más» da acceso a todo lo que no está en las pestañas " + reach.lost);
    await s.page.locator(".ds-more .ds-theme").tap();
    check(await s.page.evaluate(() => document.documentElement.classList.contains("dark")), "el tema se cambia desde «Más»");
    await s.page.keyboard.press("Escape");
    await s.page.waitForTimeout(400);
    check(await s.page.evaluate(() => !document.querySelector(".ds-more").open && document.activeElement.hasAttribute("data-more-open")), "Escape cierra «Más» y devuelve el foco");
    const covered = [];
    for (const u of ["index.html", "vulnerabilities.html?scan=eng-1", "active-scans.html", "start-engagement.html", "settings.html", "comprehensive-report.html?scan=eng-1", "report-preview.html?scan=eng-1"]) {
      await s.go(u, 700);
      const under = await s.page.evaluate(() => {
        const tabs = document.querySelector(".ds-tabs").getBoundingClientRect().top;
        [document.querySelector("main"), ...document.querySelectorAll("main section")].forEach((e) => { e.scrollTop = 1e6; });
        const all = [...document.querySelectorAll("main a, main button, main input, #preview-actionbar button, #report-footer button")].filter((e) => e.checkVisibility() && e.offsetWidth > 1 && e.getBoundingClientRect().bottom > 0);
        return all.filter((e) => e.getBoundingClientRect().bottom > tabs + 1).map((e) => (e.id || e.innerText || e.href).slice(0, 24));
      });
      if (under.length) covered.push(u + ": " + under.slice(0, 3));
    }
    check(!covered.length, "al final de cada página nada queda tapado por las pestañas " + covered.join(" | "));
    await s.go("report-preview.html?scan=eng-1", 900);
    await s.page.locator(".rpt-sheet-open").click();
    await s.page.waitForTimeout(500);
    check(await s.page.evaluate(() => { const r = document.querySelector("#preview-config").getBoundingClientRect(); return r.top < innerHeight - 200; }), "las opciones del informe se abren en móvil");
    await s.ctx.close();
  }

  {
    const s = await open();
    await s.go("index.html", 900);
    const d = await s.page.evaluate(() => ({ title: document.querySelector("#dash-title").innerText, sev: [...document.querySelectorAll("#dash-sev li b")].map((b) => b.innerText).join(), first: document.querySelector("#dash-todo .fc").getAttribute("data-sev"), cta: [...document.querySelectorAll(".ds-side a[href='start-engagement.html']")].length, bars: document.querySelectorAll(".ds-bars i").length }));
    check(d.title === "2 hallazgos no pueden esperar" && d.sev === "1,1,1,1,1" && d.first === "critical", "inicio: titular, reparto y orden salen de los hallazgos " + JSON.stringify(d));
    check(d.cta === 0 && await s.page.locator(".ds-top .ds-new").isVisible(), "«Nuevo escaneo» está en la cabecera y no en la barra lateral");
    await s.page.locator('#dash-period [data-days="7"]').click();
    const week = await s.page.locator(".ds-bars > span").count();
    const drop = await s.page.locator(".ds-bars i").count();
    await s.page.locator('#dash-period [data-days="90"]').click();
    check(week === 7 && drop < d.bars && await s.page.locator(".ds-bars > span").count() === 13, "el filtro de periodo cambia el gráfico");
    await s.page.locator("[data-sidebar-toggle]").click();
    await s.page.waitForTimeout(450);
    check(await s.page.evaluate(() => document.querySelector(".ds-side").offsetWidth) === 68, "la barra lateral se pliega");
    await s.page.locator(".ds-side a").nth(3).focus();
    await s.page.waitForTimeout(450);
    check(await s.page.evaluate(() => document.querySelector(".ds-side").offsetWidth) === 256, "plegada, se abre al llegar con el teclado");
    await s.go("vulnerabilities.html?scan=eng-1", 700);
    check(await s.page.locator("#vulns-rows .fc").count() === 5, "vulnerabilidades: una tarjeta por hallazgo");
    await s.page.locator('.vuln-tab[data-sev="high"]').click();
    check(await s.page.locator("#vulns-rows .fc").count() === 1, "el filtro por severidad deja solo las suyas");
    await s.page.locator('.vuln-tab[data-sev="all"]').click();
    await s.page.fill("#vulns-table-search", "nginx");
    check(await s.page.locator("#vulns-rows .fc").count() === 1, "el buscador de hallazgos filtra");
    await s.go("start-engagement.html", 700);
    await s.page.fill("#target", "https://shop.lab.test");
    await s.page.fill("#scope", "*.lab.test");
    await s.page.locator("#use-ad").click();
    check(await s.page.evaluate(() => ["target", "scope", "access"].map((k) => document.getElementById("sum-" + k).innerText).join()) === "https://shop.lab.test,*.lab.test,Active Directory", "nuevo escaneo: el resumen sigue al formulario");
    check(await s.page.locator("#ad-domain").isVisible(), "al activar Active Directory aparecen sus campos");
    scenario = "live";
    await s.go("index.html", 900);
    check((await s.page.locator("#dash-title").innerText()) === "Auditando Lab" && await s.page.locator("#dash-steps li").count() === 4, "con un escaneo en marcha, el inicio lo cuenta");
    await s.go("engagement.html", 1600);
    check(await s.page.evaluate(() => !document.querySelector("#engine-live").hidden && document.querySelector("main").scrollTop === 0), "la sesión en vivo se abre desde arriba");
    scenario = "empty";
    await s.page.evaluate(() => { sessionStorage.clear(); sessionStorage.setItem("ds-engine-url", location.origin); sessionStorage.setItem("ds-engine-token", "t"); });
    await s.go("index.html", 900);
    check((await s.page.locator("#dash-title").innerText()) === "Todavía no has auditado nada" && !(await s.page.locator("#dash-body").isVisible()), "sin datos, el inicio invita a lanzar el primero");
    scenario = "";
    check(!s.errors.length, "sin errores de JavaScript en inicio, hallazgos y escaneo " + s.errors.slice(0, 2));
    await s.ctx.close();
  }

  {
    const s = await open();
    await s.go("remediation-plan.html?scan=eng-1", 900);
    const sum = () => s.page.evaluate(() => [...document.querySelectorAll("[data-sum] dd b")].map((b) => b.innerText).join());
    check(await s.page.locator(".fx-task").count() === 4 && (await sum()).startsWith("4,0,"), "plan: una tarea por hallazgo abierto y los informativos fuera " + await sum());
    const first = s.page.locator(".fx-task").first();
    check(await first.getAttribute("data-sev") === "critical" && await first.evaluate((e) => e.open), "plan: lo que vence antes va primero y abierto");
    const marks = await s.page.locator("[data-day]").count();
    for (const box of await first.locator("input").all()) await box.check();
    check((await sum()).startsWith("3,0,") && await first.locator("[data-ready]").isVisible(), "plan: con todos los pasos hechos la tarea pasa a lista para comprobar");
    check(await s.page.locator("[data-day]").count() === marks - 1 || marks === 0, "calendario: el plazo de una tarea lista se quita");
    await s.go("finding-detail.html?id=F-001&scan=eng-1", 900);
    check(await s.page.locator("#fx-plan input:not(:checked)").count() === 0, "ficha: los pasos marcados en el plan salen marcados");
    await s.page.locator("#fx-plan input").first().uncheck();
    check(await s.page.locator("#fx-plan [data-ready]").isHidden(), "ficha: al desmarcar un paso deja de estar lista");
    await s.go("remediation-detail.html?finding=F-002&scan=eng-1", 1300);
    check(/finding-detail\.html\?finding=F-002&scan=eng-1#fx-plan$/.test(s.page.url()) && await s.page.evaluate(() => document.activeElement.id === "fx-plan"), "los enlaces antiguos de remediación acaban en el plan de la ficha");
    await s.go("finding-detail.html?id=F-005&scan=eng-1", 700);
    check(await s.page.locator(".fx-due").count() === 0, "ficha: un informativo no tiene plazo");
    scenario = "late";
    await s.go("remediation-plan.html?scan=eng-1", 900);
    check((await sum()).split(",")[1] === "3", "plan: a los 40 días vencen crítico, alto y medio, pero no bajo " + await sum());
    await s.page.locator('[data-kind="late"]').click();
    check(await s.page.locator(".fx-task").count() === 3 && await s.page.locator('.fx-due[data-due="late"]').count() === 3, "plan: el filtro «Fuera de plazo» deja solo las vencidas");
    await s.page.locator('[data-kind="open"]').click();
    await s.page.locator("[data-day]").first().click();
    const n = await s.page.locator(".fx-task").count();
    check(n > 0 && n < 4 && await s.page.evaluate(() => document.activeElement.hasAttribute("data-day")), "calendario: un día deja solo lo que vence entonces y conserva el foco");
    scenario = "";
    await s.go("kill-chain.html?scan=eng-1", 900);
    const kc = await s.page.evaluate(() => ({ steps: document.querySelectorAll("#killchain-strip li").length, on: document.querySelectorAll("#killchain-strip [data-sev]").length, groups: document.querySelectorAll("#killchain-narrative section").length, cards: document.querySelectorAll("#killchain-narrative .fc").length }));
    check(kc.steps === 7 && kc.on === kc.groups && kc.cards === 5, "kill chain: siete fases, solo se detallan las que tienen hallazgos " + JSON.stringify(kc));
    check(!s.errors.length, "sin errores de JavaScript en ficha, plan y kill chain " + s.errors.slice(0, 2));
    await s.ctx.close();
  }

  {
    const s = await open();
    await s.go("compare.html", 900);
    check(/Hacen falta dos escaneos/.test(await s.page.locator("#compare").innerText()), "comparar: con un solo escaneo explica qué falta");
    scenario = "runs";
    await s.go("compare.html", 900);
    const tabs = () => s.page.evaluate(() => [...document.querySelectorAll("[data-view] b")].map((b) => b.innerText).join());
    check(s.page.url().endsWith("scan=r-new&with=r-old") && await tabs() === "1,3,2", "comparar: elige los dos últimos terminados, no el cortado " + await tabs());
    check(await s.page.locator("#compare h2").innerText() === "2 ya no aparecen y 1 es nuevo", "comparar: el titular resume el cambio");
    await s.page.locator('[data-view="same"]').click();
    check(/Antes: Medio/.test(await s.page.locator("[data-cards]").innerText()), "comparar: avisa si cambia la severidad");
    await s.page.locator('[data-view="gone"]').click();
    check(/scan=r-old/.test(await s.page.locator("[data-cards] .fc").first().getAttribute("href")), "comparar: lo que ya no aparece enlaza al escaneo donde estaba");
    await s.page.selectOption("[data-now]", "r-cut");
    await s.page.waitForTimeout(300);
    check(/No des nada por arreglado todavía: el escaneo actual no terminó/.test(await s.page.locator("#compare").innerText()), "comparar: avisa si el escaneo se cortó a medias");
    await s.go("compare.html?scan=r-old", 900);
    check(s.page.url().endsWith("scan=r-new&with=r-old"), "comparar: el escaneo más viejo entra como «anterior»");
    await s.go("active-scans.html", 900);
    check(await s.page.locator('#active-scans-history a[href^="compare.html?scan="]').count() === 2, "escaneos: «Comparar» solo sale en las filas que tienen uno anterior");
    await s.go("vulnerabilities.html", 900);
    check(await s.page.locator('.sc a[href="vulnerabilities.html?scan=r-new"]').count() === 1 && await s.page.locator(".sc").count() === 1, "tras volver a escanear, el panel enseña el último escaneo terminado");
    for (const u of ["comprehensive-report.html", "report-preview.html"]) {
      await s.go(u + "?scan=r-new", 1100);
      const evo = await s.page.locator(".rpt-evo").innerText();
      check(/1 nuevo, 3 siguen abiertos y 2 ya no aparecen/.test(evo) && await s.page.locator(".rpt-evo tbody tr").count() === 3, u + ": el informe cuenta la evolución");
    }
    await s.go("comprehensive-report.html?scan=r-old", 1000);
    check(await s.page.locator(".rpt-evo").count() === 0, "el primer escaneo no lleva apartado de evolución");
    scenario = "";
    check(!s.errors.length, "sin errores de JavaScript al comparar " + s.errors.slice(0, 2));
    await s.ctx.close();
  }

  // Modo demo: todas las páginas con datos inventados y sin una sola petición al motor
  await Promise.all([["es", "light", { w: 390, h: 844, touch: true }], ["en", "dark", {}]].map(async ([lang, theme, size]) => {
    const s = await open({ lang, theme, ...size });
    const calls = [];
    s.page.on("request", (r) => { const u = new URL(r.url()); if (r.method() === "POST" || !/\.\w+$/.test(u.pathname) || u.pathname.includes("/vendor/engine/")) calls.push(r.url()); });
    await s.go("help-center.html", 100);
    await s.page.evaluate(() => { sessionStorage.setItem("ds-engagement-id", "real"); localStorage.setItem("ds-tasks", '{"real|x":[0]}'); });
    calls.length = 0;
    await s.go("index.html?demo=1", 900);
    check(/hallazgos no pueden esperar|findings can't wait|cannot wait/i.test(await s.page.locator("#dash-title").innerText()) && !s.page.url().includes("demo="), `demo ${lang}: el inicio se llena ` + await s.page.locator("#dash-title").innerText());
    const bad = [];
    for (const p of pages) {
      await s.go(p, 250);
      const r = await s.page.evaluate(() => ({ badge: !!document.querySelector(".ds-demo")?.getClientRects().length, over: document.documentElement.scrollWidth - innerWidth }));
      if (!r.badge || r.over > 1) bad.push(p + JSON.stringify(r));
    }
    check(!bad.length, `demo ${lang}: las ${pages.length} páginas llevan la marca y no desbordan ` + bad.slice(0, 3));
    await s.go("active-scans.html", 400);
    check(await s.page.locator("#active-scans-history tr").count() === 4 && await s.page.locator('#active-scans-history a[href^="compare"]').count() === 2, `demo ${lang}: el historial enseña los cuatro escaneos`);
    await s.go("compare.html", 700);
    check((await s.page.locator("[data-view] b").allInnerTexts()).join() === "2,6,3", `demo ${lang}: hay comparación ` + await s.page.locator("[data-view] b").allInnerTexts());
    await s.go("ad-assessment.html?scan=demo-ad-1", 700);
    check(/corp\.demo\.test/.test(await s.page.locator("#panel-ad-body").innerText()), `demo ${lang}: Active Directory tiene datos`);
    await s.go("comprehensive-report.html?scan=demo-shop-3", 1200);
    check(/datos inventados|made-up data/i.test(await s.page.locator(".pdf-doc").innerText()), `demo ${lang}: el informe avisa en la portada`);
    await s.go("start-engagement.html", 300);
    await s.page.fill("#target", "x.test");
    await s.page.locator("#primary-cta").click();
    check(/demo/i.test(await s.page.locator("#ds-toast").innerText()) && s.page.url().endsWith("start-engagement.html"), `demo ${lang}: no lanza escaneos`);
    await s.page.evaluate(() => { const t = JSON.parse(localStorage.getItem("ds-tasks")); t["demo-shop-3|x"] = [0]; localStorage.setItem("ds-tasks", JSON.stringify(t)); });
    check(!calls.length && !s.external.length, `demo ${lang}: ninguna petición al motor ni a Internet ` + calls.slice(0, 2) + s.external.slice(0, 2));
    await s.page.locator(".ds-demo").click();
    await s.page.waitForTimeout(700);
    const after = await s.page.evaluate(() => ({ id: sessionStorage.getItem("ds-engagement-id"), tasks: localStorage.getItem("ds-tasks"), url: sessionStorage.getItem("ds-engine-url"), left: Object.keys(sessionStorage).filter((k) => /demo/.test(k)).length + (JSON.stringify(sessionStorage).includes("demo-shop") ? 1 : 0), badge: !!document.querySelector(".ds-demo") }));
    check(after.id === "real" && after.tasks === '{"real|x":[0]}' && after.url === base.replace(/\/$/, "") && !after.left && !after.badge, `demo ${lang}: al salir vuelven los datos reales y no queda rastro ` + JSON.stringify(after));
    check(!s.errors.length, `demo ${lang}: sin errores de JavaScript ` + [...new Set(s.errors)].slice(0, 2));
    await s.ctx.close();
  }));
  {
    site = join(tmp, "site");
    const built = spawnSync("python3", [join(root, "scripts/build-demo.py"), site], { encoding: "utf8" });
    check(built.status === 0, "la demo pública se genera " + built.stdout.trim() + built.stderr.trim());
    check(!["server.py", "vendor/engine", "vendor/engine-panel.js"].some((f) => existsSync(join(site, f))), "la demo pública no lleva motor ni servidor");
    const s = await open({ w: 390, h: 844, touch: true });
    const calls = [], lost = [];
    s.page.on("request", (r) => { const u = new URL(r.url()); if (r.method() === "POST" || !/(\/|\.\w+)$/.test(u.pathname)) calls.push(r.url()); });
    s.page.on("response", (r) => { if (r.status() === 404) lost.push(r.url()); });
    await s.go("dark_spear/", 900);
    check(/no pueden esperar/.test(await s.page.locator("#dash-title").innerText()), "demo pública: la raíz se abre con datos, sin ?demo=1");
    check(/github\.com/.test(await s.page.locator(".ds-demo").getAttribute("href")), "demo pública: la marca lleva al código, no a salir");
    await s.go("dark_spear/index.html?demo=0", 700);
    check(await s.page.locator(".ds-demo").count() === 1, "demo pública: no se puede salir a un panel sin motor");
    for (const p of pages) await s.go("dark_spear/" + p, 150);
    check(!calls.length && !lost.length && !s.external.length, "demo pública: ni motor, ni Internet, ni ficheros que falten " + calls.concat(lost, s.external).slice(0, 3));
    check(!s.errors.length, "demo pública: sin errores de JavaScript " + [...new Set(s.errors)].slice(0, 2));
    await s.ctx.close();
  }
  {
    scenario = "empty";
    const s = await open();
    await s.go("index.html", 700);
    check(await s.page.locator('#dash-actions a[href="index.html?demo=1"]').count() === 1, "sin escaneos, el inicio ofrece la demo");
    scenario = "";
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
