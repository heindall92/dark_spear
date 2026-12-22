(function () {
  function toast(msg) {
    var el = document.getElementById("ds-toast");
    if (!el) {
      el = document.createElement("div");
      el.id = "ds-toast";
      el.className = "ds-toast";
      document.body.appendChild(el);
    }
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(toast._t);
    toast._t = setTimeout(function () { el.classList.remove("show"); }, 2400);
  }

  function t(key, fallback) {
    if (window.DarkSpear && DarkSpear.t) {
      var v = DarkSpear.t(key);
      if (v && v !== key) return v;
    }
    return fallback;
  }

  function download(filename, mime, text) {
    var blob = new Blob([text], { type: mime });
    var url = URL.createObjectURL(blob);
    var a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  function escHtml(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function csvCell(v) {
    var s = String(v == null ? "" : v);
    if (/[",\n\r]/.test(s)) return '"' + s.replace(/"/g, '""') + '"';
    return s;
  }

  function loadFindings() {
    try {
      return JSON.parse(sessionStorage.getItem("ds-findings-inbox") || "[]");
    } catch (e) {
      return [];
    }
  }

  function loadRun() {
    try {
      return JSON.parse(sessionStorage.getItem("ds-engine-run") || "null");
    } catch (e) {
      return null;
    }
  }

  function normalizeFindings(list) {
    return (list || []).filter(function (f) {
      return f && f.title && f.status !== "rejected";
    }).map(function (f) {
      return {
        id: f.id || "",
        title: String(f.title || "").trim(),
        severity: f.severity || "Info",
        asset: String(f.asset || "").trim(),
        description: String(f.description || "").trim(),
        remediation: String(f.remediation || "").trim(),
        status: f.status || "proposed",
        evidence_step_ids: Array.isArray(f.evidence_step_ids) ? f.evidence_step_ids : [],
        evidence_hashes: Array.isArray(f.evidence_hashes) ? f.evidence_hashes : [],
        created_at: f.created_at || null,
      };
    });
  }

  function readParty() {
    if (window.DarkSpearParty && typeof DarkSpearParty.read === "function") {
      return DarkSpearParty.read();
    }
    return { operator: "", role: "", email: "", org: "", orgEmail: "", classification: "", tz: "" };
  }

  /** Fecha en el idioma del panel y en la zona horaria de Ajustes. */
  function formatDate(value) {
    if (window.DarkSpear && DarkSpear.formatDate) return DarkSpear.formatDate(value);
    return new Date(value).toLocaleString();
  }

  function classLabel(code) {
    if (code === "internal") return t("settings.classInternal", "Uso interno");
    if (code === "restricted") return t("settings.classRestricted", "Restringido");
    if (code === "confidential") return t("comp.confidential", "CONFIDENCIAL");
    return "—";
  }

  function buildPayload(extra) {
    var run = loadRun();
    var findings = normalizeFindings(extra && extra.findings ? extra.findings : loadFindings());
    var party = readParty();
    var payload = {
      product: "Dark Spear",
      // El análisis que se exporta manda sobre el último escaneo lanzado.
      engagement: (extra && extra.target) || (run && run.target) || "—",
      scope: (extra && extra.scope) || (run && run.scope) || "—",
      model: (extra && extra.model) || (run && run.model) || "",
      endpoint: (run && run.endpoint) || "",
      generated: new Date().toISOString(),
      organization: party.org || "",
      organization_email: party.orgEmail || "",
      auditor: party.operator || "",
      auditor_role: party.role || "",
      auditor_email: party.email || "",
      classification: party.classification || "",
      findings: findings,
      summary: summarize(findings),
    };
    if (extra && extra.steps) payload.steps = extra.steps;
    if (extra && extra.axis_ledger) payload.axis_ledger = extra.axis_ledger;
    if (extra && extra.engagementId != null) payload.engagementId = extra.engagementId;
    return payload;
  }

  function summarize(findings) {
    var counts = { Critical: 0, High: 0, Medium: 0, Low: 0, Info: 0 };
    findings.forEach(function (f) {
      var k = f.severity;
      if (counts[k] != null) counts[k] += 1;
      else counts.Info += 1;
    });
    return { total: findings.length, by_severity: counts };
  }

  /** Nombre de fichero: producto, objetivo, fecha e idioma, para no pisar informes anteriores. */
  function stamp(extra) {
    var run = loadRun();
    var raw = (extra && extra.target) || (run && run.target) || "";
    var base = String(raw).replace(/^[a-z]+:\/\//i, "").replace(/[^a-zA-Z0-9._-]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 64);
    var d = new Date();
    var day = d.getFullYear() + "-" + ("0" + (d.getMonth() + 1)).slice(-2) + "-" + ("0" + d.getDate()).slice(-2);
    return ["dark-spear", base, day].filter(Boolean).join("_");
  }

  function hasFindings(extra) {
    return buildPayload(extra).findings.length > 0;
  }

  function requireFindings(extra) {
    if (!hasFindings(extra)) {
      toast(t("export.noData", "No hay hallazgos para exportar"));
      return false;
    }
    return true;
  }

  function sevClass(sev) {
    var s = String(sev || "").toLowerCase();
    if (s === "critical") return "crit";
    if (s === "high") return "high";
    if (s === "medium") return "med";
    if (s === "low") return "low";
    return "info";
  }

  function statusClass(status) {
    var s = String(status || "").toLowerCase();
    if (s === "reported") return "st-reported";
    if (s === "verifying") return "st-verifying";
    if (s === "accepted") return "st-accepted";
    if (s === "rejected") return "st-rejected";
    if (s === "edited") return "st-edited";
    return "st-proposed";
  }

  function findLivePaper() {
    return document.getElementById("preview-paper") || document.getElementById("comp-paper");
  }

  /* El papel se imprime y se exporta siempre en claro y con los colores de la
     marca. En oscuro el PDF salía con texto casi blanco sobre blanco. */
  var printState = null;

  function enterPrintMode() {
    if (printState) return;
    var paper = findLivePaper();
    if (!paper || !paper.innerHTML.trim()) return;
    var h = document.documentElement;
    printState = {
      dark: h.classList.contains("dark"),
      accent: h.getAttribute("data-accent"),
      title: document.title,
      paper: paper,
    };
    h.classList.remove("dark");
    h.classList.add("light");
    h.removeAttribute("data-accent");
    document.title = paper.getAttribute("data-file-name") || document.title;
    document.body.classList.add("ds-printing");
    paper.classList.add("ds-print-target");
  }

  function leavePrintMode() {
    if (!printState) return;
    var h = document.documentElement;
    if (printState.dark) {
      h.classList.remove("light");
      h.classList.add("dark");
    }
    if (printState.accent) h.setAttribute("data-accent", printState.accent);
    document.title = printState.title;
    document.body.classList.remove("ds-printing");
    printState.paper.classList.remove("ds-print-target");
    printState = null;
  }

  // Cubre también Ctrl+P, no solo el botón.
  if (window.addEventListener) window.addEventListener("beforeprint", enterPrintMode);
  if (window.addEventListener) window.addEventListener("afterprint", leavePrintMode);

  function snapshotCanvases(liveRoot, cloneRoot) {
    var live = liveRoot.querySelectorAll("canvas");
    var dest = cloneRoot.querySelectorAll("canvas");
    for (var i = 0; i < live.length && i < dest.length; i++) {
      try {
        var img = document.createElement("img");
        img.src = live[i].toDataURL("image/png");
        img.alt = live[i].getAttribute("aria-label") || "";
        img.style.maxWidth = "100%";
        dest[i].parentNode.replaceChild(img, dest[i]);
      } catch (err) { /* canvas tainted or empty */ }
    }
  }

  function fetchText(url) {
    return fetch(url).then(function (res) {
      if (!res.ok) throw new Error(url + " " + res.status);
      return res.text();
    });
  }

  function fetchDataUri(url) {
    return fetch(url).then(function (res) {
      if (!res.ok) throw new Error(url + " " + res.status);
      return res.blob();
    }).then(function (blob) {
      return new Promise(function (resolve, reject) {
        var fr = new FileReader();
        fr.onload = function () { resolve(String(fr.result)); };
        fr.onerror = reject;
        fr.readAsDataURL(blob);
      });
    });
  }

  var EXPORT_SHEETS = ["fonts.css", "tokens.css", "tailwind.css", "report.css"];
  var assetsPromise = null;

  /** CSS, fuentes y logo dentro del propio fichero: el cliente lo abre sin tu panel ni Internet. */
  function loadExportAssets() {
    if (assetsPromise) return assetsPromise;
    var base = new URL("vendor/", location.href).href;
    assetsPromise = Promise.all([
      Promise.all(EXPORT_SHEETS.map(function (n) { return fetchText(base + n); })),
      logoDataUri(base + "logo.png"),
    ]).then(function (out) {
      var css = out[0].join("\n");
      var urls = (css.match(/url\("fonts\/[^"]+"\)/g) || []).filter(function (u) { return u.indexOf("latin-ext") === -1; });
      return Promise.all(urls.map(function (u) {
        return fetchDataUri(base + u.slice(5, -2)).then(function (d) { return [u, 'url("' + d + '")']; });
      })).then(function (pairs) {
        pairs.forEach(function (p) { css = css.split(p[0]).join(p[1]); });
        css = css.replace(/@font-face\s*\{[^}]*latin-ext[^}]*\}/g, "");
        return { css: css.replace(/<\/style/gi, "<\\/style"), logo: out[1] };
      });
    }).catch(function (err) {
      assetsPromise = null;
      throw err;
    });
    return assetsPromise;
  }

  /** El logo original pesa 870 KB; en el informe se ve a 40 px. */
  function logoDataUri(url) {
    return new Promise(function (resolve, reject) {
      var img = new Image();
      img.onload = function () {
        var c = document.createElement("canvas");
        c.width = c.height = 160;
        c.getContext("2d").drawImage(img, 0, 0, 160, 160);
        resolve(c.toDataURL("image/png"));
      };
      img.onerror = reject;
      img.src = url;
    });
  }

  function pageStyles() {
    var out = "";
    document.querySelectorAll("head > style:not([id])").forEach(function (s) { out += s.textContent + "\n"; });
    return out;
  }

  /** Fuera del panel los enlaces a la consola no llevan a ningún sitio. */
  function detachConsoleLinks(root) {
    root.querySelectorAll('a.font-label-md[href*=".html"]').forEach(function (a) { a.remove(); });
    root.querySelectorAll("a[href]").forEach(function (a) {
      var href = a.getAttribute("href");
      if (/^(#|https?:|mailto:)/i.test(href)) return;
      a.removeAttribute("href");
    });
    root.querySelectorAll(".rpt-print-hide").forEach(function (el) { el.remove(); });
    root.querySelectorAll(".hidden-section").forEach(function (el) { el.remove(); });
  }

  function standaloneDocument(title, assets, extraCss, bodyClass, bodyHtml) {
    return "<!DOCTYPE html><html class=\"light\" lang=\"" + escHtml(document.documentElement.lang || "es") +
      "\"><head><meta charset=\"utf-8\"/><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"/>" +
      "<title>" + escHtml(title) + "</title><style>" + extraCss + "\n" + assets.css + "</style></head>" +
      "<body class=\"" + bodyClass + "\">" + bodyHtml + "</body></html>";
  }

  function standalonePaperHTML(paper, extra) {
    return loadExportAssets().then(function (assets) {
      var clone = paper.cloneNode(true);
      snapshotCanvases(paper, clone);
      detachConsoleLinks(clone);
      clone.querySelectorAll('img[src="vendor/logo.png"]').forEach(function (img) { img.src = assets.logo; });
      return standaloneDocument(stamp(extra), assets, pageStyles(), "ds-standalone", clone.outerHTML);
    });
  }

  function printLivePaper(extra) {
    var paper = findLivePaper();
    if (!paper || !paper.innerHTML.trim()) return false;
    paper.setAttribute("data-file-name", stamp(extra));
    enterPrintMode();
    setTimeout(function () { window.print(); }, 50);
    return true;
  }

  function downloadLivePaper(extra) {
    var paper = findLivePaper();
    if (!paper || !paper.innerHTML.trim()) return null;
    return standalonePaperHTML(paper, extra).then(function (html) {
      download(stamp(extra) + ".html", "text/html;charset=utf-8", html);
    });
  }

  function rawFindings(extra) {
    var list = extra && extra.findings ? extra.findings : loadFindings();
    var rank = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    return (list || []).filter(function (f) {
      return f && f.title && f.status !== "rejected";
    }).slice().sort(function (a, b) {
      var ra = rank[String(a.severity || "").toLowerCase()];
      var rb = rank[String(b.severity || "").toLowerCase()];
      return (ra != null ? ra : 5) - (rb != null ? rb : 5);
    });
  }

  function sevBadgeClass(sev) {
    var s = String(sev || "").toLowerCase();
    if (s === "critical" || s === "high") return "bg-error/10 text-error border-error/20";
    if (s === "medium") return "bg-secondary-container/30 text-secondary";
    return "bg-surface-variant text-on-surface-variant";
  }

  function relativeTime(ts) {
    if (ts == null || ts === "") return "—";
    var d = typeof ts === "number" ? new Date(ts < 1e12 ? ts * 1000 : ts) : new Date(ts);
    return isNaN(d.getTime()) ? "—" : formatDate(d);
  }

  function ensureDossier() {
    return new Promise(function (resolve) {
      if (window.DarkSpearDossier && typeof DarkSpearDossier.render === "function") {
        resolve(true);
        return;
      }
      var src = new URL("vendor/finding-dossier.js", location.href).href;
      var existing = document.querySelector('script[src*="finding-dossier.js"]');
      function done() {
        resolve(!!(window.DarkSpearDossier && typeof DarkSpearDossier.render === "function"));
      }
      if (existing) {
        existing.addEventListener("load", done);
        existing.addEventListener("error", function () { resolve(false); });
        setTimeout(done, 0);
        return;
      }
      var s = document.createElement("script");
      s.src = src;
      s.onload = done;
      s.onerror = function () { resolve(false); };
      document.head.appendChild(s);
    });
  }

  var DOSSIER_DOC_CSS =
    "*{-webkit-print-color-adjust:exact!important;print-color-adjust:exact!important}" +
    "body{margin:0;padding:28px 24px;background:#f7fafe!important;color:#181c1f;font-family:'Inter',sans-serif}" +
    ".glass-panel{background-color:#ffffff;border:1px solid #D8E3F0}" +
    "[data-lucide],svg.lucide{width:20px;height:20px;stroke-width:1.75;flex-shrink:0}" +
    ".icon-sm{width:16px!important;height:16px!important}" +
    ".icon-md{width:18px!important;height:18px!important}" +
    ".report-finding-card{margin-top:36px}" +
    ".report-finding-card{break-before:auto}" +
    "@page{size:A4;margin:12mm}" +
    ".ds-kpis{display:flex;flex-wrap:wrap;gap:10px;margin:16px 0 0}" +
    ".ds-kpi{border:1px solid #D8E3F0;border-radius:10px;padding:10px 14px;min-width:88px;background:#fff}" +
    ".ds-kpi strong{display:block;font-size:22px}" +
    ".ds-kpi.crit{background:#ffdad6;color:#93000a}" +
    ".ds-kpi.high{background:#fff0e8;color:#ba1a1a}" +
    ".ds-kpi.med{background:#d3e3ff;color:#004883}" +
    ".ds-kpi.low{background:#ebeef2;color:#404752}" +
    ".ds-kpi.info{background:#e8f5f2;color:#005046}";

  function coverHTML(payload) {
    var sev = payload.summary.by_severity;
    function kpi(label, n, cls) {
      return '<div class="ds-kpi ' + cls + '"><div>' + escHtml(label) + "</div><strong>" + n + "</strong></div>";
    }
    var org = payload.organization || "—";
    var auditor = [payload.auditor, payload.auditor_role].filter(Boolean).join(" · ") || "—";
    return '<header class="glass-panel rounded-xl p-lg mb-md">' +
      '<p class="font-label-md text-secondary">Dark Spear</p>' +
      '<p class="font-body-md text-on-surface">' + escHtml(org) + "</p>" +
      (payload.organization_email ? '<p class="font-mono-md text-[11px] text-on-surface-variant">' + escHtml(payload.organization_email) + "</p>" : "") +
      '<h1 class="font-headline-xl text-headline-xl text-on-surface mt-sm">' +
      escHtml(t("export.reportTitle", "Informe de hallazgos")) + "</h1>" +
      '<p class="font-body-md text-on-surface-variant mt-sm">' +
      escHtml(payload.engagement) + " · " + escHtml(payload.scope) + "</p>" +
      '<p class="font-body-sm text-on-surface-variant">' +
      escHtml(t("comp.coverTeam", "Equipo auditor")) + ": " + escHtml(auditor) +
      (payload.auditor_email ? " · " + escHtml(payload.auditor_email) : "") +
      "</p>" +
      '<p class="font-body-sm text-on-surface-variant">' +
      escHtml(t("comp.coverClass", "Clasificación")) + ": " + escHtml(classLabel(payload.classification)) +
      " · " + escHtml(formatDate(payload.generated)) + "</p>" +
      '<div class="ds-kpis">' +
      kpi("Total", payload.summary.total, "") +
      kpi(t("exec.sevCritical", "Crítico"), sev.Critical, "crit") +
      kpi(t("exec.sevHigh", "Alto"), sev.High, "high") +
      kpi(t("exec.sevMedium", "Medio"), sev.Medium, "med") +
      kpi(t("exec.sevLow", "Bajo"), sev.Low, "low") +
      kpi(t("exec.sevInfo", "Informativo"), sev.Info, "info") +
      "</div></header>";
  }

  function buildDossierBodyHTML(extra) {
    var payload = buildPayload(extra);
    var findings = rawFindings(extra);
    var host = document.createElement("div");
    host.innerHTML = coverHTML(payload);
    findings.forEach(function (f, i) {
      var card = document.createElement("article");
      card.className = "report-finding-card";
      host.appendChild(card);
      DarkSpearDossier.render(card, f, {
        embedded: true,
        idPrefix: "exp-" + String(f.id || i).replace(/[^a-zA-Z0-9_-]/g, "-") + "-",
        scanId: extra && extra.engagementId,
        escapeHtml: escHtml,
        relativeTime: relativeTime,
        sevBadgeClass: sevBadgeClass,
      });
    });
    return host.innerHTML;
  }

  /** Devuelve una promesa: el documento lleva dentro estilos, fuentes e iconos. */
  function buildDossierDocumentHTML(extra) {
    return loadExportAssets().then(function (assets) {
      var host = document.createElement("div");
      host.innerHTML = buildDossierBodyHTML(extra);
      detachConsoleLinks(host);
      if (window.lucide) {
        // createIcons busca dentro de un nodo conectado al documento
        host.hidden = true;
        document.body.appendChild(host);
        try { lucide.createIcons({ root: host }); } finally { host.remove(); }
      }
      return standaloneDocument(stamp(extra), assets, DOSSIER_DOC_CSS, "text-on-surface font-body-md", host.innerHTML);
    });
  }

  function openDossierWindow(extra) {
    // La ventana se abre antes de cargar nada: después, el navegador la bloquearía.
    var w = window.open("", "_blank");
    if (!w) return Promise.resolve(false);
    return buildDossierDocumentHTML(extra).then(function (html) {
      w.document.open();
      w.document.write(html);
      w.document.close();
      setTimeout(function () {
        w.focus();
        w.print();
      }, 350);
      return true;
    }, function () {
      w.close();
      return false;
    });
  }

  function buildReportHTML(payload, { printable } = { printable: false }) {
    var rows = payload.findings.map(function (f) {
      return "<article class=\"finding\">" +
        "<header><span class=\"id\">" + escHtml(f.id) + "</span>" +
        "<span class=\"sev " + sevClass(f.severity) + "\">" + escHtml(f.severity) + "</span>" +
        "<span class=\"st " + statusClass(f.status) + "\">" + escHtml(f.status) + "</span></header>" +
        "<h2>" + escHtml(f.title) + "</h2>" +
        "<p class=\"asset\">" + escHtml(f.asset) + "</p>" +
        "<p>" + escHtml(f.description || "—") + "</p>" +
        "<p class=\"rem\"><strong>Remediación:</strong> " + escHtml(f.remediation || "—") + "</p>" +
        "</article>";
    }).join("");

    var sev = payload.summary.by_severity;
    var kpi = function (label, n, cls) {
      return "<div class=\"kpi " + cls + "\"><div>" + label + "</div><strong>" + n + "</strong></div>";
    };
    var printCss = printable
      ? "@page{size:A4;margin:14mm}@media print{body{margin:0}.finding{break-inside:avoid}}"
      : "";
    return "<!DOCTYPE html><html lang=\"es\"><head><meta charset=\"utf-8\"/>" +
      "<title>Dark Spear — " + escHtml(payload.engagement) + "</title>" +
      "<style>" +
      "*{-webkit-print-color-adjust:exact;print-color-adjust:exact}" +
      "body{font-family:'Inter',Segoe UI,sans-serif;margin:32px;color:#181c1f;line-height:1.5;background:#fff}" +
      "h1{font-size:26px;margin:0 0 8px;color:#005faa}" +
      ".meta{color:#404752;margin-bottom:20px}" +
      ".kpis{display:flex;gap:10px;flex-wrap:wrap;margin:16px 0 24px}" +
      ".kpi{border-radius:8px;padding:10px 14px;min-width:88px;border:1px solid #e0e3e7;background:#f7fafe}" +
      ".kpi.crit{background:#ffdad6;color:#93000a;border-color:#ffdad6}" +
      ".kpi.high{background:#fff0e8;color:#ba1a1a;border-color:#ffdad6}" +
      ".kpi.med{background:#d3e3ff;color:#004883;border-color:#d3e3ff}" +
      ".kpi.low{background:#ebeef2;color:#404752}" +
      ".kpi.info{background:#e8f5f2;color:#005046}" +
      ".kpi strong{display:block;font-size:22px}" +
      ".finding{border:1px solid #e0e3e7;border-radius:10px;padding:16px;margin:0 0 16px;break-inside:avoid}" +
      ".finding header{display:flex;gap:8px;align-items:center;margin-bottom:8px}" +
      ".finding h2{font-size:16px;margin:0 0 6px;color:#181c1f}" +
      ".finding .asset{font-family:'JetBrains Mono',monospace;font-size:12px;color:#005faa}" +
      ".id{font-family:'JetBrains Mono',monospace;font-size:12px;color:#505f79}" +
      ".st{font-size:10px;font-weight:700;letter-spacing:.04em;text-transform:uppercase;padding:2px 7px;border-radius:4px;color:#717783;background:#eceef1}" +
      ".st.st-reported{background:#d4f2dd;color:#0f6b34}" +
      ".st.st-verifying{background:#fff2cc;color:#8a6300}" +
      ".st.st-accepted{background:#d3e3ff;color:#004883}" +
      ".st.st-rejected{background:#f0f0f0;color:#5c5c5c;text-decoration:line-through}" +
      ".sev{font-size:10px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;padding:2px 7px;border-radius:4px}" +
      ".sev.crit{background:#ffdad6;color:#93000a}" +
      ".sev.high{background:#ffdad6;color:#ba1a1a}" +
      ".sev.med{background:#d3e3ff;color:#004883}" +
      ".sev.low{background:#ebeef2;color:#404752}" +
      ".sev.info{background:#e8f5f2;color:#005046}" +
      ".rem{color:#404752}" +
      printCss +
      "</style></head><body>" +
      "<h1>Dark Spear — Informe de hallazgos</h1>" +
      "<div class=\"meta\">" +
      "<div><strong>Organización:</strong> " + escHtml(payload.organization || "—") + "</div>" +
      "<div><strong>Auditor:</strong> " + escHtml(payload.auditor || "—") +
      (payload.auditor_role ? " · " + escHtml(payload.auditor_role) : "") + "</div>" +
      "<div><strong>Clasificación:</strong> " + escHtml(classLabel(payload.classification)) + "</div>" +
      "<div><strong>Engagement:</strong> " + escHtml(payload.engagement) + "</div>" +
      "<div><strong>Scope:</strong> " + escHtml(payload.scope) + "</div>" +
      "<div><strong>Generado:</strong> " + escHtml(payload.generated) + "</div>" +
      "</div>" +
      "<div class=\"kpis\">" +
      kpi("Total", payload.summary.total, "") +
      kpi("Critical", sev.Critical, "crit") +
      kpi("High", sev.High, "high") +
      kpi("Medium", sev.Medium, "med") +
      kpi("Low", sev.Low, "low") +
      kpi("Info", sev.Info, "info") +
      "</div>" +
      rows + "</body></html>";
  }

  function exportJSON(extra) {
    var payload = buildPayload(extra);
    if (!payload.findings.length && !(payload.steps && payload.steps.length)) {
      toast(t("export.noData", "No hay hallazgos para exportar"));
      return;
    }
    download(stamp(extra) + ".json", "application/json", JSON.stringify(payload, null, 2));
    toast(t("export.jsonOk", "JSON descargado"));
  }

  function exportCSV(extra) {
    if (!requireFindings(extra)) return;
    var payload = buildPayload(extra);
    var rows = [["id", "title", "severity", "asset", "status", "description", "remediation"]];
    payload.findings.forEach(function (f) {
      rows.push([
        csvCell(f.id),
        csvCell(f.title),
        csvCell(f.severity),
        csvCell(f.asset),
        csvCell(f.status),
        csvCell(f.description),
        csvCell(f.remediation),
      ]);
    });
    download(stamp(extra) + "-findings.csv", "text/csv;charset=utf-8", "\uFEFF" + rows.map(function (r) { return r.join(","); }).join("\n"));
    toast(t("export.csvOk", "CSV descargado"));
  }

  function fallbackPrint(extra) {
    var payload = buildPayload(extra);
    var html = buildReportHTML(payload, { printable: true });
    var w = window.open("", "_blank");
    if (!w) {
      toast(t("export.popupBlocked", "Permite ventanas emergentes para exportar PDF"));
      return;
    }
    w.document.open();
    w.document.write(html);
    w.document.close();
    w.onload = function () {
      w.focus();
      w.print();
    };
    toast(t("export.pdfOk", "Abriendo diálogo de impresión (PDF)"));
  }

  function exportHTML(extra) {
    var live = downloadLivePaper(extra);
    if (live) {
      live.then(function () {
        toast(t("export.htmlOk", "HTML descargado"));
      }, function () {
        toast(t("export.failed", "No se pudo preparar el informe. Recarga la página e inténtalo de nuevo."));
      });
      return;
    }
    if (!requireFindings(extra)) return;
    ensureDossier().then(function (ok) {
      return ok ? buildDossierDocumentHTML(extra) : buildReportHTML(buildPayload(extra), { printable: false });
    }).catch(function () {
      return buildReportHTML(buildPayload(extra), { printable: false });
    }).then(function (html) {
      download(stamp(extra) + ".html", "text/html;charset=utf-8", html);
      toast(t("export.htmlOk", "HTML descargado"));
    });
  }

  function exportPDF(extra) {
    if (printLivePaper(extra)) {
      toast(t("export.pdfOk", "Abriendo diálogo de impresión (PDF)"));
      return;
    }
    if (!requireFindings(extra)) return;
    ensureDossier().then(function (ok) {
      return ok ? openDossierWindow(extra) : false;
    }).then(function (opened) {
      if (opened) toast(t("export.pdfOk", "Abriendo diálogo de impresión (PDF)"));
      else fallbackPrint(extra);
    });
  }

  function exportSVG() {
    toast(t("export.svgSoon", "Exporta el grafo cuando haya rutas documentadas en el engagement"));
  }

  function exportEvidence(extra) {
    if (!requireFindings(extra)) return;
    var payload = buildPayload(extra);
    download(stamp(extra) + "-evidence.json", "application/json", JSON.stringify({
      engagement: payload.engagement,
      scope: payload.scope,
      generated: payload.generated,
      findings: payload.findings.map(function (f) {
        return {
          id: f.id,
          title: f.title,
          severity: f.severity,
          asset: f.asset,
          evidence_step_ids: f.evidence_step_ids,
          evidence_hashes: f.evidence_hashes,
        };
      }),
    }, null, 2));
    toast(t("export.evidenceOk", "Evidencia JSON descargada"));
  }

  function downloadEngagementBundle(bundle) {
    var payload = buildPayload({
      findings: bundle.findings,
      steps: bundle.steps,
      axis_ledger: bundle.axis_ledger,
      engagementId: bundle.engagementId,
      target: bundle.target,
      scope: bundle.scope,
      model: bundle.model,
    });
    if (!payload.findings.length && !(payload.steps && payload.steps.length)) {
      toast(t("export.noEngagement", "No hay pasos ni hallazgos para exportar"));
      return;
    }
    download(stamp(bundle) + "-engagement.json", "application/json", JSON.stringify(payload, null, 2));
    toast(t("export.jsonOk", "JSON descargado"));
  }

  function run(kind, extra) {
    if (kind === "json") exportJSON(extra);
    else if (kind === "csv") exportCSV(extra);
    else if (kind === "html") exportHTML(extra);
    else if (kind === "svg") exportSVG();
    else if (kind === "pdf") exportPDF(extra);
    else if (kind === "evidence") exportEvidence(extra);
  }

  function bindChrome() {
    document.querySelectorAll("a").forEach(function (a) {
      if (!a.querySelector('[data-i18n="nav.signOut"]')) return;
      a.setAttribute("href", "index.html");
      a.addEventListener("click", function (e) {
        e.preventDefault();
        try {
          localStorage.removeItem("ds-splash");
          sessionStorage.removeItem("ds-splash");
        } catch (err) {}
        toast(t("export.signedOut", "Sesión cerrada"));
        setTimeout(function () { location.href = "index.html"; }, 400);
      });
    });

    document.querySelectorAll('[data-i18n-aria="aria.notifications"]').forEach(function (btn) {
      if (btn.tagName === "A") return;
      btn.addEventListener("click", function () { location.href = "notifications.html"; });
    });

    document.querySelectorAll("header [role='link'], header .cursor-pointer").forEach(function (wrap) {
      if (wrap.closest("a")) return;
      if (!wrap.querySelector(".font-label-md, img")) return;
      wrap.style.cursor = "pointer";
      wrap.setAttribute("role", "link");
      wrap.setAttribute("tabindex", "0");
      wrap.addEventListener("click", function () { location.href = "profile.html"; });
      wrap.addEventListener("keydown", function (e) {
        if (e.key === "Enter" || e.key === " ") { e.preventDefault(); location.href = "profile.html"; }
      });
    });
  }

  document.addEventListener("click", function (e) {
    var el = e.target.closest("[data-export]");
    if (!el) return;
    e.preventDefault();
    run(el.getAttribute("data-export"));
  });

  document.addEventListener("DOMContentLoaded", function () {
    bindChrome();
    applyOperatorChrome();
    var fmtBtn = document.getElementById("btn-generate-fmt");
    var fmt = document.getElementById("fmt");
    if (fmtBtn && fmt && !document.getElementById("preview-paper")) {
      fmtBtn.addEventListener("click", function (e) {
        e.preventDefault();
        var v = (fmt.value || "").toLowerCase();
        if (v.indexOf("json") !== -1) run("json");
        else if (v.indexOf("pdf") !== -1) run("pdf");
        else run("html");
      });
    }
    var btnExport = document.getElementById("btn-export");
    if (btnExport && !btnExport.getAttribute("data-export")) {
      btnExport.setAttribute("data-export", "html");
    }
  });

  function applyOperatorChrome() {
    var party = readParty();
    var first = String(party.operator || "").trim();
    var initials = first
      ? first.split(/\s+/).map(function (w) { return w[0]; }).join("").slice(0, 2).toUpperCase()
      : "DS";
    document.querySelectorAll("header .cursor-pointer").forEach(function (wrap) {
      if (wrap.closest("a")) return;
      if (party.avatar) {
        wrap.innerHTML = '<img alt="" class="w-full h-full object-cover" src="' + String(party.avatar).replace(/"/g, "") + '"/>';
        return;
      }
      var label = wrap.querySelector(".font-label-md");
      if (label) label.textContent = initials;
    });
  }

  window.DarkSpearExport = {
    run: run,
    toast: toast,
    applyOperatorChrome: applyOperatorChrome,
    readParty: readParty,
    json: exportJSON,
    csv: exportCSV,
    html: exportHTML,
    pdf: exportPDF,
    evidence: exportEvidence,
    buildPayload: buildPayload,
    buildDossierDocumentHTML: buildDossierDocumentHTML,
    hasFindings: hasFindings,
    downloadEngagementBundle: downloadEngagementBundle,
  };

  if (!document.querySelector('script[src*="findings-inbox.js"]')) {
    var inbox = document.createElement("script");
    inbox.src = "vendor/findings-inbox.js";
    document.head.appendChild(inbox);
  }
})();
