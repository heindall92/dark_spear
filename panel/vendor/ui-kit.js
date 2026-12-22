/* Capa de interfaz común del panel: cajón móvil, acento, buscador, ayuda por
   página, tooltips, pestañas líquidas y «Acerca de». No habla con el motor:
   solo lee la lista de hallazgos que el panel ya carga.
   Buscador (Search Card), pestañas (Liquid Tabs) y zona para soltar (Dynamic
   Drop Zone) adaptados de Pin UI (MIT, © Rachit Thakur,
   github.com/shadcn-labs/Pin-UI). */
(function () {
  "use strict";
  var doc = document;
  var root = doc.documentElement;
  var REDUCED = window.matchMedia("(prefers-reduced-motion: reduce)");
  var SMALL = window.matchMedia("(max-width: 1023px)");

  function en() { return window.DarkSpear && DarkSpear.lang() === "en"; }
  function L(es, eng) { return en() ? eng : es; }
  function store(key, val) {
    try {
      if (val === undefined) return localStorage.getItem(key);
      if (val === null) localStorage.removeItem(key);
      else localStorage.setItem(key, val);
    } catch (e) { /* sin almacenamiento */ }
    return null;
  }
  function page() {
    var p = location.pathname.split("/").pop();
    return p && p.indexOf(".html") > 0 ? p : "index.html";
  }
  function make(html) {
    var t = doc.createElement("template");
    t.innerHTML = html.trim();
    return t.content.firstElementChild;
  }
  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }
  function icon(name, cls) { return '<i data-lucide="' + name + '"' + (cls ? ' class="' + cls + '"' : "") + "></i>"; }
  function drawIcons() { if (window.lucide) lucide.createIcons(); }

  /* ---------------- Páginas: icono, nombre y ayuda ---------------- */
  var PAGES = {
    "index.html": ["layout-dashboard", "nav.dashboard", "El resumen de todo: objetivos, hallazgos críticos y estado del motor. Empieza aquí para ver qué ha cambiado.", "The overview: objectives, critical findings and engine status. Start here to see what changed."],
    "remediation-metrics.html": ["gauge", "nav.metrics", "Mide cuánto se tarda en cerrar los hallazgos y cuántos siguen abiertos. Sirve para enseñar avance al cliente.", "Measures how long findings take to close and how many stay open. Useful to show progress to the client."],
    "engagement.html": ["activity", "nav.engagement", "Sigue en directo la auditoría en curso: fase, pasos y acciones que esperan tu aprobación.", "Follow the running audit live: phase, steps and actions waiting for your approval."],
    "active-scans.html": ["radar", "nav.scans", "Los análisis en marcha y los ya terminados. Abre uno para ver sus hallazgos.", "Running and finished scans. Open one to see its findings."],
    "vulnerabilities.html": ["bug", "nav.vulns", "Todos los hallazgos de un análisis, con filtro por severidad y exportación a CSV.", "Every finding in a scan, with a severity filter and CSV export."],
    "critical-findings.html": ["triangle-alert", "nav.critical", "Solo lo crítico y lo alto: lo que hay que decidir primero.", "Only critical and high: what needs a decision first."],
    "reporting.html": ["chart-column", "nav.reporting", "Elige un análisis y genera su informe. Desde aquí llegas al integral, al ejecutivo y a la vista previa.", "Pick a scan and build its report. From here you reach the comprehensive, executive and preview versions."],
    "comprehensive-report.html": ["file-text", "comp.title", "El documento completo, del resumen a las conclusiones. «Descargar HTML» lo guarda en un solo fichero que se abre sin el panel.", "The full document, from summary to conclusions. “Download HTML” saves it as one file that opens without the panel."],
    "report-preview.html": ["file-search", "preview.title", "Decide qué secciones entran y en qué formato sale. El PDF se guarda desde el diálogo de impresión: elige «Guardar como PDF».", "Choose which sections go in and the output format. The PDF is saved from the print dialog: pick “Save as PDF”."],
    "executive-summary.html": ["presentation", null, "La versión de una página para dirección, sin detalle técnico.", "The one-page version for leadership, without technical detail.", "Resumen ejecutivo", "Executive summary"],
    "findings-summary.html": ["layout-list", "summary.title", "Recuento de hallazgos por severidad y estado.", "Finding counts by severity and status."],
    "finding-detail.html": ["file-search", "finding.title", "La ficha completa: evidencia, impacto, normativa y pasos para arreglarlo.", "The full card: evidence, impact, regulation and steps to fix it."],
    "gdpr-alignment.html": ["scale", "nav.gdpr", "Relaciona los hallazgos con artículos del RGPD. Es orientación técnica, no asesoría legal.", "Links findings to GDPR articles. It is technical guidance, not legal advice."],
    "maturity-index.html": ["grid-3x3", "nav.maturity", "Nota de madurez por dominios y matriz de riesgo, calculadas a partir de los hallazgos.", "Maturity score by domain and risk matrix, both computed from the findings."],
    "remediation-plan.html": ["list-checks", "nav.remPlan", "Qué arreglar y en qué orden, según severidad.", "What to fix and in which order, by severity."],
    "remediation-detail.html": ["wrench", null, "Los pasos para cerrar un hallazgo concreto.", "The steps to close one finding.", "Detalle de remediación", "Remediation detail"],
    "kill-chain.html": ["git-branch", "nav.killchain", "Ordena los hallazgos por etapa del ataque para ver hasta dónde se podría llegar.", "Orders findings by attack stage to show how far someone could get."],
    "osint.html": ["binoculars", "nav.osint", "Lo que cualquiera puede averiguar del objetivo desde fuera.", "What anyone can learn about the target from outside."],
    "ad-assessment.html": ["network", "nav.ad", "Hallazgos sobre Active Directory, agrupados por dominio, controladores e identidades.", "Active Directory findings, grouped by domain, controllers and identities."],
    "attack-graph.html": ["share-2", "nav.graph", "Dibuja cómo se conectan los hallazgos. Pulsa un nodo para ver su evidencia.", "Shows how findings connect. Select a node to see its evidence."],
    "graph-evidence.html": ["share-2", "evidence.title", "La evidencia que hay detrás de un nodo del grafo.", "The evidence behind a graph node."],
    "mitre.html": ["swords", "nav.mitre", "Traduce los hallazgos a técnicas de MITRE ATT&CK.", "Maps findings to MITRE ATT&CK techniques."],
    "assets.html": ["boxes", "nav.assets", "Dominios, equipos y servicios vistos durante los análisis.", "Domains, hosts and services seen during scans."],
    "start-engagement.html": ["plus", "nav.newScan", "Define objetivo y alcance antes de lanzar nada. Trabaja solo sobre sistemas con autorización escrita.", "Set target and scope before launching anything. Only work on systems with written authorization."],
    "tool-approval.html": ["shield-check", "tool.approve", "Una acción sensible espera tu visto bueno. Si dudas, recházala.", "A sensitive action is waiting for your approval. If in doubt, reject it."],
    "verification-request.html": ["badge-check", "verify.title", "Pide que se compruebe un arreglo ya aplicado.", "Ask for an applied fix to be checked."],
    "remediation-complete.html": ["circle-check", "rem.done", "Confirma el cierre de un hallazgo.", "Confirms that a finding is closed."],
    "notifications.html": ["bell", null, "Avisos guardados en este navegador. En Ajustes eliges cuáles recibir.", "Alerts stored in this browser. Choose which ones you get in Settings.", "Notificaciones", "Notifications"],
    "settings.html": ["settings", "nav.settings", "Aspecto, idioma, organización y clasificación. La organización y la clasificación salen en el informe.", "Appearance, language, organization and classification. The last two appear in the report."],
    "profile.html": ["user-round", "profile.title", "Tu nombre, rol y foto. Salen como auditor en el informe.", "Your name, role and photo. They appear as the auditor in the report."],
    "help-center.html": ["circle-question-mark", "nav.help", "Guías y respuestas sobre la consola.", "Guides and answers about the console."],
  };
  // Se abren desde otra pantalla: sueltas no muestran nada
  var CONTEXTUAL = ["finding-detail.html", "remediation-detail.html", "graph-evidence.html", "tool-approval.html", "verification-request.html", "remediation-complete.html"];

  function pageName(p) {
    var d = PAGES[p];
    if (!d) return "Dark Spear";
    return d[1] ? DarkSpear.t(d[1]) : L(d[4], d[5]);
  }

  /* ---------------- Cajón móvil y hojas ---------------- */
  var opener = null;
  function drawerEl(kind) {
    return kind === "nav" ? doc.querySelector("[data-app-nav]") : doc.querySelector("#comp-toc, #preview-config");
  }
  function openDrawer(kind, from) {
    var el = drawerEl(kind);
    if (!el) return;
    opener = from || null;
    root.setAttribute("data-drawer", kind);
    var shell = doc.querySelector("[data-app-shell]");
    if (kind === "nav" && shell) shell.inert = true;
    if (from) from.setAttribute("aria-expanded", "true");
    var first = el.querySelector('a[aria-current="page"], a[href], button, input');
    if (first) first.focus({ preventScroll: true });
  }
  function closeDrawer() {
    if (!root.hasAttribute("data-drawer")) return;
    root.removeAttribute("data-drawer");
    var shell = doc.querySelector("[data-app-shell]");
    if (shell) shell.inert = false;
    if (opener) {
      opener.setAttribute("aria-expanded", "false");
      opener.focus({ preventScroll: true });
    }
    opener = null;
  }

  function bindDrawers(header) {
    var scrim = make('<div class="ds-scrim"></div>');
    doc.body.appendChild(scrim);
    scrim.addEventListener("click", closeDrawer);
    var nav = drawerEl("nav");
    if (header && nav) {
      var menu = make('<button type="button" class="k-iconbtn k-menu" aria-expanded="false" aria-label="' + L("Abrir el menú", "Open menu") + '">' + icon("menu") + "</button>");
      header.prepend(menu);
      menu.addEventListener("click", function () { openDrawer("nav", menu); });
      swipeToClose(nav);
    }
    var sheet = drawerEl("sheet");
    var title = doc.querySelector("#comp-detail-view > div, #preview-detail-view > div");
    if (sheet && title) {
      var label = sheet.id === "comp-toc" ? L("Índice y descarga", "Contents and download") : L("Secciones y formato", "Sections and format");
      var btn = make('<button type="button" class="rpt-sheet-open" aria-expanded="false">' + icon("list-tree", "icon-md") + "<span>" + label + "</span></button>");
      title.after(btn);
      btn.addEventListener("click", function () { openDrawer("sheet", btn); });
      sheet.addEventListener("click", function (e) {
        if (SMALL.matches && e.target.closest("[data-go]")) closeDrawer();
      });
    }
    doc.addEventListener("keydown", function (e) { if (e.key === "Escape") closeDrawer(); });
    SMALL.addEventListener("change", closeDrawer);
  }

  /** El menú sigue al dedo y se cierra por distancia o por velocidad. */
  function swipeToClose(nav) {
    var x0 = 0, y0 = 0, t0 = 0, dx = 0, on = false, locked = false;
    nav.addEventListener("touchstart", function (e) {
      if (root.getAttribute("data-drawer") !== "nav" || e.touches.length !== 1) return;
      x0 = e.touches[0].clientX; y0 = e.touches[0].clientY; t0 = e.timeStamp; dx = 0; on = true; locked = false;
    }, { passive: true });
    nav.addEventListener("touchmove", function (e) {
      if (!on) return;
      var mx = e.touches[0].clientX - x0, my = e.touches[0].clientY - y0;
      if (!locked) {
        if (Math.abs(my) > 10 && Math.abs(my) > Math.abs(mx)) { on = false; return; }
        if (Math.abs(mx) < 10) return;
        locked = true;
      }
      dx = Math.min(0, mx);
      nav.style.transition = "none";
      nav.style.transform = "translateX(" + dx + "px)";
    }, { passive: true });
    function end(e) {
      if (!on) return;
      on = false;
      nav.style.transition = "";
      nav.style.transform = "";
      var v = Math.abs(dx) / Math.max(1, e.timeStamp - t0);
      if (dx < -nav.offsetWidth * 0.35 || (dx < -24 && v > 0.4)) closeDrawer();
    }
    nav.addEventListener("touchend", end);
    nav.addEventListener("touchcancel", end);
  }

  /* ---------------- Barra lateral ---------------- */
  function dressNav() {
    var nav = doc.querySelector("[data-app-nav]");
    if (!nav) return;
    var list = nav.querySelector(":scope > .overflow-y-auto");
    var foot = nav.querySelector(":scope > .mt-auto");
    if (list) {
      list.setAttribute("data-nav-list", "");
      var fade = function () {
        var top = list.scrollTop > 4, end = list.scrollTop + list.clientHeight < list.scrollHeight - 4;
        list.setAttribute("data-more", top && end ? "both" : end ? "end" : top ? "start" : "none");
      };
      list.addEventListener("scroll", fade, { passive: true });
      new ResizeObserver(fade).observe(list);
      var cur = list.querySelector('[aria-current="page"]');
      if (cur) {
        var c = cur.getBoundingClientRect(), b = list.getBoundingClientRect();
        if (c.bottom > b.bottom - 36) list.scrollTop += c.bottom - b.bottom + 60;
      }
      fade();
    }
    if (foot) {
      foot.setAttribute("data-nav-foot", "");
      var links = foot.querySelector(".border-t");
      if (links) {
        links.setAttribute("data-nav-links", "");
        var about = make('<a class="flex items-center rounded-lg text-on-surface-variant hover:text-primary" href="settings.html#about">' + icon("info") + "<span>" + L("Acerca de", "About") + "</span></a>");
        links.insertBefore(about, links.lastElementChild);
      }
    }
  }

  /* ---------------- Tooltips ---------------- */
  function bindTips() {
    var tip = make('<div class="k-tip" aria-hidden="true"></div>');
    var timer = 0, lastHide = 0, cur = null;
    doc.body.appendChild(tip);
    function textFor(el) {
      if (el.hasAttribute("data-tip")) return el.getAttribute("data-tip");
      if (el.closest("[data-nav-links]") || (root.classList.contains("sidebar-collapsed") && !SMALL.matches && el.closest("[data-app-nav]"))) {
        var s = el.querySelector("span");
        return s ? s.textContent.trim() : "";
      }
      if (el.matches(".ios-switch, .k-iconbtn, [data-app-header] button, [data-app-header] a")) return el.getAttribute("aria-label") || "";
      return "";
    }
    function show(el) {
      var txt = textFor(el);
      if (!txt) return;
      // un title nativo saldría encima del nuestro
      if (el.title) el.removeAttribute("title");
      cur = el;
      var warm = Date.now() - lastHide < 300;
      clearTimeout(timer);
      timer = setTimeout(function () {
        tip.textContent = txt;
        tip.classList.toggle("now", warm);
        var r = el.getBoundingClientRect(), t = tip.getBoundingClientRect(), w = tip.offsetWidth, h = tip.offsetHeight;
        var side = el.closest("[data-nav-list]");
        var x = side ? r.right + 10 : r.left + r.width / 2 - w / 2;
        var y = side ? r.top + r.height / 2 - h / 2 : r.bottom + 8 + h > innerHeight ? r.top - h - 8 : r.bottom + 8;
        tip.style.left = Math.max(8, Math.min(x, innerWidth - w - 8)) + "px";
        tip.style.top = y + "px";
        tip.style.transformOrigin = side ? "0 50%" : y > r.top ? "50% 0" : "50% 100%";
        tip.classList.add("on");
      }, warm ? 0 : 450);
    }
    function hide() {
      clearTimeout(timer);
      if (tip.classList.contains("on")) lastHide = Date.now();
      tip.classList.remove("on");
      cur = null;
    }
    var SEL = "[data-tip], [data-app-nav] a, .ios-switch, [data-app-header] button, [data-app-header] a";
    doc.addEventListener("pointerover", function (e) {
      if (e.pointerType !== "mouse") return;
      var el = e.target.closest(SEL);
      if (el === cur) return;
      hide();
      if (el) show(el);
    });
    doc.addEventListener("focusin", function (e) {
      var el = e.target.closest(SEL);
      if (el && el.matches(":focus-visible")) show(el);
    });
    ["focusout", "pointerdown", "keydown", "scroll"].forEach(function (n) { doc.addEventListener(n, hide, true); });
  }

  /* ---------------- Ayuda de la página ---------------- */
  function bindHelp(header) {
    var d = PAGES[page()];
    var box = header && header.lastElementChild;
    if (!d || !box || !HTMLElement.prototype.showPopover) return;
    var btn = make('<button type="button" class="k-iconbtn" popovertarget="k-help" aria-label="' + L("Qué es esta página", "What is this page") + '">' + icon("circle-question-mark") + "</button>");
    var pop = make('<div id="k-help" class="k-pop" popover role="dialog" aria-labelledby="k-help-t"><h2 id="k-help-t"></h2><p></p><a href="help-center.html"></a></div>');
    pop.querySelector("h2").textContent = pageName(page());
    pop.querySelector("p").textContent = L(d[2], d[3]);
    pop.querySelector("a").textContent = L("Abrir el centro de ayuda", "Open the help center");
    box.prepend(btn);
    doc.body.appendChild(pop);
    pop.addEventListener("beforetoggle", function (e) {
      if (e.newState !== "open") return;
      var r = btn.getBoundingClientRect(), w = Math.min(340, innerWidth - 24);
      var left = Math.max(12, Math.min(r.right - w, innerWidth - w - 12));
      pop.style.left = left + "px";
      pop.style.top = r.bottom + 8 + "px";
      pop.style.setProperty("--k-ox", r.left + r.width / 2 - left + "px");
    });
  }

  /* ---------------- Buscador ---------------- */
  var pal = null;
  function norm(s) { return String(s || "").toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, ""); }

  function staticItems() {
    var out = [];
    Object.keys(PAGES).forEach(function (p) {
      if (CONTEXTUAL.indexOf(p) >= 0) return;
      out.push({ cat: "page", icon: PAGES[p][0], title: pageName(p), sub: L(PAGES[p][2], PAGES[p][3]), href: p });
    });
    out.push({ cat: "act", icon: "sun-moon", title: L("Cambiar entre claro y oscuro", "Switch between light and dark"), run: function () { DarkSpear.applyTheme(DarkSpear.theme() === "dark" ? "light" : "dark"); } });
    out.push({ cat: "act", icon: "languages", title: L("Cambiar a inglés", "Switch to Spanish"), run: function () { DarkSpear.applyLang(en() ? "es" : "en"); } });
    out.push({ cat: "act", icon: "palette", title: L("Elegir color de acento", "Choose accent colour"), href: "settings.html#accent" });
    out.push({ cat: "act", icon: "info", title: L("Acerca de Dark Spear", "About Dark Spear"), href: "settings.html#about" });
    return out;
  }

  function buildPalette() {
    var dlg = make('<dialog class="k-dlg k-pal" aria-label="' + L("Buscar", "Search") + '"><div class="k-card">' +
      '<div class="k-bar">' + icon("search") + '<input type="text" role="combobox" aria-expanded="true" aria-controls="k-list" aria-autocomplete="list" autocomplete="off" spellcheck="false"/>' +
      '<button type="button" class="k-iconbtn" data-x aria-label="' + L("Cerrar", "Close") + '">' + icon("x") + "</button></div>" +
      '<div class="k-chips" role="group" aria-label="' + L("Qué buscar", "What to search") + '"></div>' +
      '<ul class="k-list" id="k-list" role="listbox" aria-label="' + L("Resultados", "Results") + '"></ul></div></dialog>');
    doc.body.appendChild(dlg);
    var P = pal = { dlg: dlg, inp: dlg.querySelector("input"), list: dlg.querySelector("ul"), chips: dlg.querySelector(".k-chips"), items: staticItems(), res: [], i: 0, cat: "all", loaded: false };
    P.inp.placeholder = DarkSpear.t("search.placeholder") !== "search.placeholder" ? DarkSpear.t("search.placeholder") : L("Buscar páginas y hallazgos…", "Search pages and findings…");
    P.inp.addEventListener("input", function () { P.i = 0; drawPalette(); });
    P.inp.addEventListener("keydown", function (e) {
      if (e.key === "ArrowDown" || e.key === "ArrowUp") {
        e.preventDefault();
        if (!P.res.length) return;
        P.i = (P.i + (e.key === "ArrowDown" ? 1 : -1) + P.res.length) % P.res.length;
        mark(true);
      } else if (e.key === "Enter") {
        e.preventDefault();
        go(P.res[P.i]);
      }
    });
    P.list.addEventListener("pointermove", function (e) {
      var li = e.target.closest("[data-i]");
      if (li && +li.dataset.i !== P.i) { P.i = +li.dataset.i; mark(false); }
    });
    P.list.addEventListener("click", function (e) {
      var li = e.target.closest("[data-i]");
      if (li) go(P.res[+li.dataset.i]);
    });
    P.chips.addEventListener("click", function (e) {
      var b = e.target.closest("button");
      if (!b) return;
      P.cat = b.dataset.cat; P.i = 0;
      drawPalette();
      P.inp.focus();
    });
    dlg.addEventListener("click", function (e) { if (e.target === dlg) dlg.close(); });
    dlg.querySelector("[data-x]").addEventListener("click", function () { dlg.close(); });
  }

  function matches(P) {
    var q = norm(P.inp.value).split(/\s+/).filter(Boolean);
    return P.items.map(function (x) {
      var t = norm(x.title), all = t + " " + norm(x.sub) + " " + norm(x.key);
      if (!q.every(function (w) { return all.indexOf(w) >= 0; })) return null;
      return { x: x, s: !q.length ? 0 : t.indexOf(q[0]) === 0 ? 0 : t.indexOf(q[0]) > 0 ? 1 : 2 };
    }).filter(Boolean).sort(function (a, b) { return a.s - b.s; }).map(function (r) { return r.x; });
  }

  function drawPalette() {
    var P = pal, all = matches(P);
    var cats = [["all", L("Todo", "All")], ["find", L("Hallazgos", "Findings")], ["page", L("Páginas", "Pages")], ["act", L("Acciones", "Actions")]];
    P.chips.innerHTML = cats.map(function (c) {
      var n = c[0] === "all" ? all.length : all.filter(function (x) { return x.cat === c[0]; }).length;
      return '<button type="button" class="k-chip" data-cat="' + c[0] + '" aria-pressed="' + (P.cat === c[0]) + '">' + c[1] + "<b>" + n + "</b></button>";
    }).join("");
    P.res = all.filter(function (x) { return P.cat === "all" || x.cat === P.cat; }).slice(0, 60);
    P.list.innerHTML = P.res.length ? '<span class="k-sheet" aria-hidden="true"></span>' + P.res.map(function (x, i) {
      return '<li class="k-row" role="option" id="k-o' + i + '" data-i="' + i + '">' + icon(x.icon) + "<span><strong>" + esc(x.title) + "</strong>" + (x.sub ? "<small>" + esc(x.sub) + "</small>" : "") + "</span>" + (x.tag ? '<em data-sev="' + esc(x.sev) + '">' + esc(x.tag) + "</em>" : "") + "</li>";
    }).join("") : '<li class="k-empty" role="option" aria-disabled="true">' +
      (P.cat === "find" && !P.items.some(function (x) { return x.cat === "find"; })
        ? L("Todavía no hay hallazgos. Aparecerán aquí al terminar un análisis.", "No findings yet. They will appear here once a scan finishes.")
        : L("Nada coincide con esa búsqueda. Prueba con menos palabras.", "Nothing matches that search. Try fewer words.")) + "</li>";
    drawIcons();
    mark(false);
  }

  function mark(scroll) {
    var P = pal, rows = P.list.querySelectorAll("[data-i]"), sheet = P.list.querySelector(".k-sheet");
    rows.forEach(function (li, i) { li.setAttribute("aria-selected", String(i === P.i)); });
    var el = rows[P.i];
    P.inp.setAttribute("aria-activedescendant", el ? el.id : "");
    if (!el || !sheet) return;
    sheet.style.height = el.offsetHeight + "px";
    sheet.style.transform = "translateY(" + el.offsetTop + "px)";
    if (scroll) el.scrollIntoView({ block: "nearest" });
  }

  function go(x) {
    if (!x) return;
    pal.dlg.close();
    if (x.run) { x.run(); return; }
    location.href = x.href;
  }

  function openPalette() {
    closeDrawer();
    if (!pal) buildPalette();
    if (pal.dlg.open) return;
    pal.inp.value = ""; pal.i = 0; pal.cat = "all";
    pal.dlg.showModal();
    pal.inp.focus();
    drawPalette();
    if (pal.loaded || !window.DarkSpearLive) return;
    pal.loaded = true;
    DarkSpearLive.loadFindings().then(function (list) {
      var sev = { critical: "exec.sevCritical", high: "exec.sevHigh", medium: "exec.sevMedium", low: "exec.sevLow", info: "exec.sevInfo" };
      var rank = Object.keys(sev);
      var items = (list || []).map(function (f) {
        var s = String(f.severity || "info").toLowerCase();
        return { cat: "find", icon: "bug", title: f.title || f.id, sub: [f.id, f.asset].filter(Boolean).join(" · "), key: s, sev: s, tag: DarkSpear.t(sev[s] || sev.info), href: DarkSpearLive.findingHref(f) };
      }).sort(function (a, b) { return rank.indexOf(a.sev) - rank.indexOf(b.sev); });
      pal.items = items.concat(pal.items);
      if (pal.dlg.open) drawPalette();
    }).catch(function () { pal.loaded = false; });
  }

  function bindSearch(header) {
    var old = header && header.querySelector("input");
    if (old) {
      var label = old.getAttribute("placeholder") || L("Buscar", "Search");
      var mac = /Mac|iPhone|iPad/.test(navigator.platform || "");
      var pill = make('<button type="button" class="k-search" aria-haspopup="dialog">' + icon("search") + "<span>" + esc(label) + '</span><kbd class="k-kbd">' + (mac ? "⌘K" : "Ctrl K") + "</kbd></button>");
      old.parentElement.replaceWith(pill);
      pill.addEventListener("click", openPalette);
    }
    doc.addEventListener("keydown", function (e) {
      var typing = /^(INPUT|TEXTAREA|SELECT)$/.test((e.target && e.target.tagName) || "") || (e.target && e.target.isContentEditable);
      if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === "k") { e.preventDefault(); openPalette(); }
      else if (e.key === "/" && !typing && !e.ctrlKey && !e.metaKey) { e.preventDefault(); openPalette(); }
    });
  }

  /* ---------------- Pestañas líquidas ---------------- */
  function liquid(box) {
    var pill = make('<span class="k-pill" aria-hidden="true"></span>');
    box.classList.add("k-tabs");
    box.prepend(pill);
    function place() {
      var b = box.querySelector('[aria-pressed="true"]');
      if (!b || !b.offsetWidth) return;
      pill.style.width = b.offsetWidth + "px";
      pill.style.transform = "translateX(" + b.offsetLeft + "px)";
      if (!box.classList.contains("ready")) requestAnimationFrame(function () { requestAnimationFrame(function () { box.classList.add("ready"); }); });
    }
    new MutationObserver(place).observe(box, { subtree: true, attributes: true, attributeFilter: ["aria-pressed"] });
    new ResizeObserver(place).observe(box);
    place();
  }

  function bindFormat() {
    var sel = doc.getElementById("fmt");
    if (!sel) return;
    var names = [["HTML", L("Un solo fichero que se abre en cualquier navegador, sin conexión.", "A single file that opens in any browser, offline.")],
      ["JSON", L("Los datos en bruto, para otra herramienta.", "Raw data, for another tool.")],
      ["PDF", L("Abre el diálogo de impresión: elige «Guardar como PDF».", "Opens the print dialog: choose “Save as PDF”.")]];
    var box = make('<div role="group" aria-label="' + esc(DarkSpear.t("preview.format")) + '"></div>');
    var note = make('<p class="font-body-sm text-body-sm text-on-surface-variant mt-sm" aria-live="polite"></p>');
    [0, 2, 1].forEach(function (i) {
      var b = make('<button type="button" aria-pressed="' + (sel.selectedIndex === i) + '">' + names[i][0] + "</button>");
      b.addEventListener("click", function () {
        sel.selectedIndex = i;
        box.querySelectorAll("button").forEach(function (o) { o.setAttribute("aria-pressed", String(o === b)); });
        note.textContent = names[i][1];
      });
      box.appendChild(b);
    });
    note.textContent = names[sel.selectedIndex][1];
    sel.parentElement.hidden = true;
    sel.parentElement.after(box, note);
    liquid(box);
  }

  /* ---------------- Ajustes: acento y Acerca de ---------------- */
  var ACCENTS = [["blue", "#0078d4", "Azul", "Blue"], ["crimson", "#c80a1e", "Carmesí", "Crimson"], ["cyan", "#1b7191", "Cian", "Cyan"], ["violet", "#6848d8", "Violeta", "Violet"], ["emerald", "#0d7556", "Esmeralda", "Emerald"], ["amber", "#935700", "Ámbar", "Amber"], ["graphite", "#4a5868", "Grafito", "Graphite"]];

  function applyAccent(name) {
    if (name === "blue") { root.removeAttribute("data-accent"); store("ds-accent", null); }
    else { root.setAttribute("data-accent", name); store("ds-accent", name); }
  }

  function bindSettings() {
    var light = doc.getElementById("settings-theme-light"), es = doc.getElementById("settings-lang-es");
    if (!light || !es) return;
    liquid(light.parentElement);
    liquid(es.parentElement);
    light.parentElement.style.alignSelf = es.parentElement.style.alignSelf = "flex-start";

    var row = make('<div id="accent" class="flex flex-col gap-sm scroll-mt-4"><span class="font-label-md text-on-surface-variant">' + L("Color de acento", "Accent colour") + '</span><div class="k-accents" role="group" aria-label="' + L("Color de acento", "Accent colour") + '"></div><p class="font-body-sm text-on-surface-variant">' + L("Cambia la consola. El informe conserva siempre los colores de Dark Spear.", "Changes the console. The report always keeps the Dark Spear colours.") + "</p></div>");
    var box = row.querySelector(".k-accents"), now = root.getAttribute("data-accent") || "blue";
    ACCENTS.forEach(function (a) {
      var name = L(a[2], a[3]);
      var b = make('<button type="button" style="--sw:' + a[1] + '" aria-label="' + name + '" data-tip="' + name + '" aria-pressed="' + (a[0] === now) + '">' + icon("check", "icon-sm") + "</button>");
      b.addEventListener("click", function () {
        applyAccent(a[0]);
        box.querySelectorAll("button").forEach(function (o) { o.setAttribute("aria-pressed", String(o === b)); });
      });
      box.appendChild(b);
    });
    light.closest("section").appendChild(row);

    var link = function (href, ic, text) { return '<li><a href="' + href + '" target="_blank" rel="noopener noreferrer">' + icon(ic, "icon-sm") + text + "</a></li>"; };
    var about = make('<section id="about" class="glass-panel rounded-xl p-lg flex flex-col gap-md max-w-3xl scroll-mt-4"><h3 class="font-headline-md text-on-surface flex items-center gap-sm">' + icon("info", "text-primary") + "<span>" + L("Acerca de", "About") + '</span></h3><div class="k-about"><img src="vendor/logo.png" alt=""/><div>' +
      '<p class="font-headline-md text-on-surface">Dark Spear</p><p class="font-body-md text-on-surface-variant mt-xs">' +
      L("Consola para auditorías de seguridad autorizadas: del alcance al informe, con aprobación humana en cada acción sensible.", "Console for authorized security audits: from scope to report, with human approval for every sensitive action.") + "</p>" +
      '<p class="font-body-md text-on-surface mt-sm">' + L("Creado por", "Created by") + " <strong>Yoandy Ramírez Delgado</strong></p><ul>" +
      link("https://github.com/heindall92/dark_spear", "code-xml", L("Código", "Source")) + link("https://www.linkedin.com/in/yoandyrd92/", "briefcase", "LinkedIn") + link("https://yoandyramirez.com", "globe", L("Portafolio", "Portfolio")) + "</ul></div></div>" +
      '<p class="font-body-sm text-on-surface-variant">' + L("Licencia MIT. Úsala solo en sistemas propios o con autorización escrita.", "MIT licence. Use it only on your own systems or with written authorization.") + "</p>" +
      '<p class="font-body-sm text-on-surface-variant">' + L("Incluye", "Includes") + " Lucide (ISC), Chart.js (MIT), Tailwind CSS (MIT), Inter " + L("y", "and") + " JetBrains Mono (OFL), " + L("y componentes adaptados de", "and components adapted from") + " Pin UI (MIT).</p></section>");
    var danger = doc.getElementById("panic-btn");
    var last = danger && danger.closest("section");
    if (last) last.before(about); else light.closest("section").parentElement.appendChild(about);
    if (/^#(about|accent)$/.test(location.hash)) requestAnimationFrame(function () { doc.querySelector(location.hash).scrollIntoView({ block: "start" }); });
    window.addEventListener("hashchange", closeDrawer);
  }

  /* ---------------- Foto de perfil: soltar o pegar ---------------- */
  function bindPhotoDrop() {
    var inp = doc.getElementById("profile-photo");
    if (!inp) return;
    var zone = inp.closest(".flex.items-center.gap-md");
    if (!zone) return;
    zone.classList.add("k-drop");
    var depth = 0;
    function take(files) {
      var f = Array.prototype.find.call(files || [], function (x) { return /^image\/(png|jpeg|webp)$/.test(x.type); });
      if (!f) {
        if (window.DarkSpearExport) DarkSpearExport.toast(L("Usa una imagen PNG, JPG o WebP", "Use a PNG, JPG or WebP image"));
        return;
      }
      var dt = new DataTransfer();
      dt.items.add(f);
      inp.files = dt.files;
      inp.dispatchEvent(new Event("change", { bubbles: true }));
    }
    zone.addEventListener("dragenter", function (e) { e.preventDefault(); depth++; zone.classList.add("over"); });
    zone.addEventListener("dragover", function (e) { e.preventDefault(); });
    zone.addEventListener("dragleave", function () { if (--depth <= 0) { depth = 0; zone.classList.remove("over"); } });
    zone.addEventListener("drop", function (e) { e.preventDefault(); depth = 0; zone.classList.remove("over"); take(e.dataTransfer.files); });
    doc.addEventListener("paste", function (e) { if (e.clipboardData && e.clipboardData.files.length) take(e.clipboardData.files); });
    var help = zone.querySelector("p");
    if (help) {
      help.removeAttribute("data-i18n");
      help.textContent = L("Suelta aquí una imagen, pégala o elígela. Se queda en este navegador.", "Drop an image here, paste it or choose one. It stays in this browser.");
    }
  }

  /* i18n.js va delante y ya ha traducido la página cuando esto corre */
  doc.addEventListener("DOMContentLoaded", function () {
    if (!window.DarkSpear) return;
    var header = doc.querySelector("[data-app-header]");
    dressNav();
    bindSearch(header);
    bindHelp(header);
    bindDrawers(header);
    bindSettings();
    bindFormat();
    bindPhotoDrop();
    bindTips();
    drawIcons();
  });
})();
