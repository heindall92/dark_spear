/**
 * Ficha de hallazgo y plan de remediación: qué es, qué gravedad tiene, qué hacer y para cuándo.
 * Task Card y Calendar Card: Adapted from Pin UI (MIT), sin dependencias.
 * Los pasos marcados se guardan en este navegador; no cambian el estado que lleva el motor.
 */
(function (global) {
  "use strict";
  var KEY = "ds-tasks", DAY = 864e5, HOUR = 36e5;

  function en() { return DarkSpear.lang() === "en"; }
  function L(es, english) { return en() ? english : es; }
  function icon(n) { return '<i data-lucide="' + n + '" aria-hidden="true"></i>'; }
  function draw() { if (global.lucide) lucide.createIcons(); }
  function when(ms, opts) { return new Intl.DateTimeFormat(en() ? "en-GB" : "es-ES", opts).format(ms); }
  function calmMotion() { return matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth"; }
  function dayKey(ms) { var d = new Date(ms); return d.getFullYear() + "-" + (d.getMonth() + 1) + "-" + d.getDate(); }

  function load() {
    try { return JSON.parse(localStorage.getItem(KEY)) || {}; } catch (e) { return {}; }
  }
  function taskKey(f, scan) { return (scan || "") + "|" + (f.fingerprint || f.id || f.title); }

  /** Un hallazgo visto como tarea: pasos, los que ya están hechos y la fecha límite de su severidad. */
  function toTask(f, ctx) {
    var d = DarkSpearDossier.enrich(f), found = ctx.toMs(f.created_at);
    var done = load()[taskKey(f, ctx.scanId)] || [];
    done = done.filter(function (i) { return i < d.steps.length; });
    return {
      f: f, d: d, sev: d.severity, done: done, ready: done.length === d.steps.length,
      due: found && d.severity !== "info" ? found + d.slaHours * HOUR : null
    };
  }
  function tick(task, i, on, ctx) {
    var all = load(), set = task.done.filter(function (x) { return x !== i; });
    if (on) set.push(i);
    task.done = set;
    task.ready = set.length === task.d.steps.length;
    if (set.length) all[taskKey(task.f, ctx.scanId)] = set; else delete all[taskKey(task.f, ctx.scanId)];
    try { localStorage.setItem(KEY, JSON.stringify(all)); } catch (e) { /* sin almacenamiento: vale para esta visita */ }
  }
  function isLate(task) { return !task.ready && task.due && task.due < Date.now(); }

  function span(ms) {
    var h = Math.max(1, Math.floor(Math.abs(ms) / HOUR));
    return h < 48 ? h + " h" : Math.floor(h / 24) + L(" días", " days");
  }
  function dueText(task) {
    if (task.ready) return L("Listo para comprobar", "Ready to verify");
    if (!task.due) return L("Sin plazo", "No deadline");
    var left = task.due - Date.now();
    return left < 0 ? L("Venció hace " + span(left), span(left) + " overdue") : L("Quedan " + span(left), span(left) + " left");
  }
  function dueTone(task) {
    if (task.ready) return "done";
    return isLate(task) ? "late" : task.due && task.due - Date.now() < 2 * DAY ? "soon" : "calm";
  }

  /* ---------------- Tareas ---------------- */
  function progressHtml(task) {
    var n = task.d.steps.length;
    return '<span class="fx-prog" data-prog><span class="fx-track"><i style="transform:scaleX(' + (n ? task.done.length / n : 0) + ')"></i></span>' +
      "<b>" + task.done.length + L(" de ", " of ") + n + "</b></span>";
  }
  function stepsHtml(task, esc) {
    return '<ol class="fx-steps">' + task.d.steps.map(function (s, i) {
      return '<li><label><input type="checkbox" data-step="' + i + '"' + (task.done.indexOf(i) > -1 ? " checked" : "") + "/><span>" + esc(s) + "</span></label></li>";
    }).join("") + "</ol>";
  }
  function againHtml(task, ctx) {
    return '<p class="fx-ready" data-ready' + (task.ready ? "" : " hidden") + ">" + icon("circle-check") + "<span>" +
      L("Todo hecho. Vuelve a escanear para comprobar que ya no aparece.", "All done. Scan again to check it is gone.") +
      '</span><a class="ds-btn small" href="' + ctx.esc(ctx.scanUrl) + '">' + L("Volver a escanear", "Scan again") + "</a></p>";
  }
  function refresh(box, task) {
    var p = box.querySelector("[data-prog]"), r = box.querySelector("[data-ready]"), d = box.querySelector("[data-due]");
    p.querySelector("i").style.transform = "scaleX(" + task.done.length / task.d.steps.length + ")";
    p.querySelector("b").textContent = task.done.length + L(" de ", " of ") + task.d.steps.length;
    r.hidden = !task.ready;
    if (d) { d.textContent = dueText(task); d.setAttribute("data-due", dueTone(task)); }
  }

  /* ---------------- Calendario de plazos ---------------- */
  function calendarHtml(tasks, month, picked, ctx) {
    var y = month.getFullYear(), m = month.getMonth(), first = (new Date(y, m, 1).getDay() + 6) % 7, total = new Date(y, m + 1, 0).getDate();
    var by = {}, today = dayKey(Date.now()), html = "";
    tasks.forEach(function (t) { if (t.due && !t.ready) (by[dayKey(t.due)] = by[dayKey(t.due)] || []).push(t); });
    for (var w = 0; w < 7; w++) html += '<span class="fx-wd" aria-hidden="true">' + when(new Date(2024, 0, 1 + w), { weekday: "narrow" }) + "</span>";
    for (var b = 0; b < first; b++) html += "<span></span>";
    for (var day = 1; day <= total; day++) {
      var at = new Date(y, m, day), k = dayKey(at), due = by[k], cls = k === today ? ' data-today=""' : "";
      if (!due) { html += '<span class="fx-day"' + cls + ">" + day + "</span>"; continue; }
      var label = when(at, { day: "numeric", month: "long" }) + ": " + due.length + (due.length === 1 ? L(" plazo", " deadline") : L(" plazos", " deadlines"));
      html += '<button type="button" class="fx-day" data-day="' + k + '" data-sev="' + due[0].sev + '" aria-pressed="' + (picked === k) + '" aria-label="' + ctx.esc(label) + '"' + cls + ">" + day +
        "<i>" + (due.length > 1 ? due.length : "") + "</i></button>";
    }
    return '<header><h2 aria-live="polite">' + when(month, { month: "long", year: "numeric" }) + '</h2><span class="fx-nav">' +
      '<button type="button" data-month="-1" aria-label="' + L("Mes anterior", "Previous month") + '">' + icon("chevron-left") + "</button>" +
      '<button type="button" data-month="1" aria-label="' + L("Mes siguiente", "Next month") + '">' + icon("chevron-right") + "</button></span></header>" +
      '<div class="fx-grid">' + html + "</div>" +
      '<p class="ds-sub">' + L("Cada marca es una fecha límite. Tócala para ver qué vence ese día.", "Each mark is a deadline. Tap it to see what is due that day.") + "</p>";
  }

  /* ---------------- Plan de remediación ---------------- */
  function plan(root, findings, ctx) {
    var esc = ctx.esc, info = findings.filter(function (f) { return String(f.severity).toLowerCase() === "info"; }).length;
    var tasks = findings.map(function (f) { return toTask(f, ctx); }).filter(function (t) { return t.sev !== "info"; });
    tasks.sort(function (a, b) { return (a.due || Infinity) - (b.due || Infinity) || ctx.worstFirst(a.f, b.f); });
    var filter = "open", day = null, opened = {}, next = tasks.filter(function (t) { return !t.ready && t.due; })[0];
    var month = new Date(next ? next.due : Date.now());
    month = new Date(month.getFullYear(), month.getMonth(), 1);
    if (!tasks.length) {
      root.innerHTML = '<div class="ds-card fx-none">' + icon("circle-check") + "<h2>" + L("Nada pendiente de arreglar", "Nothing left to fix") + '</h2><p class="ds-sub">' +
        L("Este análisis no tiene hallazgos abiertos que corregir.", "This scan has no open findings to fix.") + "</p></div>";
      return draw();
    }
    opened[taskKey(tasks[0].f, ctx.scanId)] = true;
    root.innerHTML = '<div class="ds-stats" data-sum></div><div class="ds-cols fx-cols"><div class="ds-stack"><div class="ds-bar"><div class="sev-filter" data-filter role="group" aria-label="' +
      L("Filtrar tareas", "Filter tasks") + '"></div></div><div class="fx-list" data-list></div></div><aside class="ds-card fx-cal" data-cal></aside></div>';
    var $ = function (n) { return root.querySelector("[data-" + n + "]"); };

    function pick(kind) {
      return tasks.filter(function (t) { return kind === "late" ? isLate(t) : kind === "ready" ? t.ready : !t.ready; });
    }
    function drawSum() {
      var steps = 0, done = 0, late = pick("late").length;
      tasks.forEach(function (t) { steps += t.d.steps.length; done += t.done.length; });
      var soon = pick("open").filter(function (t) { return t.due && t.due >= Date.now(); })[0];
      $("sum").innerHTML = "<dl><div><dt>" + L("Por arreglar", "To fix") + "</dt><dd><b>" + pick("open").length + "</b>" + L("de ", "of ") + tasks.length + "</dd></div>" +
        "<div" + (late ? ' data-late=""' : "") + "><dt>" + L("Fuera de plazo", "Overdue") + "</dt><dd><b>" + late + "</b></dd></div>" +
        "<div><dt>" + L("Próximo plazo", "Next deadline") + "</dt><dd><b>" + (soon ? when(soon.due, { day: "numeric", month: "short" }) : "—") + "</b></dd></div>" +
        "<div><dt>" + L("Pasos hechos", "Steps done") + "</dt><dd><b>" + done + "</b>" + L("de ", "of ") + steps + "</dd></div></dl>";
    }
    function drawFilter() {
      $("filter").innerHTML = (day ? '<button type="button" data-kind="' + filter + '" aria-pressed="true">' + L("Vencen el ", "Due ") + when(dayDate(), { day: "numeric", month: "short" }) + icon("x") + "</button>" : "") +
        [["open", L("Por arreglar", "To fix")], ["late", L("Fuera de plazo", "Overdue")], ["ready", L("Listas", "Ready")]].map(function (x) {
          return '<button type="button" data-kind="' + x[0] + '" aria-pressed="' + (!day && filter === x[0]) + '">' + x[1] + "<b>" + pick(x[0]).length + "</b></button>";
        }).join("");
    }
    function dayDate() { var p = day.split("-"); return new Date(+p[0], p[1] - 1, +p[2]); }
    function drawCal() { $("cal").innerHTML = calendarHtml(tasks, month, day, ctx); draw(); }
    function drawList() {
      var rows = day ? tasks.filter(function (t) { return t.due && !t.ready && dayKey(t.due) === day; }) : pick(filter);
      $("list").innerHTML = rows.map(function (t) {
        var k = taskKey(t.f, ctx.scanId);
        return '<details class="fx-task" data-sev="' + t.sev + '" data-i="' + tasks.indexOf(t) + '"' + (opened[k] ? " open" : "") + "><summary>" +
          '<span class="fx-main"><b>' + esc(t.f.title || "—") + '</b><span class="fc-asset">' + esc(t.f.asset || "—") + "</span></span>" +
          '<span class="fx-meta"><span class="chip" data-sev="' + t.sev + '">' + esc(ctx.sevName(t.sev)) + '</span><span class="fx-due" data-due="' + dueTone(t) + '">' + dueText(t) + "</span>" +
          progressHtml(t) + "</span>" + icon("chevron-down") + '</summary><div class="fx-body">' + stepsHtml(t, esc) + againHtml(t, ctx) +
          '<a class="ds-link" href="' + esc(ctx.href(t.f)) + '">' + L("Abrir la ficha", "Open the finding") + "</a></div></details>";
      }).join("") || '<p class="ds-card ds-sub">' + (filter === "late" ? L("Nada fuera de plazo.", "Nothing overdue.") : filter === "ready" ? L("Aún no hay tareas con todos los pasos hechos.", "No task has every step done yet.") : L("Todas las tareas tienen los pasos hechos. Están en «Listas».", "Every task has its steps done. See “Ready”.")) + "</p>";
      if (info && !day && filter === "open") {
        $("list").insertAdjacentHTML("beforeend", '<p class="ds-sub">' + info + L(info === 1 ? " informativo no entra en el plan: no hay nada que corregir." : " informativos no entran en el plan: no hay nada que corregir.",
          info === 1 ? " informational finding is left out: there is nothing to fix." : " informational findings are left out: there is nothing to fix.") + "</p>");
      }
      draw();
    }
    root.addEventListener("click", function (e) {
      var b = e.target.closest("button");
      if (!b) return;
      if (b.dataset.month) {
        month = new Date(month.getFullYear(), month.getMonth() + +b.dataset.month, 1);
        drawCal();
        root.querySelector('[data-month="' + b.dataset.month + '"]').focus();
      } else if (b.dataset.day || b.dataset.kind) {
        day = b.dataset.day && b.dataset.day !== day ? b.dataset.day : null;
        if (b.dataset.kind) filter = b.dataset.kind;
        drawFilter(); drawCal(); drawList();
        var back = root.querySelector(b.dataset.day ? '[data-day="' + b.dataset.day + '"]' : '[data-kind="' + filter + '"]');
        if (back) back.focus({ preventScroll: true });
        // en el móvil el calendario va encima de las tareas
        if (b.dataset.day && innerWidth < 1100) $("filter").scrollIntoView({ block: "start", behavior: calmMotion() });
      }
    });
    root.addEventListener("change", function (e) {
      var box = e.target.closest(".fx-task");
      if (!box || !e.target.dataset.step) return;
      var t = tasks[box.dataset.i];
      tick(t, +e.target.dataset.step, e.target.checked, ctx);
      // la tarea acabada se queda a la vista hasta cambiar de filtro: moverla al marcar despista
      refresh(box, t); drawSum(); drawFilter(); drawCal();
    });
    root.addEventListener("toggle", function (e) {
      if (e.target.matches(".fx-task")) opened[taskKey(tasks[e.target.dataset.i].f, ctx.scanId)] = e.target.open;
    }, true);
    drawSum(); drawFilter(); drawCal(); drawList();
  }

  /* ---------------- Ficha de hallazgo ---------------- */
  var CVSS_WORDS = {
    AV: [["Desde dónde", "From where"], { N: ["Internet", "Internet"], A: ["Red contigua", "Adjacent network"], L: ["Acceso local", "Local access"], P: ["Acceso físico", "Physical access"] }],
    AC: [["Dificultad", "Difficulty"], { L: ["Baja", "Low"], H: ["Alta", "High"] }],
    PR: [["Permisos previos", "Privileges needed"], { N: ["Ninguno", "None"], L: ["Básicos", "Low"], H: ["Altos", "High"] }],
    C: [["Confidencialidad", "Confidentiality"], { H: ["Alto", "High"], L: ["Bajo", "Low"], N: ["Sin impacto", "None"] }],
    I: [["Integridad", "Integrity"], { H: ["Alto", "High"], L: ["Bajo", "Low"], N: ["Sin impacto", "None"] }],
    A: [["Disponibilidad", "Availability"], { H: ["Alto", "High"], L: ["Bajo", "Low"], N: ["Sin impacto", "None"] }]
  };
  function two(p) { return p ? L(p[0], p[1]) : "—"; }
  function rows(list) {
    return '<dl class="fx-rows">' + list.map(function (r) { return "<div><dt>" + r[0] + "</dt><dd>" + r[1] + "</dd></div>"; }).join("") + "</dl>";
  }
  function gauge(value, max, sev) {
    return '<span class="fx-gauge" data-sev="' + sev + '" role="img" aria-label="' + value + L(" de ", " of ") + max + '"><i style="width:' + Math.min(100, value / max * 100) + '%"></i></span>';
  }
  function severityHtml(d, esc) {
    if (d.fair) {
      return "<h2>" + L("Riesgo de esta auditoría", "Risk of this audit") + '</h2><p class="fx-score"><b>' + d.fair.risk + "</b>/ 100 · " + L("grado ", "grade ") + esc(d.fair.grade) + "</p>" + gauge(d.fair.risk, 100, d.severity) +
        rows([[L("Exposición", "Exposure"), d.fair.exposure], [L("Amenaza", "Threat"), d.fair.threat], [L("Impacto", "Impact"), d.fair.impact]].map(function (r) { return [r[0], r[1] == null ? "—" : esc(r[1])]; })) +
        '<p class="ds-sub">' + L("No es CVSS. Sirve para ordenar los hallazgos de este análisis.", "Not CVSS. Use it to order the findings of this scan.") + "</p>";
    }
    var m = d.cvss.metrics || {};
    return "<h2>" + L("Gravedad", "Severity") + '</h2><p class="fx-score"><b>' + d.cvss.score.toFixed(1) + "</b>/ 10 · CVSS 3.1</p>" + gauge(d.cvss.score, 10, d.severity) +
      rows(Object.keys(CVSS_WORDS).filter(function (k) { return m[k]; }).map(function (k) { return [two(CVSS_WORDS[k][0]), two(CVSS_WORDS[k][1][m[k]])]; })) +
      '<code class="fx-vector">' + esc(d.cvss.vector) + "</code>";
  }
  /** El texto técnico llega en bloques «título + cuerpo»; el que repite la evidencia no se vuelve a pintar. */
  function storyHtml(d, esc) {
    return String(d.narrative).split("\n\n").map(function (b) {
      var cut = b.indexOf("\n"), head = cut > 0 && cut < 70 ? b.slice(0, cut) : "", body = head ? b.slice(cut + 1) : b;
      if (!body.trim() || (d.engineDescription && body.trim() === d.engineDescription.trim())) return "";
      return (head ? "<h3>" + esc(head) + "</h3>" : "") + "<p>" + esc(body) + "</p>";
    }).join("");
  }
  function chips(list, esc) {
    return '<span class="fx-chips">' + list.filter(Boolean).map(function (x) { return '<span class="chip">' + esc(x) + "</span>"; }).join("") + "</span>";
  }
  function fold(title, sub, body) {
    return '<details class="ds-card fx-fold"><summary><span><b>' + title + '</b><span class="ds-sub">' + sub + "</span></span>" + icon("chevron-down") + "</summary><div>" + body + "</div></details>";
  }
  function governanceHtml(d, ctx) {
    var g = d.gov, esc = ctx.esc, say = function (x) { return esc(DarkSpearDossier.loc(x)); };
    return rows([
      [L("RGPD", "GDPR"), chips(d.gdpr, esc)], ["ISO 27001", chips(d.iso.concat(g.iso).filter(function (x, i, a) { return a.indexOf(x) === i; }), esc)], ["NIST CSF 2.0", chips(d.nist, esc)],
      ["ENS", say(g.ens) || esc(d.ens)], ["NIS2", say(g.nis2) || esc(d.nis2)],
      [L("Obligación legal", "Legal duty"), say(g.obligation)], [L("Base legal", "Legal basis"), say(g.legalBase)],
      [L("Techo de sanción", "Sanction ceiling"), "<strong>" + esc(ctx.sanctionTier(g.sanction.art)) + "</strong> · " + say(g.sanction)],
      [L("Qué vería la AEPD", "What the DPA would see"), say(g.aepd)],
      [L("Coste de cerrarlo", "Cost to fix"), say(g.costFix)], [L("Coste si acaba en incidente", "Cost as an incident"), say(g.costIncident)],
      ["0–30 " + L("días", "days"), say(g.plan30)], ["30–60 " + L("días", "days"), say(g.plan60)], ["60–90 " + L("días", "days"), say(g.plan90)]
    ]) + '<p class="ds-sub">' + L("Los techos son el máximo de la norma, no una multa calculada.", "Ceilings are the legal maximum, not a calculated fine.") + "</p>";
  }

  function finding(root, f, ctx) {
    var t = toTask(f, ctx), d = t.d, esc = ctx.esc, q = ctx.scanId ? "?scan=" + encodeURIComponent(ctx.scanId) : "", st = ctx.statusOf(f), calm = t.sev === "info";
    root.className = "ds-stack fx-finding";
    root.innerHTML =
      '<div><a class="ds-back" href="vulnerabilities.html' + q + '">' + icon("arrow-left") + L("Hallazgos del análisis", "Findings of this scan") + "</a></div>" +
      '<header class="ds-card fx-head" data-sev="' + t.sev + '"><div class="fx-tags"><span class="chip" data-sev="' + t.sev + '">' + esc(ctx.sevName(t.sev)) + '</span><span class="fc-st" data-tone="' + st[0] + '">' + icon(st[1]) + esc(st[2]) + "</span><span class=\"ds-sub\">" + esc(f.id || "") + " · " + esc(ctx.ago(f.created_at)) + "</span></div>" +
      "<h1>" + esc(f.title || L("Hallazgo", "Finding")) + '</h1><p class="fx-asset"><code>' + esc(f.asset || "—") + '</code><button type="button" data-copy aria-label="' + L("Copiar dirección", "Copy address") + '">' + icon("copy") + "</button></p>" +
      '<div class="fx-act">' + (calm ? "" : '<a class="ds-btn main" href="#fx-plan">' + icon("list-checks") + L("Cómo arreglarlo", "How to fix it") + "</a>") +
      '<a class="ds-btn" href="attack-graph.html' + q + '">' + icon("share-2") + L("Ver en el grafo", "See in the graph") + "</a></div><div data-scopes></div></header>" +
      '<div class="ds-cols fx-cols"><div class="ds-stack">' +
      '<section class="ds-card fx-text"><h2>' + L("En pocas palabras", "In short") + "</h2><p>" + esc(d.exec) + "</p></section>" +
      '<section class="ds-card" id="fx-plan" tabindex="-1"><header><div><h2>' + (calm ? L("Qué revisar", "What to check") : L("Cómo arreglarlo", "How to fix it")) + '</h2><p>' + L("Lo que marques se guarda en este navegador.", "What you tick is saved in this browser.") + "</p></div>" + progressHtml(t) + "</header>" + stepsHtml(t, esc) + againHtml(t, ctx) + "</section>" +
      '<section class="ds-card fx-text"><h2>' + L("Qué se ha encontrado", "What was found") + "</h2>" +
      (d.engineDescription ? '<pre class="fx-proof">' + esc(d.engineDescription) + "</pre>" : "") + storyHtml(d, esc) +
      '<p class="fx-refs">' + d.refs.map(function (r) { return '<a class="ds-link" href="' + esc(r.href) + '" target="_blank" rel="noopener noreferrer">' + esc(r.label) + "</a>"; }).join("") + "</p></section>" +
      fold(L("Cumplimiento", "Compliance"), L("RGPD, ISO 27001, NIST, ENS y NIS2", "GDPR, ISO 27001, NIST, ENS and NIS2"), governanceHtml(d, ctx)) +
      '</div><aside class="ds-stack">' +
      (calm ? "" : '<section class="ds-card"><h2>' + L("Plazo", "Deadline") + '</h2><p class="fx-score"><b class="fx-due" data-due="' + dueTone(t) + '">' + dueText(t) + "</b></p>" +
        rows([[L("Fecha límite", "Due date"), t.due ? when(t.due, { day: "numeric", month: "long", year: "numeric" }) : "—"], [L("Plazo por severidad", "Time allowed"), d.slaLabel]]) +
        '<a class="ds-link" href="remediation-plan.html' + q + '">' + L("Ver el plan completo", "See the full plan") + "</a></section>") +
      '<section class="ds-card">' + severityHtml(d, esc) + "</section>" +
      '<section class="ds-card"><h2>' + L("Clasificación", "Classification") + "</h2>" +
      rows([["MITRE ATT&amp;CK", '<a href="mitre.html' + (q || "?scan=program") + '">' + d.mitre.map(function (m) { return esc(m.id + " " + m.name); }).join("<br>") + "</a>"], ["CWE", d.cwe.map(esc).join("<br>")], ["OWASP", esc(d.owasp)], ["Kill Chain", '<a href="kill-chain.html' + q + '">' + esc(ctx.stageName(d.kill)) + "</a>"]]) + "</section></aside></div>";
    var box = root.querySelector("#fx-plan");
    box.addEventListener("change", function (e) {
      tick(t, +e.target.dataset.step, e.target.checked, ctx);
      refresh(box, t);
      var due = root.querySelector("aside .fx-due");
      if (due) { due.textContent = dueText(t); due.setAttribute("data-due", dueTone(t)); }
    });
    root.querySelector('[href="#fx-plan"]')?.addEventListener("click", function (e) { e.preventDefault(); toPlan(); });
    root.querySelector("[data-copy]").addEventListener("click", function () {
      var b = this;
      navigator.clipboard.writeText(f.asset || "").then(function () {
        b.innerHTML = icon("check"); b.setAttribute("aria-label", L("Copiada", "Copied")); draw();
        setTimeout(function () { b.innerHTML = icon("copy"); b.setAttribute("aria-label", L("Copiar dirección", "Copy address")); draw(); }, 1600);
      }).catch(function () { /* sin permiso de portapapeles: el texto se puede seleccionar */ });
    });
    function toPlan() {
      box.scrollIntoView({ block: "start", behavior: calmMotion() });
      box.focus({ preventScroll: true });
    }
    draw();
    if (location.hash === "#fx-plan") toPlan();
  }

  global.DarkSpearFix = { finding: finding, plan: plan };
})(window);
