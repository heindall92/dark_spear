/**
 * Compara dos escaneos del mismo objetivo: qué es nuevo, qué sigue y qué ya no aparece.
 * diff() no toca la página, así que se prueba sola.
 */
(function (global) {
  "use strict";
  function L(es, en) { return global.DarkSpear && DarkSpear.lang() === "en" ? en : es; }
  function icon(n) { return '<i data-lucide="' + n + '" aria-hidden="true"></i>'; }
  function status(f) { return String((f && f.status) || "proposed").toLowerCase(); }
  function closed(f) { return /^(remediated|verified|closed)$/.test(status(f)); }

  function clean(s) { return String(s || "").toLowerCase().replace(/\s+/g, " ").trim(); }
  function assetKey(a) { return clean(a).replace(/^https?:\/\//, "").replace(/\/+$/, ""); }
  function titleKey(f) { return clean(f.title) + "|" + assetKey(f.asset); }
  /** Versiones, días y porcentajes cambian entre escaneos sin que cambie el fallo; puertos e IP no se tocan. */
  function looseKey(f) {
    return titleKey(f).replace(/(^|[^\d.])\d+(?:\.\d+){1,2}(?!\.?\d)(?=[^|]*\|)/g, "$1#").replace(/\d+ ?(d[ií]as?|days?|%)/g, "# $1");
  }

  /**
   * Empareja en tres pasadas, de la más segura a la más flexible; cada hallazgo se usa una sola vez.
   * Los rechazados no cuentan como hallazgos, pero sí evitan llamar «nuevo» o «arreglado» a algo ya visto.
   */
  function diff(before, after) {
    var olds = (before || []).slice(), news = (after || []).slice(), pairs = [];
    [function (f) { return f.fingerprint ? clean(f.fingerprint) : ""; }, titleKey, looseKey].forEach(function (key) {
      var pool = {};
      olds.forEach(function (f) { var k = key(f); if (k) (pool[k] = pool[k] || []).push(f); });
      news = news.filter(function (f) {
        var hit = pool[key(f)], old = hit && hit.shift();
        if (!old) return true;
        olds.splice(olds.indexOf(old), 1);
        pairs.push([old, f]);
        return false;
      });
    });
    var out = { fresh: [], same: [], gone: [], dismissed: 0 };
    news.forEach(function (f) { if (status(f) !== "rejected" && !closed(f)) out.fresh.push({ f: f }); });
    olds.forEach(function (f) { if (status(f) !== "rejected" && !closed(f)) out.gone.push({ f: f }); });
    pairs.forEach(function (p) {
      var a = p[0], b = p[1], wasOpen = status(a) !== "rejected" && !closed(a);
      if (status(b) === "rejected") { if (wasOpen) out.dismissed++; }
      else if (closed(b)) { if (wasOpen) out.gone.push({ f: a }); }
      else if (closed(a)) out.fresh.push({ f: b, back: true });
      else out.same.push({ f: b, was: clean(a.severity) !== clean(b.severity) ? clean(a.severity) : "" });
    });
    return out;
  }

  function n(k, one, many) { return k + " " + (k === 1 ? one : many); }
  function headline(d) {
    var gone = d.gone.length, fresh = d.fresh.length, bad = d.fresh.filter(function (x) { return /^(critical|high)$/.test(clean(x.f.severity)); }).length;
    if (!gone && !fresh) return d.same.length ? L("Todo sigue igual", "Nothing has changed") : L("Ninguno tiene hallazgos abiertos", "Neither has open findings");
    if (bad) return n(bad, L("hallazgo nuevo es grave", "new finding is serious"), L("hallazgos nuevos son graves", "new findings are serious"));
    var left = gone ? n(gone, L("ya no aparece", "is gone"), L("ya no aparecen", "are gone")) : "";
    var right = fresh ? n(fresh, L("es nuevo", "is new"), L("son nuevos", "are new")) : "";
    return left && right ? left + L(" y ", " and ") + right : left || right;
  }
  /** Motivos por los que «ya no aparece» podría no significar «arreglado». */
  function doubts(a, b, finished) {
    var out = [];
    if (!finished(b)) out.push(L("el escaneo actual no terminó", "the current scan did not finish"));
    if (!finished(a)) out.push(L("el anterior no terminó", "the earlier scan did not finish"));
    if (clean(a.scope) !== clean(b.scope)) out.push(L("el alcance es distinto", "the scope is different"));
    if (a.use_ai != null && b.use_ai != null && a.use_ai !== b.use_ai) out.push(L("uno usó IA y el otro no", "one used AI and the other did not"));
    return out;
  }

  /* ---------------- Página ---------------- */
  function page(root, ctx) {
    var esc = ctx.esc, all = [], runs = [], view = "", turn = 0;
    var $ = function (k) { return root.querySelector("[data-" + k + "]"); };
    ctx.runs.then(function (list) {
      list = list || [];
      var by = {};
      list.forEach(function (r) { (by[r.key] = by[r.key] || []).push(r); });
      all = Object.keys(by).map(function (k) { return by[k]; }).filter(function (g) { return g.length > 1; });
      if (!all.length) return none(list);
      var want = ctx.params.get("scan"), lone = want && !all.some(has(want)) && list.filter(function (r) { return r.id === want; })[0];
      runs = all.filter(has(want))[0] || all[0];
      root.innerHTML = '<div class="ds-card cmp-pick"><label class="ds-field"><span>' + L("Objetivo", "Target") + '</span><select class="fluent-input" data-target></select></label>' +
        '<label class="ds-field"><span>' + L("Anterior", "Earlier") + '</span><select class="fluent-input" data-before></select></label>' +
        '<label class="ds-field"><span>' + L("Actual", "Current") + '</span><select class="fluent-input" data-now></select></label></div>' +
        (lone ? '<p class="ds-note">' + esc(ctx.name(lone)) + L(" solo tiene un escaneo; se muestra otro objetivo.", " has only one scan; showing another target.") + "</p>" : "") +
        '<div data-out class="ds-stack" aria-live="polite"></div>';
      $("target").innerHTML = all.map(function (g, i) { return '<option value="' + i + '"' + (g === runs ? " selected" : "") + ">" + esc(ctx.name(g[0])) + " · " + esc(g[0].target || g[0].key) + "</option>"; }).join("");
      fill(want, ctx.params.get("with"));
      $("target").onchange = function () { runs = all[this.value]; fill(); };
      $("now").onchange = function () { fill(this.value, $("before").value); };
      $("before").onchange = function () { draw(); };
    }).catch(function () { none([]); });

    function has1(id) { return function (r) { return r.id === id; }; }
    function has(id) { return function (g) { return g.some(has1(id)); }; }
    function none(list) {
      root.innerHTML = '<div class="ds-card fx-none">' + icon("git-compare") + "<h2>" + L("Hacen falta dos escaneos del mismo objetivo", "You need two scans of the same target") + '</h2><p class="ds-sub">' +
        (list.length ? L("Vuelve a escanear uno de los que ya tienes y aquí verás qué ha cambiado.", "Scan one of your targets again and you will see what changed here.") : L("Lanza el primero y repítelo cuando hayas arreglado algo.", "Run the first one and repeat it once you have fixed something.")) +
        '</p><a class="ds-btn main" href="' + (list.length ? "active-scans.html" : "start-engagement.html") + '">' + (list.length ? L("Ver escaneos", "See scans") : L("Nuevo escaneo", "New scan")) + "</a></div>";
      global.lucide && lucide.createIcons();
    }
    function option(r) { return '<option value="' + esc(r.id) + '">' + esc(r.at ? ctx.when(r.at) : r.id) + (ctx.finished(r) ? "" : L(" (sin terminar)", " (unfinished)")) + "</option>"; }
    /** Sin elección manda el último que terminó: uno cortado a medias daría falsos arreglados. */
    function fill(now, before) {
      var older = runs.slice(0, -1);
      if (now === runs[runs.length - 1].id) { before = now; now = ""; }
      $("now").innerHTML = older.map(option).join("");
      $("now").value = older.some(has1(now)) ? now : (older.filter(ctx.finished)[0] || older[0]).id;
      var rest = runs.slice(runs.findIndex(has1($("now").value)) + 1);
      $("before").innerHTML = rest.map(option).join("");
      $("before").value = rest.some(has1(before)) ? before : (rest.filter(ctx.finished)[0] || rest[0]).id;
      draw();
    }
    function draw() {
      var mine = ++turn, b = runs.filter(has1($("now").value))[0], a = runs.filter(has1($("before").value))[0];
      history.replaceState(null, "", "compare.html?scan=" + encodeURIComponent(b.id) + "&with=" + encodeURIComponent(a.id));
      Promise.all([ctx.findings(a.id), ctx.findings(b.id)]).then(function (r) { if (mine === turn) paint(diff(r[0], r[1]), a, b); });
    }
    function paint(d, a, b) {
      var why = doubts(a, b, ctx.finished), open = function (list) { return ctx.sevCounts(list.map(function (x) { return x.f; })); };
      var was = open(d.gone.concat(d.same.map(function (x) { return { f: { severity: x.was || x.f.severity } }; }))), is = open(d.fresh.concat(d.same));
      var total = function (c) { return c.critical + c.high + c.medium + c.low + c.info; };
      var side = function (label, c, run) { return '<div><p><b>' + label + "</b><span>" + n(total(c), L("abierto", "open"), L("abiertos", "open")) + "</span></p>" + ctx.sevBar(c) + '<span class="ds-sub">' + esc(run.at ? ctx.when(run.at) : run.id) + "</span></div>"; };
      if (!d[view] || !d[view].length) view = ["fresh", "gone", "same"].filter(function (k) { return d[k].length; })[0] || "fresh";
      $("out").innerHTML = '<section class="ds-card cmp-sum"><h2>' + headline(d) + '</h2><div class="cmp-bars">' + side(L("Antes", "Before"), was, a) + side(L("Ahora", "Now"), is, b) + "</div>" +
        (d.dismissed ? '<p class="ds-sub">' + n(d.dismissed, L("se descartó como falso positivo y no cuenta.", "was dismissed as a false positive and is left out."), L("se descartaron como falsos positivos y no cuentan.", "were dismissed as false positives and are left out.")) + "</p>" : "") + "</section>" +
        (why.length ? '<p class="ds-note cmp-note">' + icon("triangle-alert") + "<span>" + L("No des nada por arreglado todavía: ", "Do not treat anything as fixed yet: ") + why.join(", ") + ".</span></p>" : "") +
        '<div class="sev-filter" role="group" aria-label="' + L("Qué ver", "What to show") + '">' + [["fresh", L("Nuevos", "New")], ["same", L("Siguen", "Still there")], ["gone", L("Ya no aparecen", "Gone")]].map(function (x) {
          return '<button type="button" data-view="' + x[0] + '">' + x[1] + "<b>" + d[x[0]].length + "</b></button>";
        }).join("") + '</div><div class="fc-list" data-cards></div>';
      root.querySelectorAll("[data-view]").forEach(function (btn) { btn.onclick = function () { view = btn.dataset.view; cards(d, a, b, why); }; });
      cards(d, a, b, why);
    }
    function cards(d, a, b, why) {
      root.querySelectorAll("[data-view]").forEach(function (btn) { btn.setAttribute("aria-pressed", btn.dataset.view === view); });
      var lead = view === "gone" && d.gone.length && !why.length ? '<p class="ds-sub">' + L("El último escaneo no los ha vuelto a ver. Si no los arreglaste tú, compruébalos a mano.", "The latest scan did not see them again. If you did not fix them, check by hand.") + "</p>" : "";
      $("cards").innerHTML = lead + (d[view].slice().sort(function (x, y) { return ctx.worstFirst(x.f, y.f); }).map(function (x) {
        var f = Object.assign({}, x.f, { scan_id: (view === "gone" ? a : b).id });
        return DarkSpearFindings.cardHtml(f, {
          compact: true, status: view === "gone" ? ["done", "circle-check", L("Ya no aparece", "Gone")] : ctx.statusOf(f),
          note: x.back ? L("Ha vuelto", "It is back") : x.was ? L("Antes: ", "Was: ") + ctx.sevName(x.was) : ""
        });
      }).join("") || '<p class="ds-card ds-sub">' + { fresh: L("No hay hallazgos nuevos.", "No new findings."), same: L("Ninguno se repite.", "None is repeated."), gone: L("Todo lo de antes sigue ahí.", "Everything from before is still there.") }[view] + "</p>");
      global.lucide && lucide.createIcons();
    }
  }

  /* ---------------- Informe ---------------- */
  function reportHtml(d, a, b, ctx) {
    var esc = ctx.esc, why = doubts(a, b, function () { return true; });
    var rows = function (list, label) {
      return list.map(function (x) {
        return "<tr><td>" + label + "</td><td>" + esc(x.f.title || "—") + "</td><td>" + esc(ctx.sevName(x.f.severity)) + "</td></tr>";
      }).join("");
    };
    return '<div class="rpt-evo"><h3>' + L("Evolución desde el escaneo anterior", "Changes since the previous scan") + "</h3><p>" +
      L("Comparado con el escaneo del ", "Compared with the scan of ") + esc(ctx.when(a.at)) + ": " +
      n(d.fresh.length, L("nuevo", "new"), L("nuevos", "new")) + ", " + n(d.same.length, L("sigue abierto", "still open"), L("siguen abiertos", "still open")) + L(" y ", " and ") + n(d.gone.length, L("ya no aparece", "no longer seen"), L("ya no aparecen", "no longer seen")) + "." +
      (why.length ? " " + L("Los dos escaneos no son equivalentes: ", "The two scans are not equivalent: ") + why.join(", ") + "." : "") + "</p>" +
      (d.fresh.length || d.gone.length ? '<div class="rpt-inv-wrap"><table class="rpt-inv"><thead><tr><th>' + L("Cambio", "Change") + "</th><th>" + L("Título", "Title") + "</th><th>" + L("Severidad", "Severity") + "</th></tr></thead><tbody>" +
        rows(d.fresh, L("Nuevo", "New")) + rows(d.gone, L("Ya no aparece", "No longer seen")) + "</tbody></table></div>" : "") + "</div>";
  }

  global.DarkSpearCompare = { diff: diff, page: page, reportHtml: reportHtml };
})(typeof window === "undefined" ? globalThis : window);
