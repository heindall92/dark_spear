(function () {
  var STORAGE = "ds-findings-inbox";
  var READ_KEY = "ds-findings-read";
  var TOKEN_KEY = "ds-engine-token";
  var URL_KEY = "ds-engine-url";
  var ENGINE_DEFAULT = "http://127.0.0.1:8420";

  function t(key, fallback) {
    if (window.DarkSpear && DarkSpear.t) {
      var v = DarkSpear.t(key);
      if (v && v !== key) return v;
    }
    return fallback;
  }

  function lang() {
    return (window.DarkSpear && DarkSpear.lang && DarkSpear.lang()) || localStorage.getItem("ds-lang") || "es";
  }

  function fingerprint(title, asset) {
    var blob = ((title || "") + " " + (asset || "")).toLowerCase();
    if ((/cookie|session/).test(blob) && /security|httponly|secure|low/.test(blob)) {
      return "cookie-session:" + (asset || "").toLowerCase();
    }
    var words = blob.replace(/[^a-z0-9]+/g, " ").trim().split(/\s+/)
      .filter(function (w) { return w.length > 3; })
      .sort()
      .slice(0, 6);
    if (words.length) return words.join("-");
    return blob.slice(0, 48) || "finding";
  }

  function isNoise(f) {
    if (!f || !f.title) return true;
    if (f.status === "rejected") return true;
    var blob = ((f.title || "") + " " + (f.description || "") + " " + (f.remediation || "")).toLowerCase();
    if (/ollama_missing_tool|invalid_json|empty_content|agent_error|json only|follow the json/.test(blob)) return true;
    if (f.tool === "(agent)" || f.verdict === "agent_error") return true;
    return false;
  }

  function loadLocal() {
    try { return JSON.parse(sessionStorage.getItem(STORAGE) || "[]"); }
    catch (e) { return []; }
  }

  function saveLocal(items) {
    sessionStorage.setItem(STORAGE, JSON.stringify(items));
  }

  function loadRead() {
    try { return JSON.parse(sessionStorage.getItem(READ_KEY) || "[]"); }
    catch (e) { return []; }
  }

  function saveRead(ids) {
    sessionStorage.setItem(READ_KEY, JSON.stringify(ids));
  }

  function merge(existing, incoming) {
    var byFp = {};
    existing.concat(incoming).forEach(function (f) {
      if (isNoise(f)) return;
      var fp = f.fingerprint || fingerprint(f.title, f.asset);
      var prev = byFp[fp];
      if (!prev || (f.created_at || 0) >= (prev.created_at || 0)) {
        byFp[fp] = Object.assign({}, f, { fingerprint: fp });
      }
    });
    return Object.keys(byFp).map(function (k) { return byFp[k]; })
      .sort(function (a, b) { return (b.created_at || 0) - (a.created_at || 0); })
      .filter(function (f, _i, arr) {
        var hasWaf = arr.some(function (x) {
          return /WAF activo:|WAF\/CDN identificado:/i.test((x && x.title) || "");
        });
        if (!hasWaf) return true;
        return !/Sin WAF\/CDN identificable/i.test((f && f.title) || "");
      });
  }

  function push(finding) {
    var items = merge(loadLocal(), [finding]);
    saveLocal(items);
    updateBell();
    return items;
  }

  function captureTokenFromUrl() {
    var params = new URLSearchParams(location.search);
    var token = params.get("token");
    if (token) sessionStorage.setItem(TOKEN_KEY, token);
  }

  function engineBase() {
    if (typeof window !== "undefined") {
      var port = window.location.port;
      if (port === "8080" || port === "8081") {
        return window.location.origin + "/bridge";
      }
    }
    return sessionStorage.getItem(URL_KEY) || ENGINE_DEFAULT;
  }

  function fetchEngine() {
    captureTokenFromUrl();
    var token = sessionStorage.getItem(TOKEN_KEY);
    function doFetch(t) {
      if (!t) return Promise.resolve(loadLocal());
      return fetch(engineBase() + "/findings/list", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Auditor-Token": t },
        body: "{}"
      }).then(function (res) {
        if (res.status === 401 || res.status === 403) {
          sessionStorage.removeItem(TOKEN_KEY);
          return fetch(engineBase() + "/session", { cache: "no-store" })
            .then(function (r) { return r.ok ? r.json() : null; })
            .then(function (data) {
              if (data && data.token) {
                sessionStorage.setItem(TOKEN_KEY, data.token);
                return doFetch(data.token);
              }
              return loadLocal();
            });
        }
        if (!res.ok) return loadLocal();
        return res.json();
      }).then(function (data) {
        var list = Array.isArray(data) ? data : (data && data.findings) || [];
        if (!Array.isArray(list)) list = [];
        // Respuesta OK del motor: si no hay hallazgos activos, vaciar inbox local
        // (tras borrar engagements las tarjetas/gráficas no deben resucitar datos viejos).
        if (!list.length) {
          updateBell();
          return loadLocal();
        }
        var merged = merge(loadLocal(), list);
        saveLocal(merged);
        updateBell();
        return merged;
      }).catch(function () {
        return loadLocal();
      });
    }
    if (token) return doFetch(token);
    return fetch(engineBase() + "/session", { cache: "no-store" })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (data) {
        if (data && data.token) {
          sessionStorage.setItem(TOKEN_KEY, data.token);
          return doFetch(data.token);
        }
        return loadLocal();
      })
      .catch(function () { return loadLocal(); });
  }

  function sevKey(severity) {
    var s = String(severity || "info").toLowerCase();
    if (s === "critical" || s === "high" || s === "medium" || s === "low" || s === "info") return s;
    return "info";
  }

  var SEV_ICON = { critical: "octagon-alert", high: "triangle-alert", medium: "shield-alert", low: "shield-minus", info: "info" };
  var SEV_LABEL = { critical: "Crítico", high: "Alto", medium: "Medio", low: "Bajo", info: "Info" };

  function safeId(f) {
    return escapeHtml(f.id || "");
  }

  /**
   * Ficha de un hallazgo. La usan el inicio, vulnerabilidades, críticos y avisos.
   * opts.compact quita la descripción; opts.unread la marca como nueva;
   * opts.status es [tono, icono, texto]; opts.note es una etiqueta corta.
   */
  function cardHtml(f, opts) {
    opts = opts || {};
    var sev = sevKey(f.severity);
    var cve = String(f.cve || ((f.title || "") + " " + (f.description || "")).match(/CVE-\d{4}-\d{4,7}/i) || "").toUpperCase();
    return '<a class="fc' + (opts.compact ? " compact" : "") + '" href="' + escapeHtml(hrefForFinding(f)) + '" data-sev="' + sev + '" data-finding-id="' + safeId(f) + '">' +
      '<span class="fc-ico" data-sev="' + sev + '"><i data-lucide="' + SEV_ICON[sev] + '"></i></span>' +
      '<span class="fc-main"><b>' + escapeHtml(f.title || "—") + "</b>" +
      '<span class="fc-asset">' + escapeHtml(f.asset || t("card.noAsset", "Sin activo")) + "</span>" +
      (!opts.compact && f.description ? '<span class="fc-text">' + escapeHtml(f.description) + "</span>" : "") + "</span>" +
      '<span class="fc-meta"><span class="chip" data-sev="' + sev + '">' + escapeHtml(t("notif." + sev, SEV_LABEL[sev])) + "</span>" +
      (opts.unread ? '<span class="chip" data-tone="live">' + escapeHtml(t("card.new", "Nuevo")) + "</span>" : "") +
      (opts.note ? '<span class="chip" data-tone="live">' + escapeHtml(opts.note) + "</span>" : "") +
      (cve ? '<span class="chip">' + escapeHtml(cve) + "</span>" : "") +
      (opts.status ? '<span class="fc-st" data-tone="' + opts.status[0] + '"><i data-lucide="' + opts.status[1] + '"></i>' + escapeHtml(opts.status[2]) + "</span>" : "") +
      "<time>" + escapeHtml(relativeTime(f.created_at)) + "</time></span></a>";
  }

  function escapeHtml(s) {
    return String(s || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function relativeTime(ts) {
    if (!ts) return "";
    ts = normalizeTs(ts) / 1000;
    if (!ts) return "";
    var sec = Math.max(0, Math.floor(Date.now() / 1000 - ts));
    var en = lang() === "en";
    if (sec < 60) return en ? "just now" : "ahora";
    if (sec < 3600) {
      var m = Math.floor(sec / 60);
      return en ? m + " min ago" : "hace " + m + " min";
    }
    if (sec < 86400) {
      var h = Math.floor(sec / 3600);
      return en ? h + " h ago" : "hace " + h + " h";
    }
    var d = Math.floor(sec / 86400);
    return en ? d + " d ago" : "hace " + d + " d";
  }

  function normalizeTs(ts) {
    if (ts == null || ts === "") return null;
    var n = Number(ts);
    if (!isFinite(n) || n <= 0) return null;
    return n < 1e12 ? n * 1000 : n;
  }

  function currentScanId() {
    try {
      return new URLSearchParams(location.search).get("scan") || "";
    } catch (e) {
      return "";
    }
  }

  function hrefForFinding(f, scanId) {
    if (!f) return "finding-detail.html";
    var sid = scanId || (f && (f.scan_id || f.engagement_dir || f.engagementId)) || currentScanId();
    var q = [];
    if (f.id) q.push("id=" + encodeURIComponent(f.id));
    else {
      var fp = f.fingerprint || fingerprint(f.title, f.asset);
      if (fp) q.push("fp=" + encodeURIComponent(fp));
    }
    if (sid) q.push("scan=" + encodeURIComponent(sid));
    return q.length ? "finding-detail.html?" + q.join("&") : "finding-detail.html";
  }

  function unreadCount(items) {
    var read = loadRead();
    return (items || loadLocal()).filter(function (f) {
      return read.indexOf(f.id) === -1;
    }).length;
  }

  function updateBell() {
    var n = unreadCount();
    document.querySelectorAll('[data-i18n-aria="aria.notifications"] .bg-error').forEach(function (dot) {
      dot.classList.toggle("hidden", n === 0);
    });
  }

  function markAllRead() {
    saveRead(loadLocal().map(function (f) { return f.id; }));
    document.querySelectorAll('.fc .chip[data-tone="live"]').forEach(function (el) { el.remove(); });
    updateBell();
  }

  function renderList(container, items, filter, statusOf) {
    if (!container) return;
    var list = items || loadLocal();
    var sevFilter = filter || "all";
    var visible = list.filter(function (f) {
      return sevFilter === "all" || sevKey(f.severity) === sevFilter;
    });
    var read = loadRead();
    container.innerHTML = "";
    if (!visible.length) {
      var empty = document.createElement("div");
      empty.className = "glass-panel rounded-lg p-lg text-center";
      empty.innerHTML =
        '<i data-lucide="bell" class="icon-lg text-outline mx-auto mb-sm"></i>' +
        '<p class="font-headline-md text-on-surface" data-i18n="notif.empty">' +
        escapeHtml(t("notif.empty", "Todavía no hay hallazgos")) + "</p>" +
        '<p class="font-body-sm text-on-surface-variant mt-xs" data-i18n="notif.emptyLead">' +
        escapeHtml(t("notif.emptyLead", "Los hallazgos únicos del engagement aparecen aquí. El ruido del agente no se notifica.")) +
        "</p>";
      container.appendChild(empty);
      if (window.lucide) lucide.createIcons();
      return;
    }
    container.classList.add("fc-list");
    container.innerHTML = visible.map(function (f) {
      return cardHtml(f, { unread: !statusOf && read.indexOf(f.id) === -1, status: statusOf && statusOf(f) });
    }).join("");
    if (window.lucide) lucide.createIcons();
  }

  function boot() {
    captureTokenFromUrl();
    updateBell();
    var list = document.getElementById("notif-list");
    fetchEngine().then(function (items) {
      updateBell();
      if (list) renderList(list, items, list.getAttribute("data-filter") || "all");
    });
  }

  window.DarkSpearFindings = {
    push: push,
    fetchEngine: fetchEngine,
    renderList: renderList,
    cardHtml: cardHtml,
    relativeTime: relativeTime,
    updateBell: updateBell,
    markAllRead: markAllRead,
    fingerprint: fingerprint,
    unreadCount: unreadCount,
    normalizeTs: normalizeTs,
    hrefForFinding: hrefForFinding,
    boot: boot
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
