/**
 * Modo demo: escaneos inventados para enseñar la consola sin motor.
 * Se entra con ?demo=1 y dura lo que la pestaña. Mientras está activo, ninguna petición sale hacia el motor.
 * La web pública (scripts/build-demo.py) marca <html data-demo-only>: siempre es demo y no se puede salir.
 * Va justo después de prefs-boot.js, antes de que nadie pida datos.
 */
(function () {
  "use strict";
  var FLAG = "ds-demo", STASH = "ds-demo-stash", DAY = 86400, doc = document, REPO = "https://github.com/heindall92/dark_spear";
  var only = doc.documentElement.hasAttribute("data-demo-only");
  var asked = only ? "1" : new URLSearchParams(location.search).get("demo");
  function L(es, en) { return localStorage.getItem("ds-lang") === "en" ? en : es; }

  /** Los datos reales de la pestaña (sesión, hallazgos leídos) se apartan al entrar y vuelven al salir. */
  function enter() {
    var kept = {};
    Object.keys(sessionStorage).forEach(function (k) {
      if (!/^ds-/.test(k)) return;
      kept[k] = sessionStorage.getItem(k);
      sessionStorage.removeItem(k);
    });
    sessionStorage.setItem(STASH, JSON.stringify(kept));
    sessionStorage.setItem(FLAG, String(Math.floor(Date.now() / 1000)));
  }
  function leave() {
    var kept = {};
    try { kept = JSON.parse(sessionStorage.getItem(STASH)) || {}; } catch (e) { /* nada que devolver */ }
    Object.keys(sessionStorage).forEach(function (k) { if (/^ds-/.test(k)) sessionStorage.removeItem(k); });
    Object.keys(kept).forEach(function (k) { sessionStorage.setItem(k, kept[k]); });
    try {
      var tasks = JSON.parse(localStorage.getItem("ds-tasks")) || {};
      Object.keys(tasks).forEach(function (k) { if (/^demo-/.test(k)) delete tasks[k]; });
      localStorage.setItem("ds-tasks", JSON.stringify(tasks));
    } catch (e) { /* sin tareas guardadas */ }
  }
  if (asked === "1" && !sessionStorage.getItem(FLAG)) enter();
  if (asked === "0" && sessionStorage.getItem(FLAG)) leave();
  if (/[?&]demo=/.test(location.search)) {
    var url = new URL(location.href);
    url.searchParams.delete("demo");
    history.replaceState(null, "", url);
  }
  var now = Number(sessionStorage.getItem(FLAG));
  if (!now) return;
  window.DarkSpearDemo = true;

  /* ---------------- Datos ---------------- */
  // clave: [id, severidad, activo, título ES, título EN, descripción ES, descripción EN, arreglo ES, arreglo EN]
  var WEB = "https://shop.demo.test", FINDINGS = {
    sqli: ["F-001", "critical", WEB + "/buscar?q=", "Inyección SQL en el buscador del catálogo", "SQL injection in the catalogue search",
      "El parámetro q se concatena en la consulta. La respuesta cambia de forma medible según una condición booleana.", "The q parameter is concatenated into the query. The response changes measurably with a boolean condition.",
      "Usar consultas parametrizadas y dar a la cuenta de la base de datos solo los permisos que necesita.", "Use parameterized queries and give the database account only the permissions it needs."],
    backup: ["F-009", "high", WEB + "/config.php.bak", "Copia de la configuración accesible sin autenticación", "Configuration backup reachable without authentication",
      "El servidor devuelve el fichero con el nombre y el usuario de la base de datos.", "The server returns the file, including the database name and user.",
      "Borrar la copia, bloquear las extensiones .bak y .old y cambiar las credenciales expuestas.", "Delete the backup, block .bak and .old extensions and rotate the exposed credentials."],
    login: ["F-002", "high", WEB + "/admin/login", "Login de administración sin límite de intentos", "Admin login without rate limiting",
      "Tras 50 intentos fallidos seguidos no hay bloqueo, espera ni CAPTCHA.", "After 50 failed attempts in a row there is no lockout, delay or CAPTCHA.",
      "Limitar los intentos por cuenta y por IP, y exigir un segundo factor.", "Limit attempts per account and per IP, and require a second factor."],
    xss: ["F-003", "high", WEB + "/contacto", "XSS reflejado en el formulario de contacto", "Reflected XSS in the contact form",
      "El campo asunto se devuelve en la página sin codificar.", "The subject field is returned in the page without encoding.",
      "Codificar la salida según el contexto y añadir una política CSP.", "Encode output for its context and add a CSP."],
    cookie: ["F-004", "medium", WEB, "Cookie de sesión sin HttpOnly ni SameSite", "Session cookie without HttpOnly or SameSite",
      "Set-Cookie: session=…; Path=/", "Set-Cookie: session=…; Path=/", "Añadir HttpOnly, Secure y SameSite=Lax.", "Add HttpOnly, Secure and SameSite=Lax."],
    tls: ["F-005", "medium", "shop.demo.test:443", "TLS 1.0 y 1.1 siguen activos", "TLS 1.0 and 1.1 still enabled",
      "El servidor acepta versiones de TLS retiradas en 2021.", "The server accepts TLS versions deprecated in 2021.", "Dejar solo TLS 1.2 y 1.3.", "Allow only TLS 1.2 and 1.3."],
    spf: ["F-006", "medium", "demo.test", "Dominio sin registro SPF ni DMARC", "Domain without SPF or DMARC records",
      "No hay TXT con v=spf1. Se puede suplantar el correo del dominio.", "There is no v=spf1 TXT record. Email from the domain can be spoofed.",
      "Publicar SPF con -all y DMARC con p=quarantine.", "Publish SPF with -all and DMARC with p=quarantine."],
    listing: ["F-007", "medium", WEB + "/uploads/", "Listado de directorio abierto en /uploads", "Open directory listing in /uploads",
      "Index of /uploads muestra 214 ficheros de clientes.", "Index of /uploads shows 214 customer files.", "Desactivar el listado y servir los ficheros con control de acceso.", "Disable listing and serve files behind access control."],
    repo: ["F-010", "medium", "github.com", "Repositorio público con nombres de servidores internos", "Public repository naming internal servers",
      "Un repositorio público en github.com contiene la plantilla de despliegue.", "A public repository on github.com contains the deployment template.",
      "Hacerlo privado y revisar el historial de cambios.", "Make it private and review its history."],
    server: ["F-008", "low", WEB, "Cabecera Server revela la versión de nginx", "Server header reveals the nginx version",
      "Server: nginx/1.18.0", "Server: nginx/1.18.0", "Activar server_tokens off.", "Set server_tokens off."],
    subs: ["F-011", "info", "demo.test", "4 subdominios en Certificate Transparency", "4 subdomains in Certificate Transparency",
      "Los certificados públicos muestran shop, api, vpn y pre.", "Public certificates list shop, api, vpn and pre.", "Retirar los que no se usen, empezando por pre.", "Retire the unused ones, starting with pre."],
    dc: ["F-101", "info", "10.20.0.10", "AD: Domain Controller probable en 10.20.0.10", "AD: Domain Controller probable at 10.20.0.10",
      "Dominio corp.demo.test. Kerberos, LDAP y SMB responden.", "Domain corp.demo.test. Kerberos, LDAP and SMB respond.", "Permitir el acceso solo desde las redes que lo necesitan.", "Allow access only from the networks that need it."],
    spn: ["F-102", "high", "corp.demo.test", "AD: 3 cuentas de servicio con SPN y contraseña antigua", "AD: 3 service accounts with SPN and an old password",
      "Las contraseñas tienen más de cuatro años.", "The passwords are more than four years old.", "Pasarlas a cuentas gMSA o usar contraseñas de 25 caracteres o más.", "Move them to gMSA or use passwords of 25 characters or more."],
    smb: ["F-103", "high", "10.20.0.21", "AD: SMB signing no obligatorio en 2 servidores", "AD: SMB signing not required on 2 servers",
      "FS01 y APP02 aceptan sesiones sin firmar.", "FS01 and APP02 accept unsigned sessions.", "Exigir la firma SMB por directiva de grupo.", "Require SMB signing through group policy."],
    laps: ["F-104", "medium", "corp.demo.test", "AD: LAPS sin desplegar en 18 equipos", "AD: LAPS not deployed on 18 computers",
      "Los equipos comparten la contraseña de administrador local.", "The computers share the local administrator password.", "Desplegar Windows LAPS y rotar la contraseña.", "Deploy Windows LAPS and rotate the password."],
    quota: ["F-105", "medium", "corp.demo.test", "AD: MachineAccountQuota permite unir equipos a cualquiera", "AD: MachineAccountQuota lets anyone join computers",
      "ms-DS-MachineAccountQuota conserva el valor de fábrica, 10.", "ms-DS-MachineAccountQuota keeps its default value, 10.", "Ponerlo a 0 y delegar el alta de equipos.", "Set it to 0 and delegate computer joins."],
    spool: ["F-106", "medium", "10.20.0.10", "AD: Print Spooler activo en el controlador de dominio", "AD: Print Spooler running on the domain controller",
      "El servicio no hace falta en un controlador de dominio.", "The service is not needed on a domain controller.", "Detener y deshabilitar el servicio.", "Stop and disable the service."],
    share: ["F-107", "low", "10.20.0.21", "AD: share Comun legible por todo el dominio", "AD: share Comun readable by the whole domain",
      "Contiene documentos de Recursos Humanos.", "It holds Human Resources documents.", "Restringir la lectura a los grupos que la usan.", "Restrict read access to the groups that use it."]
  };
  // qué vio cada escaneo; «fixed» son los que ya estaban cerrados y a los cuántos días
  var RUNS = [
    { id: "demo-shop-3", ago: 1, name: ["Tienda online", "Online shop"], target: WEB, scope: "*.demo.test", seen: ["sqli", "backup", "login", "cookie", "spf", "repo", "server", "subs"], fixed: { tls: 5, listing: 9 } },
    { id: "demo-ad-1", ago: 6, name: ["Red interna", "Internal network"], target: "corp.demo.test", scope: "10.20.0.0/24", seen: ["dc", "spn", "smb", "laps", "quota", "share"], fixed: { spool: 2 } },
    { id: "demo-shop-2", ago: 22, name: ["Tienda online", "Online shop"], target: WEB, scope: "*.demo.test", seen: ["sqli", "login", "xss", "cookie", "tls", "spf", "listing", "server", "subs"], fixed: {} },
    { id: "demo-shop-1", ago: 50, name: ["Tienda online", "Online shop"], target: WEB, scope: "*.demo.test", seen: ["login", "xss", "cookie", "tls", "spf", "listing", "server"], fixed: {} }
  ];

  function finding(run, key, i) {
    var f = FINDINGS[key], days = run.fixed[key], end = now - run.ago * DAY;
    var found = end - (days ? days * DAY : i * 5400), closed = days ? end : 0;
    var out = {
      id: f[0], fingerprint: "demo-" + key, severity: f[1], asset: f[2], title: L(f[3], f[4]), description: L(f[5], f[6]), remediation: L(f[7], f[8]),
      status: days ? "remediated" : "accepted", created_at: found, scan_id: run.id, engagement_dir: run.id
    };
    if (closed) out.updated_at = out.reviewed_at = out.remediated_at = closed;
    return out;
  }
  function findingsOf(run) { return run.seen.concat(Object.keys(run.fixed)).map(function (k, i) { return finding(run, k, i); }); }
  function runs() {
    return RUNS.map(function (r) {
      return {
        id: r.id, engagement_dir: r.id, name: L(r.name[0], r.name[1]), target: r.target, scope: r.scope, status: "done", active: false, use_ai: false,
        phase: 4, max_phase: 4, findings_count: findingsOf(r).length, started_at: now - r.ago * DAY - 7200
      };
    });
  }

  /* ---------------- En lugar del motor ---------------- */
  var realFetch = window.fetch.bind(window);
  function answer(path, body) {
    if (/\/session$/.test(path)) return { token: "demo" };
    if (/\/status$/.test(path)) return { active: false };
    if (/\/engagements\/list$/.test(path)) return { engagements: runs() };
    if (/\/engagements\/findings$/.test(path)) {
      var run = RUNS.filter(function (r) { return r.id === body.engagement_dir; })[0];
      return { findings: run ? findingsOf(run) : [] };
    }
    if (/\/findings\/list$/.test(path)) return { findings: findingsOf(RUNS[0]) };
    return { ok: false, error: "demo" };
  }
  window.fetch = function (input, init) {
    var to = new URL(String((input && input.url) || input), location.href);
    if (/^(data|blob):$/.test(to.protocol)) return realFetch(input, init);
    // el código del motor no se carga: su primera petición se queda sin respuesta
    if (/\/vendor\/engine\//.test(to.pathname)) return new Promise(function () {});
    if (to.origin === location.origin && /\.[a-z0-9]+$/i.test(to.pathname) && !(init && init.method === "POST")) return realFetch(input, init);
    var body = {};
    try { body = JSON.parse(init.body) || {}; } catch (e) { /* petición sin cuerpo */ }
    return Promise.resolve(new Response(JSON.stringify(answer(to.pathname, body)), { headers: { "Content-Type": "application/json" } }));
  };

  /* ---------------- Marca visible y pantallas que dependen del motor ---------------- */
  function make(html) { var t = doc.createElement("template"); t.innerHTML = html.trim(); return t.content.firstChild; }
  function icon(n) { return '<i data-lucide="' + n + '" aria-hidden="true"></i>'; }
  function say(text) { if (window.DarkSpearExport) DarkSpearExport.toast(text); }

  function badge() {
    var slot = doc.querySelector("[data-app-header] [data-help-slot]");
    if (!slot) return;
    slot.before(make('<a class="ds-demo" href="' + (only ? REPO : "index.html?demo=0") + '" data-tip="' + L("Los datos son inventados", "The data is made up") + '"><b>Demo</b><span>' + (only ? L("Código", "Code") : L("Salir", "Exit")) + "</span></a>"));
    doc.documentElement.setAttribute("data-demo", "");
  }
  function pastScans() {
    var rows = doc.getElementById("active-scans-history");
    if (!rows) return;
    rows.innerHTML = runs().map(function (r) {
      return "<tr><td><b>" + r.name + "</b><br/><code>" + r.target + "</code></td><td>done</td><td>4/4</td><td>" +
        new Date(r.started_at * 1000).toLocaleString(L("es-ES", "en-GB"), { dateStyle: "medium", timeStyle: "short" }) + '</td><td><div class="ds-demo-acts"><span hidden data-delete-scan="' + r.id + '"></span></div></td></tr>';
    }).join("");
    doc.getElementById("active-scans-empty").hidden = true;
    doc.getElementById("active-scans-live").hidden = false;
    doc.querySelector(".ds-running").hidden = true;
  }
  function launch() {
    var form = doc.getElementById("start-form"), note = doc.getElementById("engine-banner");
    if (!form) return;
    note.hidden = false;
    note.innerHTML = L("Puedes rellenar el formulario, pero la demo no lanza escaneos. ", "You can fill in the form, but the demo does not launch scans. ") +
      '<a class="ds-link" href="' + REPO + '#readme" target="_blank" rel="noopener noreferrer">' + L("Cómo instalar Dark Spear", "How to install Dark Spear") + "</a>";
    form.addEventListener("submit", function (e) {
      e.preventDefault();
      say(L("La demo no lanza escaneos", "The demo does not launch scans"));
    });
  }
  function session() {
    var idle = doc.getElementById("engine-idle");
    if (!idle) return;
    var p = idle.querySelectorAll("p"), link = idle.querySelector("a");
    [[p[0], L("La demo no tiene sesión en vivo", "The demo has no live session")],
      [p[1], L("Aquí se sigue un escaneo mientras corre y se aprueban las acciones sensibles. Hace falta el motor.", "This is where you follow a running scan and approve sensitive actions. It needs the engine.")]].forEach(function (x) {
      x[0].removeAttribute("data-i18n");
      x[0].textContent = x[1];
    });
    link.href = "active-scans.html";
    link.innerHTML = icon("radar") + "<span>" + L("Ver los escaneos de ejemplo", "See the sample scans") + "</span>";
    doc.querySelectorAll("#engine-toolbar button").forEach(function (b) { b.disabled = true; });
  }
  function noPanic() {
    var b = doc.getElementById("panic-btn");
    if (b) b.disabled = true;
  }
  // antes que ui-kit.js, que viste las filas y dibuja los iconos
  doc.addEventListener("DOMContentLoaded", function () { badge(); pastScans(); launch(); session(); noPanic(); });
})();
