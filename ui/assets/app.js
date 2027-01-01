"use strict";
(function () {
  var root = document.documentElement;
  try {
    var saved = localStorage.getItem("vw-theme");
    if (saved === "dark" || saved === "light") root.setAttribute("data-theme", saved);
  } catch (e) { /* private mode */ }

  function all(sel) { return Array.prototype.slice.call(document.querySelectorAll(sel)); }
  function byId(id) { return document.getElementById(id); }

  document.addEventListener("DOMContentLoaded", function () {
    var theme = byId("theme");
    if (theme) theme.addEventListener("click", function () {
      var dark = root.getAttribute("data-theme")
        ? root.getAttribute("data-theme") === "dark"
        : !window.matchMedia("(prefers-color-scheme: light)").matches;
      var next = dark ? "light" : "dark";
      root.setAttribute("data-theme", next);
      try { localStorage.setItem("vw-theme", next); } catch (e) { /* private mode */ }
    });

    // the token arrives after the #, which browsers do not send; post it and remove it from the address
    var form = byId("login");
    if (form && location.hash.length > 1) {
      byId("token").value = location.hash.slice(1);
      history.replaceState(null, "", location.pathname);
      var code = byId("code");
      if (code) code.focus(); else form.submit();
    } else if (/^#[0-9a-f]{48}$/.test(location.hash)) {
      // already signed in: do not leave the token in the address
      history.replaceState(null, "", location.pathname);
    }

    // loading bar between pages
    document.addEventListener("click", function (e) {
      var a = e.target.closest("a[href^='/']");
      if (a && !a.hasAttribute("download") && !e.ctrlKey && !e.metaKey && !e.shiftKey && e.button === 0) {
        document.body.classList.add("loading");
      }
    });
    window.addEventListener("pageshow", function () { document.body.classList.remove("loading"); });

    // search and filters
    var q = byId("q"), area = byId("area"), sev = byId("sev");
    var items = all("tbody tr, .alerts li");
    var srv = byId("srv"), who = byId("who");
    var sla = byId("sla"), kev = byId("kev"), fix = byId("fix"), use = byId("use");
    var show = "all", exposure = "";
    var buttons = all("[data-show]");
    function apply() {
      var text = q ? q.value.trim().toLowerCase() : "";
      var count = 0;
      items.forEach(function (el) {
        var exp = el.getAttribute("data-exp");
        var reach = exp === "served" || exp === "public";
        var ok = (!text || el.getAttribute("data-text").indexOf(text) >= 0)
          && (!area || !area.value || el.getAttribute("data-area") === area.value)
          && (!sev || !sev.value || el.getAttribute("data-sev") === sev.value)
          && (!srv || !srv.value || el.getAttribute("data-srv").indexOf("|" + srv.value + "|") >= 0)
          && (!who || !who.value || el.getAttribute("data-who") === who.value)
          && (!kev || !kev.value || el.getAttribute("data-kev") === kev.value)
          && (!sla || !sla.value || el.getAttribute("data-sla") === sla.value)
          && (!fix || !fix.value || el.getAttribute("data-fix") === fix.value)
          && (!use || !use.value || el.getAttribute("data-use") === use.value)
          && (show !== "now" || reach)
          && (exposure !== "dormant" || exp === "dormant")
          && (exposure !== "running" || reach || exp === "local")
          && (exposure !== "tried" || (reach && el.getAttribute("data-tried") === "true"));
        el.hidden = !ok;
        if (ok) count++;
        // a row that is filtered out must not be set aside with the others
        else { var box = el.querySelector("input[type=checkbox]"); if (box) box.checked = false; }
      });
      buttons.forEach(function (b) { b.setAttribute("aria-pressed", String(b.getAttribute("data-show") === show && !exposure)); });
      var shown = byId("shown");
      if (shown) {
        var noun = shown.getAttribute("data-noun") || (area ? "findings" : "alerts");
        var note = exposure ? " (" + ({ dormant: "dormant only", running: "running or served", tried: "reachable and tried" })[exposure] + ")" : "";
        shown.textContent = count === items.length ? count + " " + noun : count + " of " + items.length + " " + noun + note;
      }
      var hint = document.querySelector(".hint");
      if (hint) hint.hidden = show !== "now";
      var none = byId("nomatch");
      if (none) none.hidden = count !== 0 || !items.length;
      var table = document.querySelector(".table, .matches");
      if (table) table.hidden = count === 0;
    }
    // the findings filters are kept in the address, so a view can be bookmarked
    var sortBy = "", sortDir = "";
    var heads = all(".findings th[data-sort]");
    function save() {
      if (!area || !kev) return; // Team work has a status list in #area but keeps nothing in the address
      var p = new URLSearchParams(location.search);
      [["q", q.value.trim()], ["area", area.value], ["sev", sev.value], ["kev", kev.value], ["sla", sla ? sla.value : ""],
        ["show", exposure || (show === "now" ? "now" : "")], ["sort", sortBy], ["dir", sortDir]].forEach(function (x) {
        if (x[1]) p.set(x[0], x[1]); else p.delete(x[0]);
      });
      var s = p.toString();
      history.replaceState(null, "", location.pathname + (s ? "?" + s : "") + location.hash);
    }
    function changed() { apply(); save(); }
    // missing dates stay last in both directions
    function sortRows() {
      var up = sortDir === "asc";
      heads.forEach(function (th) {
        th.setAttribute("aria-sort", th.getAttribute("data-sort") === sortBy ? (up ? "ascending" : "descending") : "none");
      });
      if (!sortBy) return;
      var body = document.querySelector(".findings tbody");
      function value(r) {
        return sortBy === "sev" ? r.getAttribute("data-rank") : sortBy === "age" ? r.getAttribute("data-days") : r.querySelector(".c-loc").textContent;
      }
      all(".findings tbody tr").sort(function (a, b) {
        var x = value(a), y = value(b);
        if (!x || !y) return x ? -1 : y ? 1 : 0;
        return (up ? 1 : -1) * x.localeCompare(y, undefined, { numeric: true });
      }).forEach(function (r) { body.appendChild(r); });
    }
    heads.forEach(function (th) {
      th.querySelector("button").addEventListener("click", function () {
        var key = th.getAttribute("data-sort"), now = th.getAttribute("aria-sort");
        sortDir = now === "descending" || (now === "none" && key === "loc") ? "asc" : "desc";
        sortBy = key;
        sortRows(); save();
      });
    });
    function restore() {
      if (!area || !location.search) return;
      var p = new URLSearchParams(location.search);
      q.value = p.get("q") || "";
      [[area, "area"], [sev, "sev"], [kev, "kev"], [sla, "sla"]].forEach(function (x) { if (x[0]) x[0].value = p.get(x[1]) || ""; });
      var s = p.get("show");
      show = s === "now" ? "now" : "all";
      exposure = /^(dormant|running|tried)$/.test(s) ? s : "";
      sortBy = /^(sev|loc|age)$/.test(p.get("sort")) ? p.get("sort") : "";
      sortDir = sortBy ? (p.get("dir") === "asc" ? "asc" : "desc") : "";
      sortRows(); apply();
    }
    function reset() {
      show = "all"; exposure = "";
      [q, area, sev, srv, who, kev, fix, use, sla].forEach(function (c) { if (c) c.value = ""; });
      apply();
    }
    if (q) q.addEventListener("input", changed);
    [area, sev, srv, who, kev, fix, use, sla].forEach(function (c) { if (c) c.addEventListener("change", changed); });
    buttons.forEach(function (b) {
      b.addEventListener("click", function () { show = b.getAttribute("data-show"); exposure = ""; changed(); });
    });
    if (byId("reset")) byId("reset").addEventListener("click", function () { reset(); save(); });

    // links from other pages arrive as #exploitable, #area=code or #exposure=dormant
    function fromAddress() {
      var h = location.hash.slice(1), m;
      // a long list is filtered by the server, so a link from another page asks it
      if (byId("paged")) {
        var ask = h === "exploitable" ? "show=now" : (m = /^area=([a-z]+)$/.exec(h)) ? "area=" + m[1]
          : (m = /^exposure=(dormant|running|tried)$/.exec(h)) ? "show=" + m[1] : "";
        if (ask) location.replace("/findings?" + ask);
        return;
      }
      if (h === "exploitable") { reset(); show = "now"; }
      else if ((m = /^area=([a-z]+)$/.exec(h)) && area) { reset(); area.value = m[1]; }
      else if ((m = /^exposure=(dormant|running|tried)$/.exec(h))) { reset(); exposure = m[1]; }
      else return;
      apply();
      // once it is in the query the old hash would undo later choices on reload
      if (area) { history.replaceState(null, "", location.pathname + location.search); save(); }
    }
    restore();
    fromAddress();

    // column sorting; empty values stay last in both directions
    all(".cves th").forEach(function (th, col) {
      th.querySelector("button").addEventListener("click", function () {
        var up = th.getAttribute("aria-sort") === "descending" || (th.getAttribute("aria-sort") === "none" && col < 2);
        all(".cves th").forEach(function (x) { x.setAttribute("aria-sort", "none"); });
        th.setAttribute("aria-sort", up ? "ascending" : "descending");
        var body = document.querySelector(".cves tbody");
        function value(r) { var td = r.children[col]; return td.getAttribute("data-v") === null ? td.textContent : td.getAttribute("data-v"); }
        all(".cves tbody tr").sort(function (a, b) {
          var x = value(a), y = value(b);
          if (!x || !y) return x ? -1 : y ? 1 : 0;
          return (up ? 1 : -1) * (col === 4 ? x - y : x.localeCompare(y, undefined, { numeric: true }));
        }).forEach(function (r) { body.appendChild(r); });
      });
    });

    // copies the shown command; nothing is run
    all(".copy").forEach(function (b) {
      b.addEventListener("click", function () {
        var text = byId(b.getAttribute("data-copy")).textContent;
        function done() { b.textContent = "Copied"; }
        function select() {
          var range = document.createRange();
          range.selectNodeContents(byId(b.getAttribute("data-copy")));
          getSelection().removeAllRanges(); getSelection().addRange(range);
          b.textContent = "Selected: press Ctrl+C";
        }
        if (navigator.clipboard) navigator.clipboard.writeText(text).then(done, select); else select();
      });
    });

    // the side panel is opened by the address (#f3); this adds focus handling and the keyboard
    // only rows that open a panel: History and Compare have plain tables
    var rows = all("tbody tr").filter(function (r) { return r.querySelector("a[href^='#']"); });
    var shell = document.querySelector(".shell");
    var current = null;
    // asked again each time: sorting moves the rows
    function visibleRows() { return all("tbody tr").filter(function (r) { return !r.hidden && rows.indexOf(r) >= 0; }); }
    function open(link) { location.replace(link.getAttribute("href")); }
    function close() { location.replace("#list"); }
    function sync() {
      var panel = /^#[fc]\d+$/.test(location.hash) ? byId(location.hash.slice(1)) : null;
      if (panel) {
        current = rows.filter(function (r) { return r.querySelector("a").getAttribute("href") === location.hash; })[0] || null;
        if (shell) shell.inert = true;
        // the panel is focusable only once it is visible
        requestAnimationFrame(function () { panel.querySelector(".close").focus({ preventScroll: true }); });
      } else {
        if (shell) shell.inert = false;
        if (current) current.querySelector("a").focus({ preventScroll: true });
        current = null;
      }
    }
    window.addEventListener("hashchange", function () { fromAddress(); sync(); });
    if (rows.length) sync();
    rows.forEach(function (r) {
      r.addEventListener("click", function (e) {
        if (e.target.closest("input")) return;
        e.preventDefault();
        current = r;
        open(r.querySelector("a"));
      });
    });
    all(".panel a[href='#list']").forEach(function (a) {
      a.addEventListener("click", function (e) { e.preventDefault(); close(); });
    });
    document.addEventListener("keydown", function (e) {
      if (e.ctrlKey || e.metaKey || e.altKey) return;
      var isOpen = /^#[fc]\d+$/.test(location.hash);
      var typing = /^(INPUT|SELECT|TEXTAREA)$/.test(document.activeElement.tagName);
      // Tab stays inside the open side panel
      if (e.key === "Tab" && isOpen) {
        var inside = all(location.hash + " section a, " + location.hash + " section button, " + location.hash + " section input:not([type=hidden]), " + location.hash + " section select");
        var edge = e.shiftKey ? inside[0] : inside[inside.length - 1];
        if (inside.length && (document.activeElement === edge || inside.indexOf(document.activeElement) < 0)) {
          e.preventDefault();
          inside[e.shiftKey ? inside.length - 1 : 0].focus();
        }
        return;
      }
      if (e.key === "Escape") {
        if (isOpen) { e.preventDefault(); close(); }
        else if (typing) document.activeElement.blur();
      } else if (e.key === "/" && q && !typing && !isOpen) {
        e.preventDefault(); q.focus();
      } else if ((e.key === "ArrowDown" || e.key === "ArrowUp") && rows.length && document.activeElement.tagName !== "SELECT" && !(isOpen && typing)) {
        var list = visibleRows();
        if (!list.length) return;
        var at = list.indexOf(isOpen ? current : document.activeElement.closest("tr"));
        var next = list[at < 0 ? 0 : Math.max(0, Math.min(list.length - 1, at + (e.key === "ArrowDown" ? 1 : -1)))];
        e.preventDefault();
        if (isOpen) { current = next; open(next.querySelector("a")); }
        else next.querySelector("a").focus();
      }
      // Enter on a focused row link needs no code: the browser follows it
    });
  });
})();
