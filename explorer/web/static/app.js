// Veinium explorer — progressive enhancement only (pages work without JS).
(function () {
  "use strict";

  function ago(ts) {
    var d = Math.floor(Date.now() / 1000) - ts;
    if (d < 0) return "just now";
    if (d < 60) return d + "s ago";
    if (d < 3600) return Math.floor(d / 60) + " min ago";
    if (d < 172800) return Math.floor(d / 3600) + " h ago";
    return Math.floor(d / 86400) + " d ago";
  }

  function refreshAges() {
    var els = document.querySelectorAll("[data-ts]");
    for (var i = 0; i < els.length; i++) {
      var ts = parseInt(els[i].getAttribute("data-ts"), 10);
      if (ts > 0) els[i].textContent = ago(ts);
    }
  }

  function setupCopy() {
    document.addEventListener("click", function (e) {
      var b = e.target.closest ? e.target.closest("button.copy") : null;
      if (!b) return;
      var v = b.getAttribute("data-copy") || "";
      var done = function () {
        b.classList.add("done");
        b.textContent = "copied";
        setTimeout(function () { b.classList.remove("done"); b.textContent = "copy"; }, 1500);
      };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(v).then(done, function () {});
      }
    });
  }

  // Home page: poll /api/status and reload when a new block is indexed (paused while the tab is hidden).
  function setupLive() {
    if (document.body.getAttribute("data-page") !== "home") return;
    var tipEl = document.getElementById("tip");
    if (!tipEl) return;
    var tip = parseInt(tipEl.getAttribute("data-tip"), 10);
    setInterval(function () {
      if (document.hidden || !window.fetch) return;
      fetch("/api/status", { headers: { "Accept": "application/json" } })
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (s) {
          if (!s || !s.sync) return;
          if (s.sync.indexheight > tip) window.location.reload();
        })
        .catch(function () {});
    }, 15000);
  }

  document.addEventListener("DOMContentLoaded", function () {
    refreshAges();
    setInterval(refreshAges, 10000);
    setupCopy();
    setupLive();
  });
})();
