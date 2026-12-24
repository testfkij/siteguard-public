(function () {
  "use strict";

  var output = null;
  var message = null;

  function tokenValue() {
    var input = document.getElementById("token");
    return input ? input.value.trim() : "";
  }

  function show(value) {
    output.textContent = typeof value === "string" ? value : JSON.stringify(value, null, 2);
  }

  function error(exc) {
    message.textContent = "Error: " + exc.message;
  }

  async function call(path, options) {
    options = options || {};
    var headers = { "X-SiteGuard-Token": tokenValue() };
    if (options.body) {
      headers["Content-Type"] = "application/json";
    }
    var response = await fetch(path, {
      method: options.method || "GET",
      headers: headers,
      body: options.body ? JSON.stringify(options.body) : undefined
    });
    var data = null;
    try {
      data = await response.json();
    } catch (exc) {
      data = { detail: "non-JSON response" };
    }
    if (!response.ok) {
      throw new Error(data.detail || ("HTTP " + response.status));
    }
    return data;
  }

  function value(id) {
    var element = document.getElementById(id);
    return element ? element.value.trim() : "";
  }

  document.addEventListener("DOMContentLoaded", function () {
    output = document.getElementById("output");
    message = document.getElementById("message");

    function bind(id, handler) {
      var element = document.getElementById(id);
      if (element) {
        element.addEventListener("click", async function () {
          message.textContent = "";
          try {
            await handler();
          } catch (exc) {
            error(exc);
          }
        });
      }
    }

    bind("load-stats", async function () { show(await call("/_siteguard/api/stats")); });
    bind("load-bans", async function () { show(await call("/_siteguard/api/blacklist")); });
    bind("load-moderation", async function () { show(await call("/_siteguard/api/moderation")); });
    bind("load-audit", async function () { show(await call("/_siteguard/api/audit?limit=100")); });
    bind("scan", async function () { show(await call("/_siteguard/api/scan", { method: "POST" })); });
    bind("doctor", async function () { show(await call("/_siteguard/api/doctor")); });

    bind("add-ban", async function () {
      var minutes = value("ban-minutes");
      var body = { ip: value("ban-ip"), reason: value("ban-reason") };
      if (minutes) { body.minutes = Number(minutes); }
      show(await call("/_siteguard/api/blacklist", { method: "POST", body: body }));
    });

    bind("remove-ban", async function () {
      show(await call("/_siteguard/api/blacklist/" + encodeURIComponent(value("unban-ip")), {
        method: "DELETE"
      }));
    });

    bind("decide", async function () {
      show(await call("/_siteguard/api/moderation/" + encodeURIComponent(value("moderation-id")) + "/decide", {
        method: "POST",
        body: { decision: value("moderation-decision"), note: value("moderation-note") }
      }));
    });

    bind("moderate", async function () {
      show(await call("/_siteguard/api/moderation", {
        method: "POST",
        body: { text: value("moderation-text") }
      }));
    });

    var fileInput = document.getElementById("zip-file");
    bind("import-zip", async function () {
      if (!fileInput || !fileInput.files || !fileInput.files[0]) {
        message.textContent = "Choose a ZIP file first.";
        return;
      }
      var response = await fetch("/_siteguard/api/import", {
        method: "POST",
        headers: { "X-SiteGuard-Token": tokenValue() },
        body: fileInput.files[0]
      });
      var data = await response.json().catch(function () { return {}; });
      if (!response.ok) { throw new Error(data.detail || ("HTTP " + response.status)); }
      show(data);
    });
  });
})();
