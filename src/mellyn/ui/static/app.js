(function () {
  "use strict";

  var csrfToken = null;
  var authPillEl = document.getElementById("auth-pill");
  var authErrorPanelEl = document.getElementById("auth-error-panel");
  var authErrorMsgEl = document.getElementById("auth-error-message");
  var refreshBtnEl = document.getElementById("refresh-btn");

  function setAuthState(authenticated, message) {
    if (authenticated) {
      authPillEl.textContent = "Session Authenticated";
      authPillEl.className = "pill pill-ok";
      authErrorPanelEl.classList.add("hidden");
    } else {
      authPillEl.textContent = "Unauthenticated";
      authPillEl.className = "pill pill-danger";
      if (message) {
        authErrorMsgEl.textContent = message;
      }
      authErrorPanelEl.classList.remove("hidden");
    }
  }

  function extractBootstrapCodeFromHash() {
    var hash = window.location.hash || "";
    if (!hash || hash.charAt(0) !== "#") {
      return null;
    }
    var params = new URLSearchParams(hash.slice(1));
    var code = params.get("code");
    if (!code) {
      return null;
    }
    if (window.history && window.history.replaceState) {
      window.history.replaceState(null, "", window.location.pathname + window.location.search);
    }
    return code;
  }

  function apiRequest(method, url, payload) {
    var opts = {
      method: method,
      credentials: "same-origin",
      headers: {},
    };
    if (method !== "GET" && method !== "HEAD") {
      opts.headers["Content-Type"] = "application/json";
      if (csrfToken) {
        opts.headers["X-Mellyn-CSRF"] = csrfToken;
      }
      opts.body = JSON.stringify(payload || {});
    }
    return fetch(url, opts).then(function (resp) {
      return resp.json().then(function (data) {
        if (!resp.ok) {
          var err = new Error(data.error || ("HTTP " + String(resp.status)));
          err.status = resp.status;
          throw err;
        }
        return data;
      });
    });
  }

  var apiClient = {
    get: function (url) {
      return apiRequest("GET", url);
    },
    post: function (url, payload) {
      return apiRequest("POST", url, payload);
    },
  };

  function authenticateSession() {
    var code = extractBootstrapCodeFromHash();
    if (code) {
      return apiClient.post("/api/v1/session", { code: code }).then(function (data) {
        csrfToken = data.csrf_token || null;
        setAuthState(true);
        return data;
      });
    }
    return apiClient.get("/api/v1/session").then(function (data) {
      csrfToken = data.csrf_token || null;
      setAuthState(true);
      return data;
    });
  }

  var explorer = window.MellynAuditExplorer.create(apiClient);
  refreshBtnEl.addEventListener("click", function () {
    explorer.refreshLedgers().catch(function (err) {
      setAuthState(false, err.message);
    });
  });

  authenticateSession()
    .then(function () {
      return explorer.refreshLedgers();
    })
    .catch(function () {
      setAuthState(
        false,
        "No valid UI session. Open the exact loopback URL printed by `mellyn ui` (with #code=...) to authenticate."
      );
    });
})();
