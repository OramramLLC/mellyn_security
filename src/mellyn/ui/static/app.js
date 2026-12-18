(function () {
  "use strict";

  var csrfToken = null;
  var sessionExpiresAtMs = null;
  var ttlTimerId = null;
  var approvalsEnabled = false;

  var authPillEl = document.getElementById("auth-pill");
  var sessionTtlPillEl = document.getElementById("session-ttl-pill");
  var logoutBtnEl = document.getElementById("logout-btn");
  var authErrorPanelEl = document.getElementById("auth-error-panel");
  var authErrorMsgEl = document.getElementById("auth-error-message");
  var refreshBtnEl = document.getElementById("refresh-btn");
  var tabAuditEl = document.getElementById("tab-audit");
  var tabOnboardingEl = document.getElementById("tab-onboarding");
  var tabApprovalsEl = document.getElementById("tab-approvals");
  var tabApprovalsBadgeEl = document.getElementById("tab-approvals-badge");
  var auditViewEl = document.getElementById("audit-view");
  var viewOnboardingEl = document.getElementById("onboarding-view");
  var approvalsViewEl = document.getElementById("approvals-view");
  var activeTab = "audit";
  var baseDocumentTitle = document.title;
  var initialTabApplied = false;

  function updatePendingBadge(count) {
    var safeCount = typeof count === "number" && count > 0 ? count : 0;
    if (approvalsEnabled && safeCount > 0) {
      if (tabApprovalsBadgeEl) {
        tabApprovalsBadgeEl.textContent = String(safeCount);
        tabApprovalsBadgeEl.classList.remove("hidden");
      }
      document.title = "(" + String(safeCount) + ") " + baseDocumentTitle;
    } else {
      if (tabApprovalsBadgeEl) {
        tabApprovalsBadgeEl.textContent = "0";
        tabApprovalsBadgeEl.classList.add("hidden");
      }
      document.title = baseDocumentTitle;
    }
  }

  function stopTtlTimer() {
    if (ttlTimerId !== null) {
      window.clearInterval(ttlTimerId);
      ttlTimerId = null;
    }
  }

  function updateTtlPill() {
    if (sessionExpiresAtMs === null) {
      sessionTtlPillEl.classList.add("hidden");
      sessionTtlPillEl.textContent = "";
      return;
    }
    var remainingSec = Math.max(0, Math.floor((sessionExpiresAtMs - Date.now()) / 1000));
    if (remainingSec <= 0) {
      handleSessionExpiry();
      return;
    }
    var mins = Math.ceil(remainingSec / 60);
    sessionTtlPillEl.textContent = remainingSec < 90 ? "Expires in " + String(remainingSec) + "s" : "Expires in " + String(mins) + "m";
    sessionTtlPillEl.className = remainingSec <= 120 ? "pill pill-warn" : "pill pill-muted";
  }

  function switchTab(name) {
    if (name === "approvals" && !approvalsEnabled) {
      name = "audit";
    }
    activeTab = name;
    tabAuditEl.classList.remove("active");
    tabOnboardingEl.classList.remove("active");
    tabApprovalsEl.classList.remove("active");
    auditViewEl.classList.add("hidden");
    viewOnboardingEl.classList.add("hidden");
    approvalsViewEl.classList.add("hidden");

    if (name === "onboarding") {
      tabOnboardingEl.classList.add("active");
      viewOnboardingEl.classList.remove("hidden");
    } else if (name === "approvals") {
      tabApprovalsEl.classList.add("active");
      approvalsViewEl.classList.remove("hidden");
      approvalsConsole.refreshPending();
    } else {
      tabAuditEl.classList.add("active");
      auditViewEl.classList.remove("hidden");
    }
  }

  function setAuthState(authenticated, message) {
    if (authenticated) {
      authPillEl.textContent = "Session Authenticated";
      authPillEl.className = "pill pill-ok";
      authErrorPanelEl.classList.add("hidden");
      logoutBtnEl.classList.remove("hidden");
      updateTtlPill();
    } else {
      csrfToken = null;
      sessionExpiresAtMs = null;
      stopTtlTimer();
      authPillEl.textContent = "Unauthenticated";
      authPillEl.className = "pill pill-danger";
      sessionTtlPillEl.classList.add("hidden");
      logoutBtnEl.classList.add("hidden");
      if (message) {
        authErrorMsgEl.textContent = message;
      }
      authErrorPanelEl.classList.remove("hidden");
    }
  }

  var SESSION_ENDED_MESSAGE =
    "Not signed in. Open the newest single-use sign-in link printed in the terminal running `mellyn ui` " +
    "(a new one is printed whenever a session ends).";

  function handleSessionExpiry() {
    approvalsConsole.setEnabled(false);
    updatePendingBadge(0);
    setAuthState(false, SESSION_ENDED_MESSAGE);
    // The server issues the replacement link when it next sees a request with no live session; make that request
    // now rather than waiting for one. The 401 it returns is expected.
    apiClient.get("/api/v1/session").catch(function () {});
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
        if (resp.status === 401 && url !== "/api/v1/session") {
          handleSessionExpiry(data.error);
        }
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

  function applySessionMetadata(data) {
    csrfToken = data.csrf_token || null;
    if (typeof data.ttl_seconds === "number" && data.ttl_seconds > 0) {
      sessionExpiresAtMs = Date.now() + data.ttl_seconds * 1000;
      stopTtlTimer();
      ttlTimerId = window.setInterval(updateTtlPill, 15000);
    }
    approvalsEnabled = Boolean(data.capabilities && data.capabilities.approvals);
    if (approvalsEnabled) {
      tabApprovalsEl.classList.remove("hidden");
    } else {
      tabApprovalsEl.classList.add("hidden");
    }
    approvalsConsole.setEnabled(approvalsEnabled);
    setAuthState(true);
    if (!initialTabApplied) {
      if (data.default_tab === "approvals" && approvalsEnabled) {
        switchTab("approvals");
      } else if (data.default_tab === "onboarding") {
        switchTab("onboarding");
      }
      initialTabApplied = true;
    }
    return data;
  }

  function authenticateSession() {
    var code = extractBootstrapCodeFromHash();
    if (code) {
      return apiClient.post("/api/v1/session", { code: code }).then(applySessionMetadata);
    }
    return apiClient.get("/api/v1/session").then(applySessionMetadata);
  }

  var auditExplorer = window.MellynAuditExplorer.create(apiClient);
  var guidedOnboarding = window.MellynOnboarding.create(apiClient);
  var approvalsConsole = window.MellynApprovals.create(apiClient, handleSessionExpiry, updatePendingBadge);

  tabAuditEl.addEventListener("click", function () {
    switchTab("audit");
  });
  tabOnboardingEl.addEventListener("click", function () {
    switchTab("onboarding");
  });
  tabApprovalsEl.addEventListener("click", function () {
    switchTab("approvals");
  });

  logoutBtnEl.addEventListener("click", function () {
    apiClient
      .post("/api/v1/session/logout", {})
      .then(function () {
        handleSessionExpiry("Signed out. Open a fresh `mellyn ui` URL with #code=... to authenticate again.");
      })
      .catch(function (err) {
        handleSessionExpiry(err.message);
      });
  });

  refreshBtnEl.addEventListener("click", function () {
    var req =
      activeTab === "onboarding"
        ? guidedOnboarding.refreshServers()
        : activeTab === "approvals"
          ? approvalsConsole.refreshPending()
          : auditExplorer.refreshLedgers();
    req.catch(function (err) {
      if (err && err.status === 401) {
        handleSessionExpiry(err.message);
      } else {
        setAuthState(false, err.message);
      }
    });
  });

  function startConsole() {
    var previousTab = activeTab;
    return authenticateSession()
      .then(function () {
        var tasks = [auditExplorer.refreshLedgers(), guidedOnboarding.refreshServers()];
        // Switching to the Approvals tab already loads it. Signing in again while on it switches nothing.
        var justOpened = activeTab === "approvals" && previousTab !== "approvals";
        if (approvalsEnabled && !justOpened) {
          tasks.push(approvalsConsole.refreshPending());
        }
        return Promise.all(tasks);
      })
      .catch(function () {
        handleSessionExpiry();
      });
  }

  // Opening a reissued sign-in link in a tab already on this page only changes the fragment, which does not
  // reload the page, so pick the new code up here.
  window.addEventListener("hashchange", function () {
    if (/(^#|&)code=/.test(window.location.hash || "")) {
      startConsole();
    }
  });

  startConsole();
})();
