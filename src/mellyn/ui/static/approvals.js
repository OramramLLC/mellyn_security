(function () {
  "use strict";

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function createApprovalsConsole(apiClient, sessionExpiredHandler) {
    var state = {
      enabled: false,
      pending: [],
      policy: {
        confirm_prefix_length: 6,
        max_approvals_per_minute: 10,
        approvals_remaining_this_minute: 10,
        default_actor: "mellyn-ui",
        lease_default_ttl_seconds: 600,
        lease_max_ttl_seconds: 3600,
        lease_default_max_uses: 10,
        lease_max_uses: 25,
      },
      selectedId: null,
      pollTimer: null,
    };

    var listEl = document.getElementById("apr-pending-list");
    var emptyEl = document.getElementById("apr-pending-empty");
    var ratePillEl = document.getElementById("apr-rate-pill");
    var autoPollEl = document.getElementById("apr-auto-poll");
    var statusAlertEl = document.getElementById("apr-status-alert");
    var detailTitleEl = document.getElementById("apr-detail-title");
    var detailSubtitleEl = document.getElementById("apr-detail-subtitle");
    var detailBadgesEl = document.getElementById("apr-detail-badges");
    var detailBodyEl = document.getElementById("apr-detail-body");
    var detailEmptyEl = document.getElementById("apr-detail-empty");
    var provenanceEl = document.getElementById("apr-provenance");
    var argsPreEl = document.getElementById("apr-args-pre");
    var hashChallengeEl = document.getElementById("apr-hash-challenge");
    var hashFullEl = document.getElementById("apr-hash-full");
    var confirmInputEl = document.getElementById("apr-confirm-input");
    var actorInputEl = document.getElementById("apr-actor-input");
    var approveBtnEl = document.getElementById("apr-approve-btn");
    var rejectBtnEl = document.getElementById("apr-reject-btn");
    var leasePanelEl = document.getElementById("apr-lease-panel");
    var externalNoteEl = document.getElementById("apr-external-lease-note");
    var leaseSelectEl = document.getElementById("apr-lease-select");
    var leaseUsesEl = document.getElementById("apr-lease-uses");
    var leaseTtlEl = document.getElementById("apr-lease-ttl");
    var leaseBtnEl = document.getElementById("apr-lease-btn");

    function showStatus(kind, msg) {
      statusAlertEl.className = "alert " + (kind === "danger" ? "alert-danger" : kind === "warn" ? "alert-warn" : "alert-info");
      statusAlertEl.textContent = msg;
      statusAlertEl.classList.remove("hidden");
    }

    function hideStatus() {
      statusAlertEl.classList.add("hidden");
      statusAlertEl.textContent = "";
    }

    function updateRatePill() {
      var remaining = state.policy.approvals_remaining_this_minute;
      var cap = state.policy.max_approvals_per_minute;
      ratePillEl.textContent = "Quota: " + String(remaining) + "/" + String(cap) + " this min";
      ratePillEl.className = remaining <= 0 ? "pill pill-danger" : remaining <= 2 ? "pill pill-warn" : "pill pill-muted";
    }

    function selectedItem() {
      for (var i = 0; i < state.pending.length; i += 1) {
        if (state.pending[i].approval_id === state.selectedId) {
          return state.pending[i];
        }
      }
      return null;
    }

    function isConfirmValid(item) {
      if (!item || !item.arguments_sha256) {
        return false;
      }
      var reqLen = Number(state.policy.confirm_prefix_length || 6);
      var typed = String(confirmInputEl.value || "").trim().toLowerCase();
      if (typed.length < reqLen || typed.length > 64) {
        return false;
      }
      if (!/^[0-9a-f]+$/.test(typed)) {
        return false;
      }
      return String(item.arguments_sha256).toLowerCase().slice(0, typed.length) === typed;
    }

    function syncActionButtons() {
      var item = selectedItem();
      var confirmOk = isConfirmValid(item);
      approveBtnEl.disabled = !item || !confirmOk;
      rejectBtnEl.disabled = !item;
      var offers = item && Array.isArray(item.lease_options) ? item.lease_options : [];
      var taint = item ? String(item.taint_level || "").toLowerCase() : "";
      var leaseOk = Boolean(item && confirmOk && taint !== "external" && offers.length > 0 && leaseSelectEl.value);
      leaseBtnEl.disabled = !leaseOk;
    }

    function renderList() {
      clearNode(listEl);
      if (!state.pending.length) {
        emptyEl.classList.remove("hidden");
        return;
      }
      emptyEl.classList.add("hidden");
      state.pending.forEach(function (item) {
        var btn = el("button", "ledger-item" + (item.approval_id === state.selectedId ? " selected" : ""));
        btn.type = "button";
        var top = el("div", "ledger-item-top");
        top.appendChild(el("span", "ledger-name", String(item.mcp_server || "server") + "/" + String(item.tool_name || "tool")));
        var taint = String(item.taint_level || (item.tainted ? "tainted" : "clean")).toUpperCase();
        var pillCls = taint === "EXTERNAL" ? "pill pill-danger" : item.tainted ? "pill pill-warn" : "pill pill-ok";
        top.appendChild(el("span", pillCls, taint));
        btn.appendChild(top);
        var shaShort = String(item.arguments_sha256 || "").slice(0, 12);
        btn.appendChild(el("div", "ledger-meta", String(item.approval_id) + " | sha256:" + shaShort));
        btn.addEventListener("click", function () {
          state.selectedId = item.approval_id;
          confirmInputEl.value = "";
          hideStatus();
          renderList();
          renderDetail();
        });
        listEl.appendChild(btn);
      });
    }

    function appendFactLine(label, value) {
      var row = el("div", "apr-fact");
      row.appendChild(el("span", "apr-fact-label", label));
      row.appendChild(el("span", "mono", value));
      provenanceEl.appendChild(row);
    }

    function renderDetail() {
      var item = selectedItem();
      clearNode(detailBadgesEl);
      clearNode(provenanceEl);
      clearNode(leaseSelectEl);

      if (!item) {
        detailTitleEl.textContent = "No pending call selected";
        detailSubtitleEl.textContent = "Pending tool calls from Mellyn's approval server appear on the left when held.";
        detailBodyEl.classList.add("hidden");
        detailEmptyEl.classList.remove("hidden");
        syncActionButtons();
        return;
      }

      detailEmptyEl.classList.add("hidden");
      detailBodyEl.classList.remove("hidden");
      detailTitleEl.textContent = String(item.mcp_server || "server") + "/" + String(item.tool_name || "tool");
      detailSubtitleEl.textContent = "Approval ID " + String(item.approval_id) + " in session " + String(item.session_id || "-");

      var risk = String(item.risk_tier || "medium").toUpperCase();
      detailBadgesEl.appendChild(el("span", risk === "HIGH" ? "pill pill-danger" : "pill pill-warn", "RISK=" + risk));
      var taint = String(item.taint_level || (item.tainted ? "tainted" : "clean")).toUpperCase();
      detailBadgesEl.appendChild(el("span", taint === "EXTERNAL" ? "pill pill-danger" : item.tainted ? "pill pill-warn" : "pill pill-ok", "TAINT=" + taint));

      var sources = Array.isArray(item.taint_sources) ? item.taint_sources : [];
      if (sources.length) {
        appendFactLine("Taint provenance:", sources.join(", "));
      }
      var targets = Array.isArray(item.sensitive_targets) ? item.sensitive_targets : [];
      if (targets.length) {
        appendFactLine("Sensitive targets:", targets.join(", "));
      }
      var reasons = Array.isArray(item.reasons) ? item.reasons : [];
      if (reasons.length) {
        appendFactLine("Policy reasons:", reasons.join(" | "));
      }
      if (item.expires_at) {
        appendFactLine("Hold expires (UTC):", String(item.expires_at));
      }

      argsPreEl.textContent = JSON.stringify(item.arguments || {}, null, 2);

      var sha = String(item.arguments_sha256 || "");
      var reqLen = Number(state.policy.confirm_prefix_length || 6);
      hashChallengeEl.textContent = sha.slice(0, reqLen);
      hashFullEl.textContent = sha;

      if (!actorInputEl.value && state.policy.default_actor) {
        actorInputEl.value = state.policy.default_actor;
      }

      var offers = Array.isArray(item.lease_options) ? item.lease_options : [];
      if (taint === "EXTERNAL") {
        leasePanelEl.classList.add("hidden");
        externalNoteEl.classList.remove("hidden");
      } else if (offers.length > 0) {
        externalNoteEl.classList.add("hidden");
        leasePanelEl.classList.remove("hidden");
        offers.forEach(function (offer) {
          var globs = Array.isArray(offer.path_globs) ? offer.path_globs.join(", ") : "";
          var label = String(offer.lease_option_id) + " -> [" + globs + "]";
          var opt = el("option", null, label);
          opt.value = String(offer.lease_option_id || "");
          leaseSelectEl.appendChild(opt);
        });
        leaseUsesEl.max = String(state.policy.lease_max_uses || 25);
        leaseUsesEl.value = String(offers[0].default_max_uses || state.policy.lease_default_max_uses || 10);
        leaseTtlEl.max = String(state.policy.lease_max_ttl_seconds || 3600);
        leaseTtlEl.value = String(offers[0].default_ttl_seconds || state.policy.lease_default_ttl_seconds || 600);
      } else {
        externalNoteEl.classList.add("hidden");
        leasePanelEl.classList.add("hidden");
      }

      syncActionButtons();
    }

    function handleApiFailure(err) {
      if (err && err.status === 401 && typeof sessionExpiredHandler === "function") {
        stopPolling();
        sessionExpiredHandler(err.message);
        return;
      }
      showStatus(err && err.status === 429 ? "warn" : "danger", err ? err.message : "Approval request failed.");
    }

    function refreshPending() {
      if (!state.enabled) {
        return Promise.resolve();
      }
      return apiClient
        .get("/api/v1/approvals/pending")
        .then(function (data) {
          state.pending = Array.isArray(data.pending) ? data.pending : [];
          if (data.policy) {
            state.policy = data.policy;
          }
          if (state.selectedId && !selectedItem()) {
            state.selectedId = null;
            confirmInputEl.value = "";
          }
          if (!state.selectedId && state.pending.length > 0) {
            state.selectedId = state.pending[0].approval_id;
          }
          updateRatePill();
          renderList();
          renderDetail();
        })
        .catch(handleApiFailure);
    }

    function submitDecision(kind) {
      var item = selectedItem();
      if (!item) {
        return;
      }
      var actor = String(actorInputEl.value || state.policy.default_actor || "mellyn-ui").trim();
      if (kind === "reject") {
        apiClient
          .post("/api/v1/approvals/" + encodeURIComponent(item.approval_id) + "/reject", { rejected_by: actor })
          .then(function () {
            showStatus("info", "Rejected pending call " + String(item.approval_id) + ".");
            confirmInputEl.value = "";
            return refreshPending();
          })
          .catch(handleApiFailure);
        return;
      }

      var prefix = String(confirmInputEl.value || "").trim();
      var payload = {
        confirm_sha256_prefix: prefix,
        approved_by: actor,
      };
      if (kind === "lease") {
        payload.lease_option_id = leaseSelectEl.value;
        payload.max_uses = Number(leaseUsesEl.value || 10);
        payload.ttl_seconds = Number(leaseTtlEl.value || 600);
      } else {
        payload.max_uses = 1;
      }

      apiClient
        .post("/api/v1/approvals/" + encodeURIComponent(item.approval_id) + "/approve", payload)
        .then(function (res) {
          if (typeof res.approvals_remaining_this_minute === "number") {
            state.policy.approvals_remaining_this_minute = res.approvals_remaining_this_minute;
            updateRatePill();
          }
          if (res.lease) {
            showStatus(
              "info",
              "Granted scoped lease " + String(res.grant_id || "") + " (" + String(res.max_uses) + " uses, stops if EXTERNAL taint enters session)."
            );
          } else {
            showStatus("info", "Approved call once (" + String(res.grant_id || "") + ").");
          }
          confirmInputEl.value = "";
          return refreshPending();
        })
        .catch(handleApiFailure);
    }

    function startPolling() {
      stopPolling();
      if (!state.enabled || !autoPollEl.checked) {
        return;
      }
      state.pollTimer = window.setInterval(function () {
        refreshPending();
      }, 3000);
    }

    function stopPolling() {
      if (state.pollTimer !== null) {
        window.clearInterval(state.pollTimer);
        state.pollTimer = null;
      }
    }

    function setEnabled(enabled) {
      state.enabled = Boolean(enabled);
      if (state.enabled) {
        startPolling();
      } else {
        stopPolling();
      }
    }

    confirmInputEl.addEventListener("input", syncActionButtons);
    leaseSelectEl.addEventListener("change", syncActionButtons);
    approveBtnEl.addEventListener("click", function () {
      submitDecision("once");
    });
    leaseBtnEl.addEventListener("click", function () {
      submitDecision("lease");
    });
    rejectBtnEl.addEventListener("click", function () {
      submitDecision("reject");
    });
    autoPollEl.addEventListener("change", function () {
      if (autoPollEl.checked && state.enabled) {
        startPolling();
      } else {
        stopPolling();
      }
    });

    return {
      refreshPending: refreshPending,
      setEnabled: setEnabled,
      stopPolling: stopPolling,
    };
  }

  window.MellynApprovals = {
    create: createApprovalsConsole,
  };
})();
