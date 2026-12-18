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

  var INVISIBLE_RE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu;

  // Same rule as `escape_invisible` in core/display.py; keep the two in step.
  function displaySafe(value, preserveNewlines) {
    return String(value).replace(INVISIBLE_RE, function (ch) {
      if (preserveNewlines && ch === "\n") {
        return ch;
      }
      var code = ch.codePointAt(0);
      if (code <= 0xff) {
        return "\\x" + code.toString(16).padStart(2, "0");
      }
      return code <= 0xffff ? "\\u" + code.toString(16).padStart(4, "0") : "\\U" + code.toString(16).padStart(8, "0");
    });
  }

  function omittedCount(value) {
    return typeof value === "number" && value > 0 ? value : 0;
  }

  function createApprovalsConsole(apiClient, sessionExpiredHandler, pendingCountListener) {
    var EMPTY_DETAIL_KEY = "__EMPTY__";
    var state = {
      enabled: false,
      pending: [],
      policy: {
        max_approvals_per_minute: 10,
        approvals_remaining_this_minute: 10,
        approver_actor: "ui:mellyn-ui",
        lease_default_ttl_seconds: 600,
        lease_max_ttl_seconds: 3600,
        lease_default_max_uses: 10,
        lease_max_uses: 25,
      },
      selectedId: null,
      renderedDetailKey: null,
      submitting: false,
      pollTimer: null,
      countdownTimer: null,
      recentDecisions: [],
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
    var confirmHintEl = document.getElementById("apr-confirm-hint");
    var hashFullEl = document.getElementById("apr-hash-full");
    var actorLabelEl = document.getElementById("apr-actor-label");
    var confirmInputEl = document.getElementById("apr-confirm-input");
    var approveBtnEl = document.getElementById("apr-approve-btn");
    var rejectBtnEl = document.getElementById("apr-reject-btn");
    var leasePanelEl = document.getElementById("apr-lease-panel");
    var externalNoteEl = document.getElementById("apr-external-lease-note");
    var leaseSelectEl = document.getElementById("apr-lease-select");
    var leaseUsesEl = document.getElementById("apr-lease-uses");
    var leaseTtlEl = document.getElementById("apr-lease-ttl");
    var leaseBtnEl = document.getElementById("apr-lease-btn");
    var recentPanelEl = document.getElementById("apr-recent-panel");
    var recentCountEl = document.getElementById("apr-recent-count");
    var recentListEl = document.getElementById("apr-recent-list");

    function notifyPendingCount() {
      if (typeof pendingCountListener === "function") {
        pendingCountListener(state.enabled ? state.pending.length : 0);
      }
    }

    function formatCountdown(isoStr) {
      if (!isoStr) {
        return { text: "", urgent: false };
      }
      var targetMs = Date.parse(String(isoStr));
      if (Number.isNaN(targetMs)) {
        return { text: "", urgent: false };
      }
      var remaining = Math.floor((targetMs - Date.now()) / 1000);
      if (remaining <= 0) {
        return { text: "expired", urgent: true };
      }
      if (remaining < 60) {
        return { text: String(remaining) + "s left", urgent: true };
      }
      if (remaining < 3600) {
        var mins = Math.floor(remaining / 60);
        var secs = remaining % 60;
        return { text: String(mins) + "m " + String(secs) + "s left", urgent: remaining <= 120 };
      }
      var hrs = Math.floor(remaining / 3600);
      var remMins = Math.floor((remaining % 3600) / 60);
      return { text: String(hrs) + "h " + String(remMins) + "m left", urgent: false };
    }

    function updateCountdownDisplay() {
      var item = selectedItem();
      var badge = document.getElementById("apr-expiry-countdown");
      if (!item || !item.expires_at || !badge) {
        return;
      }
      var cd = formatCountdown(item.expires_at);
      badge.textContent = cd.text ? "(" + cd.text + ")" : "";
      badge.className = cd.urgent ? "apr-expiry-countdown apr-expiry-urgent" : "apr-expiry-countdown";
    }

    function stopCountdownTimer() {
      if (state.countdownTimer !== null) {
        window.clearInterval(state.countdownTimer);
        state.countdownTimer = null;
      }
    }

    function startCountdownTimer() {
      stopCountdownTimer();
      var item = selectedItem();
      if (!state.enabled || !item || !item.expires_at) {
        return;
      }
      updateCountdownDisplay();
      state.countdownTimer = window.setInterval(function () {
        updateCountdownDisplay();
      }, 1000);
    }

    function detailFingerprint(item) {
      if (!item) {
        return EMPTY_DETAIL_KEY;
      }
      return JSON.stringify([
        item.approval_id || "",
        item.arguments_sha256 || "",
        item.taint_level || "",
        Boolean(item.tainted),
        item.risk_tier || "",
        item.expires_at || "",
        item.user_goal || "",
        item.session_context || [],
        item.session_context_omitted || 0,
        item.sensitive_targets_omitted || 0,
        item.taint_sources || [],
        item.sensitive_targets || [],
        item.unseen_targets || [],
        item.reasons || [],
        item.confirm_hint || "",
        item.lease_options || [],
        state.policy.approver_actor || "",
      ]);
    }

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
      // The server checks the typed text against the call; the browser only requires something was typed.
      var typed = String(confirmInputEl.value || "").trim();
      return typed.length > 0 && typed.length <= 256;
    }

    function syncActionButtons() {
      var item = selectedItem();
      var confirmOk = isConfirmValid(item);
      approveBtnEl.disabled = state.submitting || !item || !confirmOk;
      rejectBtnEl.disabled = state.submitting || !item;
      var offers = item && Array.isArray(item.lease_options) ? item.lease_options : [];
      var taint = item ? String(item.taint_level || "").toLowerCase() : "";
      var leaseOk = Boolean(!state.submitting && item && confirmOk && taint !== "external" && offers.length > 0 && leaseSelectEl.value);
      leaseBtnEl.disabled = !leaseOk;
    }

    function renderList() {
      clearNode(listEl);
      if (!state.pending.length) {
        emptyEl.classList.remove("hidden");
        return;
      }
      emptyEl.classList.add("hidden");
      var sessionOrder = [];
      var groups = Object.create(null);
      state.pending.forEach(function (item) {
        var sid = String(item.session_id || "-");
        if (!groups[sid]) {
          groups[sid] = [];
          sessionOrder.push(sid);
        }
        groups[sid].push(item);
      });

      sessionOrder.forEach(function (sid) {
        var groupEl = el("div", "apr-session-group");
        var headEl = el("div", "apr-session-group-head");
        headEl.appendChild(el("span", "mono", "Session " + displaySafe(sid, false)));
        headEl.appendChild(el("span", "pill pill-muted", String(groups[sid].length)));
        groupEl.appendChild(headEl);

        groups[sid].forEach(function (item) {
          var btn = el("button", "ledger-item" + (item.approval_id === state.selectedId ? " selected" : ""));
          btn.type = "button";
          var top = el("div", "ledger-item-top");
          var safeName = displaySafe(String(item.mcp_server || "server") + "/" + String(item.tool_name || "tool"), false);
          top.appendChild(el("span", "ledger-name", safeName));
          var badges = el("span", "apr-item-badges");
          var unseenList = Array.isArray(item.unseen_targets) ? item.unseen_targets : [];
          if (unseenList.length > 0) {
            badges.appendChild(el("span", "pill pill-warn", "UNSEEN"));
          }
          if (omittedCount(item.sensitive_targets_omitted)) {
            badges.appendChild(el("span", "pill pill-warn", "MORE TARGETS"));
          }
          var taint = String(item.taint_level || (item.tainted ? "tainted" : "clean")).toUpperCase();
          var pillCls = taint === "EXTERNAL" ? "pill pill-danger" : item.tainted ? "pill pill-warn" : "pill pill-ok";
          badges.appendChild(el("span", pillCls, taint));
          top.appendChild(badges);
          btn.appendChild(top);
          var shaShort = String(item.arguments_sha256 || "").slice(0, 12);
          var metaText = displaySafe(String(item.approval_id), false) + " | sha256:" + shaShort;
          if (item.expires_at) {
            var cd = formatCountdown(item.expires_at);
            if (cd.text) {
              metaText += " | " + cd.text;
            }
          }
          btn.appendChild(el("div", "ledger-meta", metaText));
          btn.addEventListener("click", function () {
            state.selectedId = item.approval_id;
            state.renderedDetailKey = null;
            confirmInputEl.value = "";
            hideStatus();
            renderList();
            renderDetail();
          });
          groupEl.appendChild(btn);
        });

        listEl.appendChild(groupEl);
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
        state.renderedDetailKey = EMPTY_DETAIL_KEY;
        stopCountdownTimer();
        detailTitleEl.textContent = "No pending call selected";
        detailSubtitleEl.textContent = "Pending tool calls from Mellyn's approval server appear on the left when held.";
        detailBodyEl.classList.add("hidden");
        detailEmptyEl.classList.remove("hidden");
        syncActionButtons();
        return;
      }

      detailEmptyEl.classList.add("hidden");
      detailBodyEl.classList.remove("hidden");
      detailTitleEl.textContent = displaySafe(String(item.mcp_server || "server") + "/" + String(item.tool_name || "tool"), false);
      detailSubtitleEl.textContent =
        "Approval ID " + displaySafe(String(item.approval_id), false) + " in session " + displaySafe(String(item.session_id || "-"), false);

      var risk = String(item.risk_tier || "medium").toUpperCase();
      detailBadgesEl.appendChild(el("span", risk === "HIGH" ? "pill pill-danger" : "pill pill-warn", "RISK=" + risk));
      var taint = String(item.taint_level || (item.tainted ? "tainted" : "clean")).toUpperCase();
      detailBadgesEl.appendChild(el("span", taint === "EXTERNAL" ? "pill pill-danger" : item.tainted ? "pill pill-warn" : "pill pill-ok", "TAINT=" + taint));

      var goalText = typeof item.user_goal === "string" ? item.user_goal.trim() : "";
      if (goalText) {
        var goalRow = el("div", "apr-fact");
        goalRow.appendChild(el("span", "apr-fact-label", "User goal:"));
        goalRow.appendChild(el("span", "apr-goal-text", displaySafe(goalText, false)));
        provenanceEl.appendChild(goalRow);
      }
      var history = Array.isArray(item.session_context)
        ? item.session_context.filter(function (h) { return typeof h === "string" && h.trim(); })
        : [];
      if (history.length) {
        // One numbered row per call: agent-written text in one entry must not read as a second entry.
        var older = omittedCount(item.session_context_omitted);
        provenanceEl.appendChild(
          el("div", "apr-fact-label", "Earlier in session" + (older ? " (" + String(older) + " older not shown)" : "") + ":")
        );
        var historyEl = el("ol", "apr-history mono");
        history.forEach(function (h) {
          historyEl.appendChild(el("li", null, displaySafe(h, false)));
        });
        provenanceEl.appendChild(historyEl);
      }
      var sources = Array.isArray(item.taint_sources) ? item.taint_sources : [];
      if (sources.length) {
        appendFactLine("Taint provenance:", sources.map(function (s) { return displaySafe(s, false); }).join(", "));
      }
      var targets = Array.isArray(item.sensitive_targets) ? item.sensitive_targets : [];
      if (targets.length) {
        appendFactLine("Sensitive targets:", targets.map(function (t) { return displaySafe(t, false); }).join(", "));
      }
      var unseen = Array.isArray(item.unseen_targets) ? item.unseen_targets : [];
      if (unseen.length) {
        var unseenRow = el("div", "apr-fact");
        unseenRow.appendChild(el("span", "pill pill-warn", "UNSEEN IN GOAL"));
        unseenRow.appendChild(
          el("span", "mono apr-unseen-text", unseen.map(function (u) { return displaySafe(u, false); }).join(", "))
        );
        provenanceEl.appendChild(unseenRow);
      }
      var moreTargets = omittedCount(item.sensitive_targets_omitted);
      if (moreTargets) {
        var moreRow = el("div", "apr-fact");
        moreRow.appendChild(el("span", "pill pill-warn", String(moreTargets) + " MORE TARGETS NOT LISTED"));
        moreRow.appendChild(el("span", null, "Check the arguments below."));
        provenanceEl.appendChild(moreRow);
      }
      var reasons = Array.isArray(item.reasons) ? item.reasons : [];
      if (reasons.length) {
        appendFactLine("Policy reasons:", reasons.map(function (r) { return displaySafe(r, false); }).join(" | "));
      }
      if (item.expires_at) {
        var expRow = el("div", "apr-fact");
        expRow.appendChild(el("span", "apr-fact-label", "Hold expires (UTC):"));
        expRow.appendChild(el("span", "mono", displaySafe(String(item.expires_at), false)));
        var cdSpan = el("span", "apr-expiry-countdown", "");
        cdSpan.id = "apr-expiry-countdown";
        expRow.appendChild(cdSpan);
        provenanceEl.appendChild(expRow);
        startCountdownTimer();
      } else {
        stopCountdownTimer();
      }

      argsPreEl.textContent = displaySafe(JSON.stringify(item.arguments || {}, null, 2), true);

      hashFullEl.textContent = String(item.arguments_sha256 || "");
      confirmHintEl.textContent = displaySafe(String(item.confirm_hint || "the tool name"), false);
      actorLabelEl.textContent = displaySafe(String(state.policy.approver_actor || "ui:mellyn-ui"), false);

      var offers = Array.isArray(item.lease_options) ? item.lease_options : [];
      if (taint === "EXTERNAL") {
        leasePanelEl.classList.add("hidden");
        externalNoteEl.classList.remove("hidden");
      } else if (offers.length > 0) {
        externalNoteEl.classList.add("hidden");
        leasePanelEl.classList.remove("hidden");
        offers.forEach(function (offer) {
          var globs = Array.isArray(offer.path_globs)
            ? offer.path_globs.map(function (g) { return displaySafe(g, false); }).join(", ")
            : "";
          var label = displaySafe(String(offer.lease_option_id), false) + " -> [" + globs + "]";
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

      state.renderedDetailKey = detailFingerprint(item);
      syncActionButtons();
    }

    function renderRecentDecisions() {
      if (!recentPanelEl || !recentListEl || !recentCountEl) {
        return;
      }
      clearNode(recentListEl);
      recentCountEl.textContent = String(state.recentDecisions.length);
      if (!state.recentDecisions.length) {
        recentPanelEl.classList.add("hidden");
        return;
      }
      recentPanelEl.classList.remove("hidden");
      state.recentDecisions.forEach(function (entry) {
        var row = el("div", "apr-recent-row");
        var top = el("div", "apr-recent-top");
        var pillCls =
          entry.outcome === "APPROVED"
            ? "pill pill-ok"
            : entry.outcome === "LEASED"
              ? "pill pill-warn"
              : "pill pill-danger";
        top.appendChild(el("span", pillCls, entry.outcome));
        top.appendChild(el("span", "mono", entry.toolLabel));
        top.appendChild(el("span", "muted mono", entry.decidedAt));
        row.appendChild(top);
        row.appendChild(el("div", "ledger-meta", entry.detail));
        recentListEl.appendChild(row);
      });
    }

    function recordDecision(outcome, item, detailText) {
      var ts = new Date().toISOString().slice(11, 19) + "Z";
      var toolLabel = displaySafe(String(item.mcp_server || "server") + "/" + String(item.tool_name || "tool"), false);
      var meta =
        displaySafe(String(item.approval_id || ""), false) +
        " | session " +
        displaySafe(String(item.session_id || "-"), false) +
        (detailText ? " | " + displaySafe(detailText, false) : "");
      state.recentDecisions.unshift({
        outcome: outcome,
        toolLabel: toolLabel,
        decidedAt: ts,
        detail: meta,
      });
      if (state.recentDecisions.length > 20) {
        state.recentDecisions.length = 20;
      }
      renderRecentDecisions();
    }

    function handleApiFailure(err) {
      if (err && err.status === 401 && typeof sessionExpiredHandler === "function") {
        stopPolling();
        stopCountdownTimer();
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
            state.renderedDetailKey = null;
            confirmInputEl.value = "";
          }
          if (!state.selectedId && state.pending.length > 0) {
            state.selectedId = state.pending[0].approval_id;
          }
          notifyPendingCount();
          updateRatePill();
          renderList();
          var current = selectedItem();
          var nextKey = detailFingerprint(current);
          if (nextKey !== state.renderedDetailKey) {
            renderDetail();
          } else {
            updateCountdownDisplay();
            syncActionButtons();
          }
        })
        .catch(handleApiFailure);
    }

    function submitDecision(kind) {
      var item = selectedItem();
      if (!item || state.submitting) {
        return;
      }
      state.submitting = true;
      syncActionButtons();
      if (kind === "reject") {
        apiClient
          .post("/api/v1/approvals/" + encodeURIComponent(item.approval_id) + "/reject", {})
          .then(function () {
            state.submitting = false;
            recordDecision("REJECTED", item, "by " + String(state.policy.approver_actor || "ui:mellyn-ui"));
            showStatus("info", "Rejected pending call " + displaySafe(String(item.approval_id), false) + ".");
            confirmInputEl.value = "";
            return refreshPending();
          })
          .catch(function (err) {
            state.submitting = false;
            syncActionButtons();
            handleApiFailure(err);
          });
        return;
      }

      var payload = {
        arguments_sha256: String(item.arguments_sha256 || ""),
        confirm_text: String(confirmInputEl.value || "").trim(),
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
          state.submitting = false;
          if (typeof res.approvals_remaining_this_minute === "number") {
            state.policy.approvals_remaining_this_minute = res.approvals_remaining_this_minute;
            updateRatePill();
          }
          if (res.lease) {
            recordDecision("LEASED", item, String(res.grant_id || "") + " (" + String(res.max_uses) + " uses)");
            showStatus(
              "info",
              "Granted scoped lease " + String(res.grant_id || "") + " (" + String(res.max_uses) + " uses, stops if EXTERNAL taint enters session)."
            );
          } else {
            recordDecision("APPROVED", item, String(res.grant_id || ""));
            showStatus("info", "Approved call once (" + String(res.grant_id || "") + ").");
          }
          confirmInputEl.value = "";
          return refreshPending();
        })
        .catch(function (err) {
          state.submitting = false;
          syncActionButtons();
          handleApiFailure(err);
        });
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
        startCountdownTimer();
      } else {
        stopPolling();
        stopCountdownTimer();
        state.recentDecisions = [];
        renderRecentDecisions();
        notifyPendingCount();
      }
    }

    confirmInputEl.addEventListener("input", syncActionButtons);
    confirmInputEl.addEventListener("keydown", function (ev) {
      if (ev.key === "Enter" && !approveBtnEl.disabled && !state.submitting) {
        ev.preventDefault();
        submitDecision("once");
      }
    });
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
