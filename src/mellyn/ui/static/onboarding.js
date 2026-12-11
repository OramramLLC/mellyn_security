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

  function parseCsvList(raw) {
    if (!raw) {
      return [];
    }
    return raw
      .split(",")
      .map(function (part) {
        return part.trim();
      })
      .filter(Boolean);
  }

  function createOnboardingExplorer(apiClient) {
    var state = {
      servers: [],
      defaults: {
        allowed_egress_domains: [],
        unpinned_tool_policy: "filter",
      },
      selectedServer: null,
      proposalId: null,
      proposal: null,
      riskOverrides: {},
      allowOverrides: {},
    };

    var serverListEl = document.getElementById("onb-server-list");
    var serverEmptyEl = document.getElementById("onb-server-empty");
    var headerTitleEl = document.getElementById("onb-header-title");
    var headerDetailEl = document.getElementById("onb-header-detail");
    var inspectBtnEl = document.getElementById("onb-inspect-btn");
    var statusAlertEl = document.getElementById("onb-status-alert");

    var warningsPanelEl = document.getElementById("onb-warnings-panel");
    var warningsListEl = document.getElementById("onb-warnings-list");

    var targetFormatEl = document.getElementById("onb-target-format");
    var unpinnedPolicyEl = document.getElementById("onb-unpinned-policy");
    var egressDomainsEl = document.getElementById("onb-egress-domains");
    var wsRootsWrapEl = document.getElementById("onb-ws-roots-wrap");
    var wsRootsEl = document.getElementById("onb-workspace-roots");
    var approveSafeEl = document.getElementById("onb-approve-safe");
    var wsServerWrapEl = document.getElementById("onb-ws-server-wrap");
    var wsServerEl = document.getElementById("onb-workspace-server");
    var pinInstrEl = document.getElementById("onb-pin-instructions");

    var diffBodyEl = document.getElementById("onb-diff-body");
    var diffEmptyEl = document.getElementById("onb-diff-empty");
    var previewPanelEl = document.getElementById("onb-preview-panel");
    var copyCmdBtnEl = document.getElementById("onb-copy-cmd-btn");
    var cliCmdEl = document.getElementById("onb-cli-command");
    var diffPreviewEl = document.getElementById("onb-diff-preview");
    var tomlPreviewEl = document.getElementById("onb-toml-preview");

    function showStatus(kind, msg) {
      statusAlertEl.className = "alert " + (kind === "danger" ? "alert-danger" : kind === "warn" ? "alert-warn" : "alert-info");
      statusAlertEl.textContent = msg;
      statusAlertEl.classList.remove("hidden");
    }

    function hideStatus() {
      statusAlertEl.classList.add("hidden");
      statusAlertEl.textContent = "";
    }

    function updateFormatControls() {
      var isAirlock = targetFormatEl.value === "airlock";
      if (isAirlock) {
        wsRootsWrapEl.classList.remove("hidden");
        wsServerWrapEl.classList.add("hidden");
      } else {
        wsRootsWrapEl.classList.add("hidden");
        wsServerWrapEl.classList.remove("hidden");
      }
    }

    function renderServerList() {
      clearNode(serverListEl);
      if (!state.servers.length) {
        serverEmptyEl.classList.remove("hidden");
        return;
      }
      serverEmptyEl.classList.add("hidden");
      state.servers.forEach(function (srv) {
        var btn = el("button", "ledger-item" + (srv.name === state.selectedServer ? " selected" : ""));
        btn.type = "button";
        var top = el("div", "ledger-item-top");
        top.appendChild(el("span", "ledger-name", srv.name));
        var badgeLabel = srv.ephemeral ? "SESSION" : srv.has_tools_pin ? "PINNED" : "UNPINNED";
        var badgeClass = srv.ephemeral ? "pill pill-warn" : srv.has_tools_pin ? "pill pill-ok" : "pill pill-muted";
        top.appendChild(el("span", badgeClass, badgeLabel));
        btn.appendChild(top);
        var desc = String(srv.transport || "stdio") + " | tools=" + String(srv.pinned_tool_count || 0);
        if (srv.preset) {
          desc += " | preset=" + String(srv.preset);
        }
        btn.appendChild(el("div", "ledger-meta", desc));
        btn.addEventListener("click", function () {
          selectServer(srv.name);
        });
        serverListEl.appendChild(btn);
      });
    }

    function renderWarnings(proposal) {
      clearNode(warningsListEl);
      var warnings = proposal && Array.isArray(proposal.warnings) ? proposal.warnings : [];
      if (!warnings.length) {
        warningsPanelEl.classList.add("hidden");
        approveSafeEl.disabled = !proposal || !proposal.approve_safe_eligible;
        return;
      }
      warningsPanelEl.classList.remove("hidden");
      approveSafeEl.checked = false;
      approveSafeEl.disabled = true;
      warnings.forEach(function (warn) {
        var card = el("div", "aad-card");
        card.appendChild(el("strong", "mono", "SECURITY WARNING: "));
        card.appendChild(el("span", null, warn));
        warningsListEl.appendChild(card);
      });
    }

    function renderUnifiedDiff(diffText) {
      clearNode(diffPreviewEl);
      var lines = (diffText || "No configuration changes.").split("\n");
      lines.forEach(function (line) {
        var cls = "diff-line";
        if (line.indexOf("+") === 0 && line.indexOf("+++") !== 0) {
          cls += " diff-add";
        } else if (line.indexOf("-") === 0 && line.indexOf("---") !== 0) {
          cls += " diff-del";
        } else if (line.indexOf("@@") === 0) {
          cls += " diff-hunk";
        }
        diffPreviewEl.appendChild(el("div", cls, line));
      });
    }

    function requestPreview() {
      if (!state.proposalId || !state.proposal) {
        return Promise.resolve(null);
      }
      var hasWarnings = Boolean(state.proposal.warnings && state.proposal.warnings.length > 0);
      var payload = {
        proposal_id: state.proposalId,
        target_format: targetFormatEl.value,
        approve_safe: hasWarnings ? false : Boolean(approveSafeEl.checked),
        pin_instructions: Boolean(pinInstrEl.checked),
        workspace_mcp_server: Boolean(wsServerEl.checked),
        unpinned_tool_policy: unpinnedPolicyEl.value,
        allowed_egress_domains: parseCsvList(egressDomainsEl.value),
        workspace_roots: parseCsvList(wsRootsEl.value),
        tool_risk_overrides: state.riskOverrides,
        tool_allow_overrides: state.allowOverrides,
      };
      return apiClient
        .post("/api/v1/onboarding/preview", payload)
        .then(function (resp) {
          hideStatus();
          cliCmdEl.textContent = resp.cli_command || "";
          renderUnifiedDiff(resp.unified_diff || "");
          tomlPreviewEl.textContent = resp.toml_text || "";
          previewPanelEl.classList.remove("hidden");
          return resp;
        })
        .catch(function (err) {
          showStatus("danger", err.message);
          return null;
        });
    }

    function renderDiffTable(proposal) {
      clearNode(diffBodyEl);
      var diffs = proposal && Array.isArray(proposal.tool_diffs) ? proposal.tool_diffs : [];
      if (!diffs.length) {
        diffEmptyEl.classList.remove("hidden");
        return;
      }
      diffEmptyEl.classList.add("hidden");
      var hasWarnings = Boolean(proposal.warnings && proposal.warnings.length > 0);

      diffs.forEach(function (entry) {
        var tr = el("tr");
        var stTd = el("td");
        stTd.appendChild(el("span", "sev-badge status-" + String(entry.status || "NEW"), entry.status || "NEW"));
        tr.appendChild(stTd);
        tr.appendChild(el("td", "mono", entry.name));
        tr.appendChild(el("td", "mono", entry.inferred_kind || "-"));

        var riskTd = el("td");
        if (entry.status !== "REMOVED") {
          var riskSel = el("select", "cell-select");
          ["low", "medium", "high"].forEach(function (tier) {
            var opt = el("option", null, tier);
            opt.value = tier;
            riskSel.appendChild(opt);
          });
          var defaultTier = hasWarnings ? "high" : (entry.suggested_risk_tier || "high");
          riskSel.value = state.riskOverrides[entry.name] || defaultTier;
          riskSel.addEventListener("change", function () {
            state.riskOverrides[entry.name] = riskSel.value;
            requestPreview();
          });
          riskTd.appendChild(riskSel);
        } else {
          riskTd.textContent = "-";
        }
        tr.appendChild(riskTd);

        var choiceTd = el("td");
        if (entry.status !== "REMOVED") {
          var allowSel = el("select", "cell-select");
          var optDeny = el("option", null, "Deny");
          optDeny.value = "deny";
          var optAllow = el("option", null, "Allow");
          optAllow.value = "allow";
          allowSel.appendChild(optDeny);
          allowSel.appendChild(optAllow);
          var defaultAllow = hasWarnings ? false : Boolean(entry.auto_approvable);
          var effectiveAllow =
            Object.prototype.hasOwnProperty.call(state.allowOverrides, entry.name)
              ? state.allowOverrides[entry.name]
              : defaultAllow;
          allowSel.value = effectiveAllow ? "allow" : "deny";
          if (hasWarnings) {
            allowSel.value = "deny";
          }
          allowSel.addEventListener("change", function () {
            state.allowOverrides[entry.name] = allowSel.value === "allow";
            if (allowSel.value === "deny" && targetFormatEl.value === "gateway") {
              state.riskOverrides[entry.name] = "high";
            }
            requestPreview();
          });
          choiceTd.appendChild(allowSel);
        } else {
          choiceTd.textContent = "-";
        }
        tr.appendChild(choiceTd);

        tr.appendChild(el("td", "mono", (entry.confined_arg_names || []).join(", ") || "-"));
        tr.appendChild(el("td", "mono", (entry.path_arg_names || []).join(", ") || "-"));
        tr.appendChild(el("td", "mono", (entry.url_arg_names || []).join(", ") || "-"));
        var pinShort = entry.new_pin ? String(entry.new_pin).slice(0, 12) : entry.old_pin ? String(entry.old_pin).slice(0, 12) : "-";
        tr.appendChild(el("td", "mono", pinShort));
        diffBodyEl.appendChild(tr);
      });
    }

    function applyProposalDefaults(proposal) {
      var hasWarnings = Boolean(proposal.warnings && proposal.warnings.length > 0);
      state.riskOverrides = {};
      state.allowOverrides = {};
      (proposal.tool_diffs || []).forEach(function (entry) {
        if (entry.status !== "REMOVED") {
          if (hasWarnings) {
            state.allowOverrides[entry.name] = false;
            state.riskOverrides[entry.name] = "high";
          }
        }
      });
      wsServerEl.checked = Boolean(proposal.workspace);
      pinInstrEl.checked = Boolean(proposal.instructions_sha256);
      approveSafeEl.checked = Boolean(proposal.approve_safe_eligible && !hasWarnings);
      renderWarnings(proposal);
      renderDiffTable(proposal);
    }

    function inspectSelectedServer() {
      if (!state.selectedServer) {
        return Promise.resolve(null);
      }
      hideStatus();
      inspectBtnEl.disabled = true;
      showStatus("info", "Running quarantined inspection for '" + state.selectedServer + "'...");
      return apiClient
        .post("/api/v1/onboarding/inspect", { server: state.selectedServer })
        .then(function (data) {
          state.proposalId = data.proposal_id;
          state.proposal = data.proposal;
          applyProposalDefaults(data.proposal);
          return requestPreview();
        })
        .catch(function (err) {
          showStatus("danger", err.message);
          return null;
        })
        .finally(function () {
          inspectBtnEl.disabled = !state.selectedServer;
        });
    }

    function selectServer(name) {
      state.selectedServer = name;
      state.proposalId = null;
      state.proposal = null;
      previewPanelEl.classList.add("hidden");
      warningsPanelEl.classList.add("hidden");
      clearNode(diffBodyEl);
      diffEmptyEl.classList.remove("hidden");
      renderServerList();
      inspectBtnEl.disabled = !name;
      headerTitleEl.textContent = name ? "Server: " + name : "Guided Onboarding & AgBOM Diff";
      headerDetailEl.textContent = name
        ? "Click Inspect Server to capture tools/list hashes inside an isolated quarantine."
        : "Select a server from the left panel.";
    }

    function refreshServers() {
      return apiClient.get("/api/v1/config/servers").then(function (data) {
        state.servers = Array.isArray(data.servers) ? data.servers : [];
        state.defaults = data.defaults || state.defaults;
        if (!egressDomainsEl.value && Array.isArray(state.defaults.allowed_egress_domains)) {
          egressDomainsEl.value = state.defaults.allowed_egress_domains.join(", ");
        }
        if (state.defaults.unpinned_tool_policy) {
          unpinnedPolicyEl.value = state.defaults.unpinned_tool_policy;
        }
        renderServerList();
        if (state.servers.length > 0 && !state.selectedServer) {
          selectServer(state.servers[0].name);
        }
        return data;
      });
    }

    inspectBtnEl.addEventListener("click", inspectSelectedServer);
    targetFormatEl.addEventListener("change", function () {
      updateFormatControls();
      requestPreview();
    });
    unpinnedPolicyEl.addEventListener("change", requestPreview);
    egressDomainsEl.addEventListener("change", requestPreview);
    wsRootsEl.addEventListener("change", requestPreview);
    approveSafeEl.addEventListener("change", requestPreview);
    wsServerEl.addEventListener("change", requestPreview);
    pinInstrEl.addEventListener("change", requestPreview);
    copyCmdBtnEl.addEventListener("click", function () {
      var text = cliCmdEl.textContent || "";
      if (!text) {
        return;
      }
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function () {
          showStatus("info", "Copied terminal command to clipboard.");
        });
      }
    });

    updateFormatControls();

    return {
      refreshServers: refreshServers,
      selectServer: selectServer,
    };
  }

  window.MellynOnboarding = {
    create: createOnboardingExplorer,
  };
})();
