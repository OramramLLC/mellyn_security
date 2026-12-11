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

  function statusPillClass(bannerStatus) {
    if (bannerStatus === "VALID") {
      return "pill pill-ok";
    }
    if (bannerStatus === "VALID PREFIX, END UNPROVEN") {
      return "pill pill-warn";
    }
    if (bannerStatus === "INTEGRITY_COMPROMISED") {
      return "pill pill-danger";
    }
    return "pill pill-muted";
  }

  function createAuditExplorer(apiClient) {
    var state = {
      ledgers: [],
      selectedLedgerId: null,
      verification: null,
      report: null,
      entries: [],
      eventSource: null,
      liveTailActive: false,
    };

    var ledgerListEl = document.getElementById("ledger-list");
    var ledgerEmptyEl = document.getElementById("ledger-empty");
    var hmacPillEl = document.getElementById("hmac-pill");
    var bannerEl = document.getElementById("verification-banner");
    var bannerStatusEl = document.getElementById("banner-status");
    var bannerDetailEl = document.getElementById("banner-detail");
    var bannerBadgesEl = document.getElementById("banner-badges");
    var tailAlertEl = document.getElementById("tail-alert");

    var kpiTotalEl = document.getElementById("kpi-total");
    var kpiBlocksEl = document.getElementById("kpi-blocks");
    var kpiAadEl = document.getElementById("kpi-aad");
    var kpiRedactionsEl = document.getElementById("kpi-redactions");
    var kpiSessionsEl = document.getElementById("kpi-sessions");
    var kpiToolsEl = document.getElementById("kpi-tools");

    var aadCalloutEl = document.getElementById("aad-callout");
    var aadListEl = document.getElementById("aad-list");

    var sevFilterEl = document.getElementById("filter-severity");
    var zoneFilterEl = document.getElementById("filter-zone");
    var sessionFilterEl = document.getElementById("filter-session");
    var searchFilterEl = document.getElementById("filter-search");
    var liveTailBtnEl = document.getElementById("live-tail-btn");
    var exportMdEl = document.getElementById("export-md-link");
    var exportJsonEl = document.getElementById("export-json-link");

    var timelineBodyEl = document.getElementById("timeline-body");
    var timelineEmptyEl = document.getElementById("timeline-empty");
    var drawerEl = document.getElementById("inspector-drawer");
    var drawerSubtitleEl = document.getElementById("inspector-subtitle");
    var drawerContentEl = document.getElementById("inspector-content");
    var drawerCloseEl = document.getElementById("inspector-close");

    function showTailAlert(kind, message) {
      tailAlertEl.className = "alert " + (kind === "danger" ? "alert-danger" : kind === "warn" ? "alert-warn" : "alert-info");
      tailAlertEl.textContent = message;
      tailAlertEl.classList.remove("hidden");
    }

    function hideTailAlert() {
      tailAlertEl.classList.add("hidden");
      tailAlertEl.textContent = "";
    }

    function stopLiveTail() {
      if (state.eventSource) {
        state.eventSource.close();
        state.eventSource = null;
      }
      state.liveTailActive = false;
      liveTailBtnEl.textContent = "Start Live Tail";
      liveTailBtnEl.classList.remove("btn-active");
    }

    function updateExportLinks(ledgerId) {
      if (!ledgerId) {
        exportMdEl.classList.add("disabled-link");
        exportJsonEl.classList.add("disabled-link");
        exportMdEl.setAttribute("href", "#");
        exportJsonEl.setAttribute("href", "#");
        liveTailBtnEl.disabled = true;
        return;
      }
      var encoded = encodeURIComponent(ledgerId);
      exportMdEl.setAttribute("href", "/api/v1/ledgers/" + encoded + "/export?format=md");
      exportJsonEl.setAttribute("href", "/api/v1/ledgers/" + encoded + "/export?format=json");
      exportMdEl.classList.remove("disabled-link");
      exportJsonEl.classList.remove("disabled-link");
      liveTailBtnEl.disabled = false;
    }

    function renderLedgerList() {
      clearNode(ledgerListEl);
      if (!state.ledgers.length) {
        ledgerEmptyEl.classList.remove("hidden");
        return;
      }
      ledgerEmptyEl.classList.add("hidden");
      state.ledgers.forEach(function (item) {
        var ver = item.verification || {};
        var btn = el("button", "ledger-item" + (item.id === state.selectedLedgerId ? " selected" : ""));
        btn.type = "button";
        var top = el("div", "ledger-item-top");
        top.appendChild(el("span", "ledger-name", item.name));
        top.appendChild(el("span", statusPillClass(ver.banner_status), ver.banner_status || "UNKNOWN"));
        btn.appendChild(top);
        var metaText = String(ver.entry_count || 0) + " entries";
        if (ver.segment_count && ver.segment_count > 1) {
          metaText += " | " + String(ver.segment_count) + " segments";
        }
        if (item.has_checkpoint) {
          metaText += " | checkpoint";
        }
        btn.appendChild(el("div", "ledger-meta", metaText));
        btn.addEventListener("click", function () {
          selectLedger(item.id);
        });
        ledgerListEl.appendChild(btn);
      });
    }

    function renderVerificationBanner(ver) {
      clearNode(bannerBadgesEl);
      if (!ver) {
        bannerEl.className = "banner banner-neutral";
        bannerStatusEl.textContent = "Select a ledger";
        bannerDetailEl.textContent = "Choose a registered ledger from the left panel to verify its hash chain.";
        return;
      }
      var st = ver.banner_status || "UNKNOWN";
      if (st === "VALID") {
        bannerEl.className = "banner banner-valid";
      } else if (st === "VALID PREFIX, END UNPROVEN") {
        bannerEl.className = "banner banner-prefix";
      } else if (st === "INTEGRITY_COMPROMISED") {
        bannerEl.className = "banner banner-compromised";
      } else {
        bannerEl.className = "banner banner-neutral";
      }
      bannerStatusEl.textContent = st;
      bannerDetailEl.textContent = ver.banner_detail || ver.reason || "";

      var badges = [
        "Entries: " + String(ver.entry_count || 0),
        "Format: " + String(ver.ledger_format || "unknown"),
        "Segments: " + String(ver.segment_count || 1),
        "End Proof: " + String(ver.end_proof || "none"),
      ];
      if (ver.signature_verified) {
        badges.push("Signature: Verified (" + String(ver.key_id || "hmac") + ")");
      } else if (ver.signed) {
        badges.push("Signature: Unverified (" + String(ver.key_id || "unknown") + ")");
      } else {
        badges.push("Signature: Unsigned");
      }
      if (ver.sealed) {
        badges.push("Sealed");
      }
      badges.forEach(function (label) {
        bannerBadgesEl.appendChild(el("span", "badge", label));
      });
    }

    function renderKpis(report, entries) {
      if (!report) {
        kpiTotalEl.textContent = "0";
        kpiBlocksEl.textContent = "0";
        kpiAadEl.textContent = "0";
        kpiRedactionsEl.textContent = "0";
        kpiSessionsEl.textContent = "0";
        kpiToolsEl.textContent = "0";
        clearNode(aadListEl);
        aadCalloutEl.classList.add("hidden");
        return;
      }
      var blockCount = report.block_count || 0;
      var aadCount = report.aad_count || 0;
      var redactionCount = report.redaction_count || 0;
      var toolsSet = {};
      var sessionSet = {};
      entries.forEach(function (ev) {
        if (ev.session_id) {
          sessionSet[ev.session_id] = true;
        }
        if (ev.tool_name) {
          toolsSet[ev.tool_name] = true;
        }
      });
      kpiTotalEl.textContent = String(entries.length);
      kpiBlocksEl.textContent = String(blockCount);
      kpiAadEl.textContent = String(aadCount);
      kpiRedactionsEl.textContent = String(redactionCount);
      kpiSessionsEl.textContent = String(Object.keys(sessionSet).length || report.session_count || 0);
      kpiToolsEl.textContent = String(Object.keys(toolsSet).length || (report.unique_tools ? report.unique_tools.length : 0));

      var triggers = Array.isArray(report.aad_triggers) ? report.aad_triggers : [];
      clearNode(aadListEl);
      if (!triggers.length) {
        aadCalloutEl.classList.add("hidden");
        return;
      }
      aadCalloutEl.classList.remove("hidden");
      triggers.forEach(function (trig) {
        var card = el("div", "aad-card");
        card.appendChild(
          el(
            "div",
            "mono",
            "seq=" +
              String(trig.seq) +
              " | " +
              String(trig.reason_code || "") +
              " (" +
              String(trig.rule_id || "") +
              ") | containment=" +
              (trig.containment_confirmed ? "CONFIRMED" : "UNCONFIRMED")
          )
        );
        card.appendChild(
          el(
            "div",
            "muted",
            "session=" + String(trig.session_id || "") + (trig.tool_name ? " | tool=" + String(trig.tool_name) : "")
          )
        );
        card.appendChild(el("div", null, trig.redacted_summary || ""));
        aadListEl.appendChild(card);
      });
    }

    function updateFilterOptions(entries) {
      var zones = {};
      var sessions = {};
      entries.forEach(function (ev) {
        if (ev.zone) {
          zones[ev.zone] = true;
        }
        if (ev.session_id) {
          sessions[ev.session_id] = true;
        }
      });
      var prevZone = zoneFilterEl.value;
      clearNode(zoneFilterEl);
      zoneFilterEl.appendChild(el("option", null, "All zones")).value = "ALL";
      Object.keys(zones)
        .sort()
        .forEach(function (z) {
          var opt = el("option", null, z);
          opt.value = z;
          zoneFilterEl.appendChild(opt);
        });
      if (zones[prevZone]) {
        zoneFilterEl.value = prevZone;
      }

      var prevSession = sessionFilterEl.value;
      clearNode(sessionFilterEl);
      sessionFilterEl.appendChild(el("option", null, "All sessions")).value = "ALL";
      Object.keys(sessions)
        .sort()
        .forEach(function (s) {
          var opt = el("option", null, s);
          opt.value = s;
          sessionFilterEl.appendChild(opt);
        });
      if (sessions[prevSession]) {
        sessionFilterEl.value = prevSession;
      }
    }

    function openInspector(entry) {
      drawerSubtitleEl.textContent = "seq=" + String(entry.seq) + " | " + String(entry.event_id || "");
      clearNode(drawerContentEl);

      function addSection(title, rows) {
        var sec = el("section", "inspector-section");
        sec.appendChild(el("h3", null, title));
        var tbl = el("table", "kv-table");
        rows.forEach(function (pair) {
          var tr = el("tr");
          tr.appendChild(el("th", null, pair[0]));
          tr.appendChild(el("td", pair[2] ? "mono" : null, pair[1]));
          tbl.appendChild(tr);
        });
        sec.appendChild(tbl);
        drawerContentEl.appendChild(sec);
      }

      addSection("Event Verdict", [
        ["Timestamp (UTC)", entry.timestamp_utc || "-", true],
        ["Session", entry.session_id || "-", true],
        ["Source / Zone", String(entry.source || "-") + " / " + String(entry.zone || "-"), true],
        ["Severity", String(entry.severity || "-") + (entry.is_observed ? " (observe)" : ""), true],
        ["Verdict Allow", String(Boolean(entry.verdict_allow)), true],
        ["Action", entry.action || "-", true],
        ["Tool", entry.tool_name || "-", true],
        ["Rule ID", entry.rule_id || "-", true],
        ["Reason Code", entry.reason_code || "-", true],
        ["Reason", entry.reason || "-", false],
      ]);

      var sigText = entry.sig
        ? String(entry.sig.alg || "") + " kid=" + String(entry.sig.kid || "") + " val=" + String(entry.sig.val || "")
        : "unsigned";
      addSection("Cryptographic Proof & Chain", [
        ["prev_hash", entry.prev_hash || "-", true],
        ["entry_hash", entry.entry_hash || "-", true],
        ["artifact_sha256", entry.artifact_sha256 || "-", true],
        ["signature", sigText, true],
      ]);

      var redSec = el("section", "inspector-section");
      redSec.appendChild(el("h3", null, "Redactions (" + String((entry.redactions || []).length) + ")"));
      if (Array.isArray(entry.redactions) && entry.redactions.length) {
        redSec.appendChild(el("pre", "code-block", JSON.stringify(entry.redactions, null, 2)));
      } else {
        redSec.appendChild(el("p", "muted", "No redactions recorded on this entry."));
      }
      drawerContentEl.appendChild(redSec);

      var metaSec = el("section", "inspector-section");
      metaSec.appendChild(el("h3", null, "Metadata"));
      metaSec.appendChild(el("pre", "code-block", JSON.stringify(entry.metadata || {}, null, 2)));
      drawerContentEl.appendChild(metaSec);

      drawerEl.classList.remove("hidden");
      drawerEl.setAttribute("aria-hidden", "false");
    }

    function closeInspector() {
      drawerEl.classList.add("hidden");
      drawerEl.setAttribute("aria-hidden", "true");
    }

    function renderTimeline() {
      clearNode(timelineBodyEl);
      var sev = sevFilterEl.value;
      var zone = zoneFilterEl.value;
      var sid = sessionFilterEl.value;
      var q = searchFilterEl.value.trim().toLowerCase();

      var filtered = state.entries.filter(function (ev) {
        if (sev !== "ALL" && ev.severity !== sev) {
          return false;
        }
        if (zone !== "ALL" && ev.zone !== zone) {
          return false;
        }
        if (sid !== "ALL" && ev.session_id !== sid) {
          return false;
        }
        if (q) {
          var hay = [ev.seq, ev.tool_name, ev.rule_id, ev.reason_code, ev.reason, ev.action, ev.session_id]
            .join(" ")
            .toLowerCase();
          if (hay.indexOf(q) === -1) {
            return false;
          }
        }
        return true;
      });

      if (!filtered.length) {
        timelineEmptyEl.classList.remove("hidden");
        return;
      }
      timelineEmptyEl.classList.add("hidden");

      filtered.forEach(function (ev) {
        var tr = el("tr", "timeline-row");
        tr.appendChild(el("td", "mono", ev.seq));
        tr.appendChild(el("td", "mono", ev.timestamp_utc || "-"));
        var sevTd = el("td");
        sevTd.appendChild(el("span", "sev-badge sev-" + String(ev.severity || "INFO"), ev.severity || "INFO"));
        tr.appendChild(sevTd);
        tr.appendChild(el("td", "mono", ev.zone || "-"));
        tr.appendChild(el("td", "mono", ev.action || "-"));
        tr.appendChild(el("td", "mono", ev.tool_name || "-"));
        tr.appendChild(el("td", "mono", ev.rule_id || "-"));
        tr.appendChild(el("td", null, ev.reason || "-"));
        tr.addEventListener("click", function () {
          openInspector(ev);
        });
        timelineBodyEl.appendChild(tr);
      });
    }

    function startLiveTail() {
      if (!state.selectedLedgerId) {
        return;
      }
      stopLiveTail();
      hideTailAlert();
      var url = "/api/v1/ledgers/" + encodeURIComponent(state.selectedLedgerId) + "/stream";
      var es = new EventSource(url);
      state.eventSource = es;
      state.liveTailActive = true;
      liveTailBtnEl.textContent = "Stop Live Tail";
      liveTailBtnEl.classList.add("btn-active");

      es.addEventListener("verification", function (msg) {
        var ver = JSON.parse(msg.data);
        state.verification = ver;
        renderVerificationBanner(ver);
      });

      es.addEventListener("entry", function (msg) {
        var entry = JSON.parse(msg.data);
        var exists = state.entries.some(function (item) {
          return item.seq === entry.seq && item.entry_hash === entry.entry_hash;
        });
        if (!exists) {
          state.entries.push(entry);
          if (state.verification) {
            state.verification.entry_count = state.entries.length;
            state.verification.last_seq = entry.seq;
            state.verification.last_hash = entry.entry_hash;
            if (entry.severity === "BLOCK" && state.report) {
              state.report.block_count = (state.report.block_count || 0) + 1;
            }
            if (entry.severity === "AAD_FIRE" && state.report) {
              state.report.aad_count = (state.report.aad_count || 0) + 1;
            }
            renderVerificationBanner(state.verification);
          }
          updateFilterOptions(state.entries);
          renderKpis(state.report || {}, state.entries);
          renderTimeline();
        }
      });

      es.addEventListener("integrity_break", function (msg) {
        var detail = JSON.parse(msg.data);
        showTailAlert("danger", "Integrity break detected during live tail: " + String(detail.reason || "Verification failed."));
        stopLiveTail();
        if (state.selectedLedgerId) {
          apiClient.get("/api/v1/ledgers/" + encodeURIComponent(state.selectedLedgerId) + "/verify").then(renderVerificationBanner);
        }
      });

      es.addEventListener("rotated_or_truncated", function (msg) {
        var detail = JSON.parse(msg.data);
        showTailAlert("warn", String(detail.reason || "Ledger rotated or truncated; click Refresh to re-verify from genesis."));
        stopLiveTail();
      });

      es.addEventListener("session_expired", function (msg) {
        var detail = JSON.parse(msg.data);
        showTailAlert("danger", String(detail.reason || "UI session expired; re-open URL to continue."));
        stopLiveTail();
      });

      es.addEventListener("error", function () {
        if (state.liveTailActive) {
          showTailAlert("warn", "Live tail stream disconnected.");
          stopLiveTail();
        }
      });
    }

    function selectLedger(ledgerId) {
      stopLiveTail();
      hideTailAlert();
      closeInspector();
      state.selectedLedgerId = ledgerId;
      renderLedgerList();
      updateExportLinks(ledgerId);
      return apiClient.get("/api/v1/ledgers/" + encodeURIComponent(ledgerId) + "/report").then(function (data) {
        state.verification = data.verification || null;
        state.report = data.report || null;
        state.entries = Array.isArray(data.entries) ? data.entries : [];
        renderVerificationBanner(state.verification);
        updateFilterOptions(state.entries);
        renderKpis(state.report, state.entries);
        renderTimeline();
      });
    }

    function refreshLedgers() {
      return apiClient.get("/api/v1/ledgers").then(function (data) {
        state.ledgers = Array.isArray(data.ledgers) ? data.ledgers : [];
        if (data.hmac_verifier_loaded) {
          hmacPillEl.textContent = "HMAC: " + String(data.hmac_key_id || "loaded");
          hmacPillEl.className = "pill pill-ok";
          hmacPillEl.classList.remove("hidden");
        } else {
          hmacPillEl.classList.add("hidden");
        }
        renderLedgerList();
        if (state.selectedLedgerId) {
          var stillPresent = state.ledgers.some(function (l) {
            return l.id === state.selectedLedgerId;
          });
          if (stillPresent) {
            return selectLedger(state.selectedLedgerId);
          }
          state.selectedLedgerId = null;
        }
        if (state.ledgers.length > 0) {
          return selectLedger(state.ledgers[0].id);
        }
        updateExportLinks(null);
        renderVerificationBanner(null);
        state.report = null;
        state.entries = [];
        renderKpis(null, []);
        renderTimeline();
        return null;
      });
    }

    sevFilterEl.addEventListener("change", renderTimeline);
    zoneFilterEl.addEventListener("change", renderTimeline);
    sessionFilterEl.addEventListener("change", renderTimeline);
    searchFilterEl.addEventListener("input", renderTimeline);
    drawerCloseEl.addEventListener("click", closeInspector);
    liveTailBtnEl.addEventListener("click", function () {
      if (state.liveTailActive) {
        stopLiveTail();
      } else {
        startLiveTail();
      }
    });

    return {
      refreshLedgers: refreshLedgers,
      selectLedger: selectLedger,
    };
  }

  window.MellynAuditExplorer = {
    create: createAuditExplorer,
  };
})();
