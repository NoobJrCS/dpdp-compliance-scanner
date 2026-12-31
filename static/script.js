// static/script.js
// ---------------------------------------------------------------
// DPDP Compliance Scanner — Frontend Logic
//
// Handles:
//   - Scan form submission
//   - SSE progress stream connection
//   - Real-time UI updates (progress bar, log, stage indicators)
//   - Results panel population
//   - PDF download trigger
// ---------------------------------------------------------------

let currentJobId     = null;
let eventSource      = null;
let currentScanResult = null;
let activeCheckFilter = "all";


// ── Theme (Dark / Light) ─────────────────────────────────────────

function initTheme() {
    const saved = localStorage.getItem("dpdp_theme");
    const prefersDark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
    const theme = saved || (prefersDark ? "dark" : "light");
    applyTheme(theme);
}

function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem("dpdp_theme", theme);
    const icon = el("themeIcon");
    const label = el("themeLabel");
    if (icon && label) {
        if (theme === "dark") {
            icon.textContent = "☀️";
            label.textContent = "Light Mode";
        } else {
            icon.textContent = "🌙";
            label.textContent = "Dark Mode";
        }
    }
}

function openReportsFolder() {
    fetch('/open-reports-folder', { method: 'POST' })
        .then(res => res.json())
        .then(data => {
            if (data.status !== 'ok') {
                alert('Could not open reports folder: ' + (data.error || 'Unknown error'));
            }
        })
        .catch(err => {
            console.error('Error opening reports folder:', err);
            alert('Could not communicate with the application backend.');
        });
}

function toggleTheme() {
    const current = document.documentElement.getAttribute("data-theme") || "light";
    const next = current === "dark" ? "light" : "dark";
    applyTheme(next);
}

// Initialize theme immediately
if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initTheme);
} else {
    initTheme();
}


// ── Helpers ─────────────────────────────────────────────────────

function show(id)   { const element = document.getElementById(id); if (element) element.classList.remove("hidden"); }
function hide(id)   { const element = document.getElementById(id); if (element) element.classList.add("hidden"); }
function el(id)     { return document.getElementById(id); }
function text(id, v){ const element = el(id); if (element) element.textContent = v; }


// ── Prefill domain from chip button ─────────────────────────────

function prefill(domain) {
    el("domainInput").value = domain;
    el("domainInput").focus();
}


// ── Start a new scan ─────────────────────────────────────────────

async function startScan() {
    const domain = el("domainInput").value.trim()
        .replace(/^https?:\/\//i, "")
        .replace(/\/$/, "");

    if (!domain) {
        el("domainInput").focus();
        el("domainInput").style.borderColor = "var(--red)";
        setTimeout(() => el("domainInput").style.borderColor = "", 1500);
        return;
    }

    // Reset UI state
    closeEventSource();
    resetProgressPanel();
    hide("resultsCard");
    hide("errorCard");
    hide("inconclusiveCard");
    hide("verifyVerdict");
    hide("passiveAuditCard");
    hide("remediationDiffBanner");
    hide("statutoryDeepDiveCard");
    hide("forensicEvidenceCard");
    hide("withdrawalParityBox");
    hide("dsarAuditSection");
    hide("downloadEvidenceBtn");

    // Disable the scan button
    el("scanBtn").disabled = true;
    text("scanBtnText", "Scanning...");

    // Show progress panel
    text("progressTitle", "Scanning...");
    text("progressDomain", domain);
    show("progressCard");
    show("spinner");

    // POST to /scan to start the background job
    try {
        const response = await fetch("/scan", {
            method:  "POST",
            headers: { "Content-Type": "application/json" },
            body:    JSON.stringify({ domain })
        });

        if (!response.ok) {
            const err = await response.json();
            showError(err.error || "Failed to start scan.");
            return;
        }

        const data = await response.json();
        currentJobId = data.job_id;

        // Open the SSE progress stream
        connectProgressStream(currentJobId);

    } catch (err) {
        showError(`Network error: ${err.message}`);
    }
}


// ── SSE: Connect to progress stream ─────────────────────────────

let streamFinished = false;

function connectProgressStream(jobId) {
    streamFinished = false;
    eventSource = new EventSource(`/progress/${jobId}`);

    // Progress updates
    eventSource.addEventListener("progress", (e) => {
        try {
            const data = JSON.parse(e.data);
            updateProgress(data);
        } catch (_) {}
    });

    // Final result
    eventSource.addEventListener("result", (e) => {
        streamFinished = true;
        closeEventSource();
        try {
            const data = JSON.parse(e.data);
            showResults(data);
        } catch (err) {
            showError("Failed to parse scan results: " + err.message);
        }
    });

    // Inconclusive scan (robots.txt disallow, bot challenge gate)
    eventSource.addEventListener("inconclusive", (e) => {
        streamFinished = true;
        closeEventSource();
        try {
            const data = JSON.parse(e.data);
            showInconclusive(data);
        } catch (_) {
            showInconclusive({});
        }
    });

    // Server-side scan error
    eventSource.addEventListener("scan_error", (e) => {
        streamFinished = true;
        closeEventSource();
        let msg = "An unexpected error occurred.";
        try {
            const data = JSON.parse(e.data);
            msg = data.message || msg;
        } catch (_) {}
        showError(msg);
    });

    // SSE connection error (network issue)
    eventSource.onerror = () => {
        if (!streamFinished && currentJobId) {
            closeEventSource();
            showError("Lost connection to the server. Please try again.");
        }
    };
}


function closeEventSource() {
    if (eventSource) {
        eventSource.close();
        eventSource = null;
    }
}


// ── Update progress UI ───────────────────────────────────────────

function updateProgress(data) {
    const { stage, message, percent } = data;

    // Update progress bar
    el("progressBar").style.width = `${percent}%`;
    text("progressPercent", `${percent}%`);

    // Add log line
    const logBox = el("logBox");
    // Remove "latest" class from previous line
    const prev = logBox.querySelector(".latest");
    if (prev) prev.classList.remove("latest");

    const line = document.createElement("span");
    line.className = "log-line latest";
    line.textContent = message;
    logBox.appendChild(line);
    logBox.scrollTop = logBox.scrollHeight;

    // Update stage indicators
    const stageOrder = ["crawl", "tracker", "audit", "verify", "score", "report"];
    const stageIndex  = stageOrder.indexOf(stage);

    stageOrder.forEach((s, i) => {
        const el_stage = el(`stage-${s}`);
        if (!el_stage) return;

        if (i < stageIndex) {
            el_stage.className = "stage done";
        } else if (i === stageIndex) {
            el_stage.className = "stage active";
        } else {
            el_stage.className = "stage";
        }
    });

    // Update title when done
    if (stage === "done") {
        text("progressTitle", "Scan Complete");
        hide("spinner");
        stageOrder.forEach(s => {
            const el_stage = el(`stage-${s}`);
            if (el_stage) el_stage.className = "stage done";
        });
    }
}


// ── Show results panel ───────────────────────────────────────────

function showResults(data, skipNotify = false) {
    hide("spinner");
    if (data.job_id) currentJobId = data.job_id;
    currentScanResult = data;
    hide("progressCard");
    hide("errorCard");
    hide("inconclusiveCard");
    show("resultsCard");

    // ── Remediation Delta Banner (Before vs. After) ────────────
    const rd = data.remediation_diff;
    if (rd && rd.has_previous) {
        const banner = el("remediationDiffBanner");
        const badge = el("diffScoreBadge");
        const deltaSign = rd.score_delta > 0 ? "+" : "";
        badge.textContent = `${deltaSign}${rd.score_delta} pts`;
        banner.className = "remediation-diff-banner " + (rd.score_delta > 0 ? "diff-improved" : (rd.score_delta < 0 ? "diff-regressed" : "diff-neutral"));
        text("diffTitle", `Before vs. After Remediation Progression (${rd.grade_transition})`);
        text("diffSubtitle", `Compared against previous audit on ${rd.previous_date} (Prior Score: ${rd.previous_score}/100)`);

        const detailParts = [];
        detailParts.push(`<span>Pre-Consent Trackers: <strong>${rd.trackers_before} &rarr; ${rd.trackers_after}</strong></span>`);
        if (rd.fixed_checks && rd.fixed_checks.length > 0) {
            detailParts.push(`<span class="diff-good">✓ Remediated: ${rd.fixed_checks.map(c => escapeHtml(c.rule_id)).join(", ")}</span>`);
        }
        if (rd.regressed_checks && rd.regressed_checks.length > 0) {
            detailParts.push(`<span class="diff-bad">✗ Regressed: ${rd.regressed_checks.map(c => escapeHtml(c.rule_id)).join(", ")}</span>`);
        }
        if (rd.trackers_removed && rd.trackers_removed.length > 0) {
            detailParts.push(`<span class="diff-good">✓ Gated/Removed: ${rd.trackers_removed.map(t => escapeHtml(t)).join(", ")}</span>`);
        }
        el("diffDetails").innerHTML = detailParts.join(" &bull; ");
        show("remediationDiffBanner");
    } else {
        hide("remediationDiffBanner");
    }

    // Re-enable scan button
    el("scanBtn").disabled = false;
    text("scanBtnText", "Scan Now");

    // Score circle
    const circle = el("scoreCircle");
    circle.style.borderColor = data.color;
    el("scoreNumber").style.color = data.color;
    text("scoreNumber", data.score);

    // Grade and risk level
    el("scoreGrade").style.color = data.color;
    text("scoreGrade", `Grade ${data.grade}`);
    text("scoreRisk",  data.risk_level);
    text("scoreUrl",   data.target_url);
    text("scoreMeta",  `Scanned on ${data.scan_date} in ${data.duration}s`);

    // Stats
    text("statPassed",   data.passed);
    text("statFailed",   data.failed);
    text("statCritical", data.critical);
    text("statHigh",     data.high);
    text("statMedium",   data.medium);

    // Verification verdict
    if (data.verification_verdict) {
        const verdictConfig = {
            "authentic":         { icon: "✅", text: "Contact Verification: Authentic",              cls: "verify-authentic"  },
            "suspicious":        { icon: "⚠️", text: "Contact Verification: Suspicious — review needed", cls: "verify-suspicious" },
            "fake_detected":     { icon: "❌", text: "Contact Verification: Fake/Placeholder detected",  cls: "verify-fake"       },
            "no_contacts_found": { icon: "❓", text: "Contact Verification: No contacts found",          cls: "verify-unknown"    },
        };
        const vc = verdictConfig[data.verification_verdict] || verdictConfig["no_contacts_found"];
        const vBox = el("verifyVerdict");
        vBox.className = `verify-verdict ${vc.cls}`;
        text("verifyIcon", vc.icon);
        text("verifyText", vc.text);
        show("verifyVerdict");
    }

    // Interactive Checks table
    const tbody = el("checksBody");
    tbody.innerHTML = "";

    const allEntries = Object.entries(data.checks || {});
    let failCount = 0;
    let passCount = 0;
    let critCount = 0;

    allEntries.forEach(([ruleId, check]) => {
        if (check.passed) passCount++;
        else failCount++;

        const isCritOrHigh = check.severity === "Critical" || check.severity === "High";
        if (isCritOrHigh) critCount++;

        const passBadge = check.passed
            ? '<span class="badge badge-pass">Pass</span>'
            : '<span class="badge badge-fail">Fail</span>';
        const sevBadge = `<span class="badge badge-${check.severity.toLowerCase()}">${check.severity}</span>`;

        // Main clickable row
        const row = document.createElement("tr");
        row.className = `check-row ${check.passed ? 'check-pass' : 'check-fail'} ${isCritOrHigh ? 'check-critical-high' : ''}`;
        row.id = `row-${ruleId}`;
        row.setAttribute("onclick", `toggleCheckDetail('${ruleId}')`);
        row.innerHTML = `
            <td><strong class="rule-id-cell">${ruleId}</strong></td>
            <td>
                <div class="check-label-cell">
                    <span>${escapeHtml(check.label)}</span>
                </div>
            </td>
            <td>${sevBadge}</td>
            <td>${passBadge}</td>
            <td class="text-center"><span class="chevron" id="chevron-${ruleId}">▶</span></td>
        `;
        tbody.appendChild(row);

        // Accordion detail drawer row
        const detailRow = document.createElement("tr");
        detailRow.className = "check-detail-row hidden";
        detailRow.id = `detail-${ruleId}`;
        detailRow.innerHTML = `
            <td colspan="5">
                <div class="check-detail-box">
                    <div class="detail-grid">
                        <div class="detail-item">
                            <span class="detail-label">Legal Requirement (DPDP Act 2023):</span>
                            <div class="detail-text">${escapeHtml(check.description || 'Statutory requirement under the DPDP Act 2023.')}</div>
                        </div>
                        <div class="detail-item">
                            <span class="detail-label">Remediation Guidance:</span>
                            <div class="detail-text rec-highlight">${escapeHtml(check.recommendation || 'Ensure compliant implementation in accordance with statutory guidelines.')}</div>
                        </div>
                        <div class="detail-meta-row">
                            <span class="meta-tag"><strong>Method:</strong> ${escapeHtml((check.check_type || '').replace(/_/g, ' '))}</span>
                            <span class="meta-tag"><strong>Points:</strong> ${check.points_deducted > 0 ? '−' + check.points_deducted + ' points' : '0 points deducted (Compliant)'}</span>
                        </div>
                    </div>
                </div>
            </td>
        `;
        tbody.appendChild(detailRow);
    });

    // Update filter counts
    text("filterAllCount", allEntries.length);
    text("filterFailCount", failCount);
    text("filterPassCount", passCount);
    text("filterCritCount", critCount);

    // Apply current filter
    filterChecks(activeCheckFilter || "all");

    // Score deductions
    if (data.deductions && data.deductions.length > 0) {
        el("deductionsLabel").style.display = "";
        const list = el("deductionsList");
        list.innerHTML = "";
        data.deductions.forEach(d => {
            const row = document.createElement("div");
            row.className = "deduction-row";
            row.innerHTML = `
                <span class="deduction-pts">−${d.points_deducted}pts</span>
                <span class="badge badge-${d.severity.toLowerCase()}">${d.severity}</span>
                <span class="deduction-label">${d.label}</span>
            `;
            list.appendChild(row);
        });
    }

    // Passive pre-consent audit findings
    if (data.passive_audit) {
        const pa = data.passive_audit;
        const summ = pa.summary || {};

        // Inconclusive state (bot protection)
        if (pa.status === "inconclusive") {
            show("passiveInconclusiveAlert");
            text("passiveInconclusiveText", pa.error || "Bot-protection challenge was served. Passive audit findings are not reliable.");
            el("passiveStatusBadge").textContent = "Inconclusive";
            el("passiveStatusBadge").className = "passive-badge badge-inconclusive";
        } else {
            hide("passiveInconclusiveAlert");
            el("passiveStatusBadge").textContent = "Readiness Verified";
            el("passiveStatusBadge").className = "passive-badge badge-active";
        }

        // Numbers
        text("statTrackersCount", summ.trackers_count ?? (pa.tracker_requests ? pa.tracker_requests.length : 0));
        text("statTrackerCookiesCount", summ.tracker_cookies_count ?? (pa.tracker_cookies ? pa.tracker_cookies.length : 0));
        text("statCookieIssuesCount", summ.cookie_issues_count ?? (pa.cookie_issues ? pa.cookie_issues.length : 0));
        text("statMissingHeadersCount", summ.missing_headers_count ?? (pa.missing_headers ? pa.missing_headers.length : 0));

        // Trackers list
        const trList = el("passiveTrackersList");
        trList.innerHTML = "";
        const trackers = pa.tracker_requests || [];
        if (trackers.length === 0) {
            trList.innerHTML = '<div class="passive-empty">✓ No known trackers fired before user interaction.</div>';
        } else {
            const table = document.createElement("table");
            table.className = "passive-mini-table";
            table.innerHTML = `
                <thead>
                    <tr>
                        <th>Tracker</th>
                        <th>Category</th>
                        <th>Requests</th>
                    </tr>
                </thead>
                <tbody>
                    ${trackers.map(t => `
                        <tr>
                            <td><strong>${escapeHtml(t.name)}</strong></td>
                            <td><span class="category-badge category-${escapeHtml(t.category || 'other')}">${escapeHtml(t.category || 'other')}</span></td>
                            <td><span class="req-count-badge">${t.request_count || 1}x</span></td>
                        </tr>
                    `).join("")}
                </tbody>
            `;
            trList.appendChild(table);
        }

        // Monitoring / APM tools (separate section)
        if (pa.monitoring_requests && pa.monitoring_requests.length > 0) {
            const monBox = document.createElement("div");
            monBox.style.marginTop = "12px";
            monBox.style.paddingTop = "8px";
            monBox.style.borderTop = "1px dashed var(--border-color, #e2e8f0)";
            monBox.innerHTML = `
                <div style="font-size: 0.8rem; font-weight: 600; color: var(--text-muted, #64748b); margin-bottom: 6px;">
                    🔧 Performance Monitoring (APM / Diagnostics — Excluded from Tracker Count):
                </div>
                <table class="passive-mini-table">
                    <thead>
                        <tr>
                            <th>Diagnostic Tool</th>
                            <th>Role</th>
                            <th>Requests</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${pa.monitoring_requests.map(m => `
                            <tr>
                                <td><strong>${escapeHtml(m.name)}</strong></td>
                                <td><span class="category-badge" style="background: rgba(100, 116, 139, 0.12); color: var(--text-muted, #64748b);">diagnostics</span></td>
                                <td><span class="req-count-badge">${m.request_count || 1}x</span></td>
                            </tr>
                        `).join("")}
                    </tbody>
                </table>
            `;
            trList.appendChild(monBox);
        }

        // Cookie issues list
        const ckList = el("passiveCookiesList");
        ckList.innerHTML = "";
        const cookieIssues = pa.cookie_issues || [];
        if (cookieIssues.length === 0) {
            ckList.innerHTML = '<div class="passive-empty">✓ All observed cookies set appropriate security flags.</div>';
        } else {
            const table = document.createElement("table");
            table.className = "passive-mini-table";
            table.innerHTML = `
                <thead>
                    <tr>
                        <th>Cookie</th>
                        <th>Domain</th>
                        <th>Security Issues</th>
                    </tr>
                </thead>
                <tbody>
                    ${cookieIssues.slice(0, 10).map(c => `
                        <tr>
                            <td><code>${escapeHtml(c.name)}</code></td>
                            <td class="muted-cell">${escapeHtml(c.domain || '')}</td>
                            <td><span class="flag-issue-pill">${escapeHtml((c.issues || []).join(", "))}</span></td>
                        </tr>
                    `).join("")}
                </tbody>
            `;
            ckList.appendChild(table);
            if (cookieIssues.length > 10) {
                const note = document.createElement("div");
                note.className = "passive-more-note";
                note.textContent = `... and ${cookieIssues.length - 10} more cookie flag issues (see PDF report for complete list).`;
                ckList.appendChild(note);
            }
        }

        // Security headers list
        const hdList = el("passiveHeadersList");
        hdList.innerHTML = "";
        const missingHeaders = pa.missing_headers || [];
        const table = document.createElement("table");
        table.className = "passive-mini-table";
        table.innerHTML = `
            <thead>
                <tr>
                    <th>Security Header</th>
                    <th>Status</th>
                    <th>Purpose</th>
                </tr>
            </thead>
            <tbody>
                ${missingHeaders.map(h => `
                    <tr>
                        <td><strong>${escapeHtml(h.header)}</strong></td>
                        <td><span class="badge badge-fail">Missing</span></td>
                        <td class="muted-cell">${escapeHtml(h.why || '')}</td>
                    </tr>
                `).join("")}
                ${missingHeaders.length === 0 ? '<tr><td colspan="3" class="passive-empty">✓ All key security headers are configured.</td></tr>' : ''}
            </tbody>
        `;
        hdList.appendChild(table);

        // Cross-Border Data Transfer (DPDP Sec. 16)
        const cbSection = el("passiveCrossBorderSection");
        const cbData = pa.cross_border_transfers;
        if (cbData && cbData.destinations && cbData.destinations.length > 0) {
            show("passiveCrossBorderSection");
            const summary = cbData.summary || {};
            const cbCount = summary.cross_border_count || 0;
            const domCount = summary.domestic_count || 0;
            const totalCount = summary.total_destinations || 0;

            const sumText = el("crossBorderSummaryText");
            if (sumText) {
                if (cbCount > 0) {
                    sumText.innerHTML = `⚠️ <strong>${cbCount} of ${totalCount}</strong> third-party destination(s) route technical telemetry across national borders outside India.`;
                    sumText.className = "crossborder-stat warning";
                } else {
                    sumText.innerHTML = `✓ All <strong>${totalCount}</strong> third-party destination(s) resolve within domestic Indian infrastructure.`;
                    sumText.className = "crossborder-stat safe";
                }
            }

            const tagsEl = el("crossBorderTags");
            if (tagsEl) {
                const jurisdictions = summary.jurisdictions || [];
                tagsEl.innerHTML = jurisdictions.map(j => `
                    <span class="country-tag ${j.is_cross_border ? 'cross-border' : 'domestic'}">
                        ${escapeHtml(j.flag || '🌐')} ${escapeHtml(j.country)} <strong>(${j.count})</strong>
                    </span>
                `).join("");
            }

            const cbBody = el("crossBorderBody");
            if (cbBody) {
                cbBody.innerHTML = cbData.destinations.map(d => `
                    <tr>
                        <td><code>${escapeHtml(d.host)}</code></td>
                        <td>${escapeHtml(d.flag || '🌐')} ${escapeHtml(d.country || 'Unknown')}</td>
                        <td class="muted-cell">${escapeHtml(d.org || 'Cloud Hosting')}</td>
                        <td>
                            <span class="badge ${d.is_cross_border ? 'badge-fail' : 'badge-pass'}">
                                ${d.is_cross_border ? 'Cross-Border' : 'Domestic'}
                            </span>
                        </td>
                    </tr>
                `).join("");
            }
        } else {
            hide("passiveCrossBorderSection");
        }

        // Post-Consent CMP Audit
        const cmpSection = el("passiveCmpSection");
        const cmpData = pa.post_consent_audit;
        if (cmpData && cmpData.banner_detected) {
            show("passiveCmpSection");
            const badgeEl = el("cmpVerdictBadge");
            const detailsEl = el("cmpDetailsText");
            const postTrackersEl = el("cmpPostTrackers");

            let badgeCls = "cmp-pass";
            if (cmpData.consent_evasion_detected) {
                badgeCls = "cmp-fail";
            } else if (cmpData.dark_pattern_detected) {
                badgeCls = "cmp-warn";
            }

            badgeEl.className = `cmp-verdict-pill ${badgeCls}`;
            badgeEl.textContent = cmpData.verdict || "CMP Interaction Tested";

            let detailHtml = `<strong>Detected CMP:</strong> ${escapeHtml(cmpData.cmp_vendor)} &bull; `;
            if (cmpData.has_reject_option) {
                detailHtml += `<strong>Reject Option:</strong> Available ('${escapeHtml(cmpData.reject_button_text || 'Reject')}') &bull; `;
            } else {
                detailHtml += `<strong class="text-danger">Reject Option:</strong> None (Forced Consent) &bull; `;
            }

            if (cmpData.dark_pattern_detected) {
                detailHtml += `<div class="cmp-dark-detail">⚠️ ${escapeHtml(cmpData.dark_pattern_detail)}</div>`;
            } else if (cmpData.remediation) {
                detailHtml += `<div class="cmp-remediation-line">ℹ️ ${escapeHtml(cmpData.remediation)}</div>`;
            }
            detailsEl.innerHTML = detailHtml;

            if (cmpData.post_reject_trackers && cmpData.post_reject_trackers.length > 0) {
                show("cmpPostTrackers");
                postTrackersEl.innerHTML = `
                    <div class="cmp-evasion-title">🚨 Trackers Firing AFTER Explicit Rejection:</div>
                    <ul>
                        ${cmpData.post_reject_trackers.map(t => `
                            <li><strong>${escapeHtml(t.name)}</strong> (${escapeHtml(t.category)})</li>
                        `).join("")}
                    </ul>
                `;
            } else {
                hide("cmpPostTrackers");
            }

            // Section 6(4) Consent Withdrawal Parity
            const cw = pa.consent_withdrawal_audit;
            if (cw) {
                show("withdrawalParityBox");
                const wBadge = el("withdrawalBadge");
                if (wBadge) {
                    wBadge.textContent = cw.parity_compliant ? "✓ Parity Verified" : "⚠ Withdrawal Gap";
                    wBadge.className = `pill ${cw.parity_compliant ? "pill-authentic" : "pill-suspicious"}`;
                }
                const wDet = el("withdrawalDetail");
                if (wDet) {
                    wDet.innerHTML = `
                        <div><strong>${escapeHtml(cw.control_type || "None")}</strong>${cw.control_label ? ` (&ldquo;${escapeHtml(cw.control_label)}&rdquo;)` : ""} &mdash; ${escapeHtml(cw.verdict || "")}</div>
                        ${cw.remediation ? `<div class="cmp-remediation-line">ℹ️ ${escapeHtml(cw.remediation)}</div>` : ""}
                    `;
                }
            } else {
                hide("withdrawalParityBox");
            }
        } else {
            hide("passiveCmpSection");
            hide("withdrawalParityBox");
        }

        // Forms issues
        const formIssues = pa.form_issues || [];
        const formsSection = el("passiveFormsSection");
        if (formIssues && formIssues.length > 0) {
            show("passiveFormsSection");
            const formsList = el("passiveFormsList");
            formsList.innerHTML = formIssues.map(f => `
                <div class="form-issue-row">
                    <span class="badge badge-fail">${escapeHtml(f.type || 'Security Concern')}</span>
                    <span class="form-issue-detail">${escapeHtml(f.detail || '')}</span>
                </div>
            `).join("");
        } else {
            hide("passiveFormsSection");
        }

        show("passiveAuditCard");
    } else {
        hide("passiveAuditCard");
    }

    // ── Statutory Deep-Dive Section (Section 8 & Section 9) ─────
    const ret = data.retention_audit;
    const ch = data.children_audit;
    if (ret || ch) {
        show("statutoryDeepDiveCard");
        if (ret) {
            const retBadge = el("retentionClarityBadge");
            if (retBadge) {
                retBadge.textContent = ret.clarity_level || (ret.compliant ? "Purpose-Bound" : "Deficient");
                retBadge.className = `pill ${ret.compliant ? "pill-authentic" : "pill-suspicious"}`;
            }
            text("retentionNote", ret.notes || "");

            const vagueBox = el("retentionVagueList");
            if (vagueBox) {
                if (ret.vague_indicators && ret.vague_indicators.length > 0) {
                    show("retentionVagueList");
                    vagueBox.innerHTML = `<strong>Flagged Indefinite Language:</strong><ul>${ret.vague_indicators.map(v => `<li>&ldquo;${escapeHtml(v)}&rdquo;</li>`).join("")}</ul>`;
                } else {
                    hide("retentionVagueList");
                }
            }

            const concreteBox = el("retentionConcreteList");
            if (concreteBox) {
                if (ret.concrete_indicators && ret.concrete_indicators.length > 0) {
                    show("retentionConcreteList");
                    concreteBox.innerHTML = `<strong>Concrete Purpose Retention:</strong><ul>${ret.concrete_indicators.map(c => `<li>&ldquo;${escapeHtml(c)}&rdquo;</li>`).join("")}</ul>`;
                } else {
                    hide("retentionConcreteList");
                }
            }
        }

        if (ch) {
            const chBadge = el("childrenClarityBadge");
            if (chBadge) {
                chBadge.textContent = ch.clarity_level || (ch.compliant ? "Safeguards Present" : "Deficient");
                chBadge.className = `pill ${ch.compliant ? "pill-authentic" : "pill-suspicious"}`;
            }
            text("childrenNote", ch.notes || "");

            const riskBox = el("childrenRiskList");
            if (riskBox) {
                if (ch.risk_factors && ch.risk_factors.length > 0) {
                    show("childrenRiskList");
                    riskBox.innerHTML = `<strong>Section 9(3) Risk Factors:</strong><ul>${ch.risk_factors.map(r => `<li>${escapeHtml(r)}</li>`).join("")}</ul>`;
                } else {
                    hide("childrenRiskList");
                }
            }

            const clausesBox = el("childrenClausesList");
            if (clausesBox) {
                const clauses = [...(ch.under_18_clauses || []), ...(ch.parental_consent_clauses || [])];
                if (clauses.length > 0) {
                    show("childrenClausesList");
                    clausesBox.innerHTML = `<strong>Minor Safeguards / Parental Consent:</strong><ul>${clauses.map(c => `<li>&ldquo;${escapeHtml(c)}&rdquo;</li>`).join("")}</ul>`;
                } else {
                    hide("childrenClausesList");
                }
            }
        }
        // Chapter III DSAR & Rights Channel Verification
        const dsar = data.dsar_audit;
        if (dsar && dsar.mechanism_type) {
            show("dsarAuditSection");
            const dBadge = el("dsarClarityBadge");
            if (dBadge) {
                dBadge.textContent = dsar.mechanism_type;
                dBadge.className = `pill ${dsar.compliant ? "pill-authentic" : "pill-suspicious"}`;
            }
            text("dsarNote", dsar.notes || "");

            const linksWrap = el("dsarLinksWrap");
            if (linksWrap) {
                const urls = dsar.dsar_urls || [];
                const emails = dsar.email_channels || [];
                if (urls.length > 0 || emails.length > 0) {
                    show("dsarLinksWrap");
                    let html = "";
                    if (urls.length > 0) {
                        html += `<div class="dsar-url-list">${urls.map(u => `
                            <div class="dsar-url-item">
                                <span class="badge ${u.live ? 'badge-pass' : 'badge-fail'}">${u.live ? `HTTP ${u.http_status}` : (u.http_status || 'Unreachable')}</span>
                                <strong>${escapeHtml(u.label)}</strong>
                                <span class="muted-cell">${escapeHtml(u.url)}</span>
                            </div>
                        `).join("")}</div>`;
                    }
                    if (emails.length > 0) {
                        html += `<div style="font-size:0.78rem; color:var(--text-muted); margin-top:4px;">Privacy Contact Channels: ${emails.map(e => `<code>${escapeHtml(e)}</code>`).join(", ")}</div>`;
                    }
                    linksWrap.innerHTML = html;
                } else {
                    hide("dsarLinksWrap");
                }
            }
        } else {
            hide("dsarAuditSection");
        }
    } else {
        hide("statutoryDeepDiveCard");
    }

    // ── Forensic Visual Evidence Gallery ───────────────────────
    const fe = pa && pa.forensic_evidence;
    const gallery = el("evidenceGallery");
    if (fe && gallery && (fe.viewport_screenshot_b64 || fe.banner_screenshot_b64 || fe.post_reject_screenshot_b64)) {
        show("forensicEvidenceCard");
        text("evidenceTimestampBadge", fe.captured_at ? `Captured ${fe.captured_at}` : "Captured");
        const shots = [];
        if (fe.viewport_screenshot_b64) {
            shots.push({ title: "1. First-Load Pre-Consent Viewport", src: fe.viewport_screenshot_b64 });
        }
        if (fe.banner_screenshot_b64) {
            shots.push({ title: "2. Cookie Consent Banner Crop", src: fe.banner_screenshot_b64 });
        }
        if (fe.post_reject_screenshot_b64) {
            shots.push({ title: "3. Post-Reject Viewport State", src: fe.post_reject_screenshot_b64 });
        }
        gallery.innerHTML = shots.map((s, i) => `
            <div class="evidence-shot-card" onclick="openImageLightbox(this.querySelector('img').src, '${escapeHtml(s.title)}')">
                <div class="evidence-shot-title">${escapeHtml(s.title)}</div>
                <img src="${s.src}" class="evidence-shot-img" alt="${escapeHtml(s.title)}">
            </div>
        `).join("");
    } else {
        hide("forensicEvidenceCard");
    }

    // Toggle Raw Telemetry JSON Download Button
    if (data.evidence_available || (pa && pa.evidence_json_path)) {
        show("downloadEvidenceBtn");
    } else {
        hide("downloadEvidenceBtn");
    }

    if (!skipNotify) {
        triggerScanNotification(
            "DPDP Compliance Audit Complete",
            `Audit finished for ${data.target_url}: Grade ${data.grade} (${data.score}/100)`
        );
        refreshHistoryTable();
    }

    // Scroll to results
    el("resultsCard").scrollIntoView({ behavior: "smooth", block: "start" });
}


function escapeHtml(str) {
    if (!str) return "";
    return String(str)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}


// ── Show inconclusive panel ──────────────────────────────────────

function showInconclusive(data) {
    hide("spinner");
    hide("progressCard");
    hide("resultsCard");
    hide("errorCard");
    show("inconclusiveCard");

    el("scanBtn").disabled = false;
    text("scanBtnText", "Scan Now");

    const targetDomain = data.domain || el("domainInput").value.trim();
    text("inconclusiveDomain", targetDomain ? `Target: https://${targetDomain}` : "");
    text("inconclusiveReason", data.reason || "Automated scan could not be completed.");
    text("inconclusiveDetail", data.detail || "Verify manually in a standard web browser (DevTools > Network).");

    el("inconclusiveCard").scrollIntoView({ behavior: "smooth", block: "start" });
}


// ── Show error panel ─────────────────────────────────────────────

function showError(message) {
    hide("spinner");
    hide("progressCard");
    hide("inconclusiveCard");
    hide("verifyVerdict");
    hide("passiveAuditCard");
    hide("remediationDiffBanner");
    hide("statutoryDeepDiveCard");
    hide("forensicEvidenceCard");
    hide("withdrawalParityBox");
    hide("dsarAuditSection");
    hide("downloadEvidenceBtn");
    show("errorCard");

    el("scanBtn").disabled = false;
    text("scanBtnText", "Scan Now");
    text("errorMsg", message);

    el("errorCard").scrollIntoView({ behavior: "smooth", block: "start" });
}


// ── Interactive Checks Filtering & Accordion ─────────────────────

function filterChecks(type) {
    activeCheckFilter = type;
    ["all", "failed", "passed", "critical"].forEach(t => {
        const btn = el(`filter-${t}`);
        if (btn) {
            if (t === type) btn.classList.add("active");
            else btn.classList.remove("active");
        }
    });

    const tbody = el("checksBody");
    if (!tbody) return;

    const rows = tbody.querySelectorAll(".check-row");
    rows.forEach(row => {
        const ruleId = row.id.replace("row-", "");
        const detailRow = el(`detail-${ruleId}`);
        let showRow = false;

        if (type === "all") {
            showRow = true;
        } else if (type === "failed") {
            showRow = row.classList.contains("check-fail");
        } else if (type === "passed") {
            showRow = row.classList.contains("check-pass");
        } else if (type === "critical") {
            showRow = row.classList.contains("check-critical-high");
        }

        if (showRow) {
            row.style.display = "";
        } else {
            row.style.display = "none";
            if (detailRow) detailRow.classList.add("hidden");
            const chev = el(`chevron-${ruleId}`);
            if (chev) chev.classList.remove("rotated");
        }
    });
}

function toggleCheckDetail(ruleId) {
    const detailRow = el(`detail-${ruleId}`);
    const chev = el(`chevron-${ruleId}`);
    if (!detailRow) return;

    if (detailRow.classList.contains("hidden")) {
        detailRow.classList.remove("hidden");
        if (chev) chev.classList.add("rotated");
    } else {
        detailRow.classList.add("hidden");
        if (chev) chev.classList.remove("rotated");
    }
}


// ── Copy Scan Summary ────────────────────────────────────────────

function copyScanSummary() {
    if (!currentScanResult) {
        showToast("No scan results to copy yet.");
        return;
    }
    const d = currentScanResult;
    const lines = [
        `🛡 DPDP Compliance Assessment — ${d.target_url}`,
        `Score: ${d.score}/100 | Grade: ${d.grade} (${d.risk_level})`,
        `Scanned on: ${d.scan_date} (Duration: ${d.duration}s)`,
        `Compliance: ${d.passed} Passed / ${d.failed} Failed (${d.critical} Critical, ${d.high} High, ${d.medium} Medium)`,
        d.verification_verdict ? `Grievance Officer: ${d.verification_verdict.replace(/_/g, " ").toUpperCase()}` : "",
        "",
        "Key Deductions & Violations:"
    ];

    if (d.deductions && d.deductions.length > 0) {
        d.deductions.forEach(dec => {
            lines.push(` • [−${dec.points_deducted} pts] ${dec.rule_id}: ${dec.label} (${dec.severity})`);
        });
    } else {
        lines.push(" • All 12 statutory DPDP checks passed!");
    }

    if (d.passive_audit && d.passive_audit.status !== "inconclusive") {
        const pa = d.passive_audit;
        lines.push("");
        lines.push("Pre-Consent Tracking & Security:");
        lines.push(` • Trackers firing before consent: ${pa.tracker_requests ? pa.tracker_requests.length : 0}`);
        lines.push(` • Cookie flag issues: ${pa.cookie_issues ? pa.cookie_issues.length : 0}`);
        lines.push(` • Missing security headers: ${pa.missing_headers ? pa.missing_headers.length : 0}`);
    }

    const fullSummary = lines.filter(Boolean).join("\n");

    if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(fullSummary)
            .then(() => showToast("✓ Audit summary copied to clipboard!"))
            .catch(() => fallbackCopy(fullSummary));
    } else {
        fallbackCopy(fullSummary);
    }
}

function fallbackCopy(text) {
    const textarea = document.createElement("textarea");
    textarea.value = text;
    textarea.style.position = "fixed";
    textarea.style.opacity = "0";
    document.body.appendChild(textarea);
    textarea.select();
    try {
        document.execCommand("copy");
        showToast("✓ Audit summary copied to clipboard!");
    } catch (_) {
        showToast("Copy failed — please copy manually.");
    }
    document.body.removeChild(textarea);
}

function showToast(message) {
    const toast = el("toast");
    if (!toast) return;
    toast.textContent = message;
    toast.classList.remove("hidden");
    toast.classList.add("visible");
    setTimeout(() => {
        toast.classList.remove("visible");
        setTimeout(() => toast.classList.add("hidden"), 300);
    }, 2500);
}


// ── Download PDF ─────────────────────────────────────────────────

function downloadPDF() {
    if (!currentJobId) return;
    // Open the download URL in a new tab — browser handles the file download
    window.open(`/download/${currentJobId}`, "_blank");
}


function downloadPitchPDF() {
    if (!currentJobId) return;
    // Open the 1-page executive pitch download URL in a new tab
    window.open(`/download-pitch/${currentJobId}`, "_blank");
}


// ── Reset and start a new scan ───────────────────────────────────

function newScan() {
    closeEventSource();
    currentJobId = null;
    currentScanResult = null;
    activeCheckFilter = "all";

    hide("spinner");
    hide("resultsCard");
    hide("errorCard");
    hide("inconclusiveCard");
    hide("verifyVerdict");
    hide("passiveAuditCard");
    hide("remediationDiffBanner");
    hide("statutoryDeepDiveCard");
    hide("forensicEvidenceCard");
    hide("withdrawalParityBox");
    hide("dsarAuditSection");
    hide("downloadEvidenceBtn");
    hide("progressCard");
    resetProgressPanel();

    el("domainInput").value = "";
    el("domainInput").focus();

    el("scanBtn").disabled = false;
    text("scanBtnText", "Scan Now");

    // Scroll back to top
    window.scrollTo({ top: 0, behavior: "smooth" });
}


// ── Reset progress panel state ───────────────────────────────────

function resetProgressPanel() {
    hide("spinner");
    el("progressBar").style.width = "0%";
    text("progressPercent", "0%");
    el("logBox").innerHTML = "";

    ["crawl", "tracker", "audit", "verify", "score", "report"].forEach(s => {
        const stageEl = el(`stage-${s}`);
        if (stageEl) stageEl.className = "stage";
    });
}


// ── Allow pressing Enter to start scan ───────────────────────────

document.addEventListener("DOMContentLoaded", () => {
    hide("spinner");
    hide("progressCard");
    hide("resultsCard");
    hide("inconclusiveCard");
    hide("errorCard");
    hide("verifyVerdict");
    hide("passiveAuditCard");
    hide("remediationDiffBanner");
    hide("statutoryDeepDiveCard");
    hide("forensicEvidenceCard");
    hide("withdrawalParityBox");
    hide("dsarAuditSection");
    hide("downloadEvidenceBtn");

    el("domainInput").addEventListener("keydown", (e) => {
        if (e.key === "Enter") startScan();
    });
});

// ── BATCH SCANNING & TABS ────────────────────────────────────────

let currentAuditTab = "single";
let currentBatchId = null;
let batchEventSource = null;

function switchAuditTab(tab) {
    currentAuditTab = tab;
    if (tab === "single") {
        el("tabSingle").classList.add("active");
        el("tabBatch").classList.remove("active");
        show("singleScanWrap");
        hide("batchScanWrap");
    } else {
        el("tabBatch").classList.add("active");
        el("tabSingle").classList.remove("active");
        hide("singleScanWrap");
        show("batchScanWrap");
    }
}

function handleBatchFileSelect(event) {
    const file = event.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = function(e) {
        const text = e.target.result;
        const lines = text.split(/\r?\n/).map(l => l.trim()).filter(l => l);
        const extracted = [];
        lines.forEach(l => {
            const first = l.split(",")[0].trim().replace(/^["']|["']$/g, "");
            if (first && first.includes(".") && !first.toLowerCase().includes("domain") && !first.toLowerCase().includes("url")) {
                extracted.push(first);
            }
        });
        if (extracted.length > 0) {
            el("batchDomainsInput").value = extracted.join("\n");
            text("batchFileLabel", `Loaded ${extracted.length} domain(s) from ${file.name}`);
        } else {
            alert("No valid domains could be extracted from the selected file.");
        }
    };
    reader.readAsText(file);
}

async function startBatchScan() {
    const textVal = el("batchDomainsInput").value.trim();
    if (!textVal) {
        el("batchDomainsInput").focus();
        el("batchDomainsInput").style.borderColor = "var(--red)";
        setTimeout(() => el("batchDomainsInput").style.borderColor = "", 1500);
        return;
    }

    const domains = textVal.split(/\r?\n/).map(d => d.trim()).filter(d => d);
    if (domains.length === 0) return;

    closeBatchEventSource();
    hide("batchResultsCard");
    show("batchProgressCard");
    show("batchSpinner");
    el("batchProgressBar").style.width = "0%";
    text("batchProgressPercent", "0%");
    text("batchProgressTitle", `Batch Audit in Progress (0/${domains.length})`);
    text("batchProgressDomain", "Initializing sequential worker queue...");
    el("batchQueueList").innerHTML = "";

    el("batchScanBtn").disabled = true;
    text("batchScanBtnText", "Auditing Batch...");

    try {
        const res = await fetch("/scan-batch", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ domains, prospecting_mode: true })
        });
        if (!res.ok) {
            const err = await res.json();
            alert("Could not start batch scan: " + (err.error || "Unknown error"));
            el("batchScanBtn").disabled = false;
            text("batchScanBtnText", "🚀 Run Batch Audit");
            hide("batchProgressCard");
            return;
        }

        const data = await res.json();
        currentBatchId = data.batch_id;
        connectBatchProgressStream(currentBatchId);

    } catch (err) {
        alert("Network error starting batch scan: " + err.message);
        el("batchScanBtn").disabled = false;
        text("batchScanBtnText", "🚀 Run Batch Audit");
        hide("batchProgressCard");
    }
}

function connectBatchProgressStream(batchId) {
    batchEventSource = new EventSource(`/progress-batch/${batchId}`);

    batchEventSource.addEventListener("domain_started", (e) => {
        try {
            const d = JSON.parse(e.data);
            const pct = Math.round(((d.index - 1) / d.total) * 100);
            el("batchProgressBar").style.width = `${pct}%`;
            text("batchProgressPercent", `${pct}%`);
            text("batchProgressTitle", `Auditing Site ${d.index} of ${d.total}`);
            text("batchProgressDomain", `Currently scanning: ${d.domain}...`);

            const item = document.createElement("div");
            item.className = "queue-item active";
            item.id = `q-${d.domain.replace(/\./g, '_')}`;
            item.innerHTML = `<span class="q-icon">⏳</span> <span class="q-domain">${escapeHtml(d.domain)}</span> <span class="badge badge-medium">Scanning</span>`;
            el("batchQueueList").prepend(item);
        } catch (_) {}
    });

    batchEventSource.addEventListener("domain_completed", (e) => {
        try {
            const d = JSON.parse(e.data);
            const pct = Math.round((d.index / d.total) * 100);
            el("batchProgressBar").style.width = `${pct}%`;
            text("batchProgressPercent", `${pct}%`);

            const qEl = el(`q-${d.domain.replace(/\./g, '_')}`);
            if (qEl) {
                qEl.className = "queue-item done";
                const res = d.result;
                if (res.status === "ok") {
                    qEl.innerHTML = `<span class="q-icon">✅</span> <span class="q-domain">${escapeHtml(d.domain)}</span> <span class="badge badge-pass">Score ${res.score} (${res.grade})</span>`;
                } else {
                    qEl.innerHTML = `<span class="q-icon">⚠️</span> <span class="q-domain">${escapeHtml(d.domain)}</span> <span class="badge badge-fail">${escapeHtml(res.status)}</span>`;
                }
            }
        } catch (_) {}
    });

    batchEventSource.addEventListener("batch_done", (e) => {
        closeBatchEventSource();
        hide("batchSpinner");
        el("batchProgressBar").style.width = "100%";
        text("batchProgressPercent", "100%");
        text("batchProgressTitle", "Batch Audit Complete");
        text("batchProgressDomain", "All domains in the queue have been audited.");

        el("batchScanBtn").disabled = false;
        text("batchScanBtnText", "🚀 Run Batch Audit");

        try {
            const d = JSON.parse(e.data);
            showBatchResults(d);
        } catch (_) {}
    });
}

function closeBatchEventSource() {
    if (batchEventSource) {
        batchEventSource.close();
        batchEventSource = null;
    }
}

function showBatchResults(data) {
    show("batchResultsCard");
    text("batchResultsSubtitle", `Completed audit for ${data.completed} of ${data.total} domains`);

    const tbody = el("batchResultsBody");
    tbody.innerHTML = (data.results || []).map(r => {
        const isOk = r.status === "ok";
        const scoreBadge = isOk ? `<strong style="font-size:1.05rem;">${r.score}</strong>` : "—";
        const gradeBadge = isOk ? `<span class="badge badge-pass">${r.grade}</span>` : `<span class="badge badge-fail">${escapeHtml(r.status)}</span>`;
        return `
            <tr>
                <td><strong>${escapeHtml(r.domain)}</strong></td>
                <td><span class="badge ${isOk ? 'badge-pass' : 'badge-fail'}">${r.status}</span></td>
                <td>${scoreBadge}</td>
                <td>${gradeBadge}</td>
                <td class="muted-cell">${escapeHtml(r.risk_level || '—')}</td>
                <td>${r.critical_count > 0 ? `<span class="badge badge-critical">${r.critical_count}</span>` : '<span class="badge badge-pass">0</span>'}</td>
                <td>${r.trackers_count || 0}</td>
                <td>${r.cross_border_count > 0 ? `<span class="badge badge-fail">${r.cross_border_count}</span>` : '0'}</td>
                <td style="font-size:0.75rem;">${escapeHtml(r.cmp_status || '—')}</td>
            </tr>
        `;
    }).join("");

    triggerScanNotification(
        "Batch DPDP Audit Complete",
        `Completed batch audit of ${data.completed} of ${data.total} domains.`
    );
    refreshHistoryTable();
    el("batchResultsCard").scrollIntoView({ behavior: "smooth", block: "start" });
}

function downloadBatchCSV() {
    if (!currentBatchId) return;
    window.open(`/download-batch-csv/${currentBatchId}`, "_blank");
}

function downloadBatchZIP() {
    if (!currentBatchId) return;
    window.open(`/download-batch-zip/${currentBatchId}`, "_blank");
}

function newBatchScan() {
    closeBatchEventSource();
    currentBatchId = null;
    hide("batchProgressCard");
    hide("batchResultsCard");
    el("batchDomainsInput").value = "";
    text("batchFileLabel", "");
    window.scrollTo({ top: 0, behavior: "smooth" });
}


// ================================================================
// WHITE-LABELING SETTINGS & BRANDING
// ================================================================

let currentLogoBase64 = null;

function openSettingsModal() {
    fetch('/api/settings/branding')
        .then(res => res.json())
        .then(data => {
            el("settingFirmName").value = data.firm_name || "";
            el("settingFirmTagline").value = data.firm_tagline || "";
            el("settingAuditorName").value = data.auditor_name || "";
            el("settingAuditorTitle").value = data.auditor_title || "";
            el("settingContactEmail").value = data.contact_email || "";
            el("settingWebsite").value = data.website || "";

            currentLogoBase64 = data.logo_base64 || null;
            if (currentLogoBase64) {
                el("settingLogoPreview").src = currentLogoBase64;
                show("settingLogoPreviewWrap");
            } else {
                hide("settingLogoPreviewWrap");
            }
            show("settingsModal");
        })
        .catch(err => {
            console.error("Error loading branding settings:", err);
            showToast("Failed to load branding settings", "error");
        });
}

function closeSettingsModal() {
    hide("settingsModal");
}

function handleLogoUpload(event) {
    const file = event.target.files && event.target.files[0];
    if (!file) return;

    if (file.size > 2 * 1024 * 1024) {
        showToast("Logo file too large (max 2MB)", "error");
        return;
    }

    const reader = new FileReader();
    reader.onload = function(e) {
        currentLogoBase64 = e.target.result;
        el("settingLogoPreview").src = currentLogoBase64;
        show("settingLogoPreviewWrap");
    };
    reader.readAsDataURL(file);
}

function removeLogo() {
    currentLogoBase64 = null;
    el("settingLogoFile").value = "";
    hide("settingLogoPreviewWrap");
}

function saveSettings(event) {
    if (event) event.preventDefault();

    const payload = {
        firm_name: el("settingFirmName").value.trim(),
        firm_tagline: el("settingFirmTagline").value.trim(),
        auditor_name: el("settingAuditorName").value.trim(),
        auditor_title: el("settingAuditorTitle").value.trim(),
        contact_email: el("settingContactEmail").value.trim(),
        website: el("settingWebsite").value.trim(),
        logo_base64: currentLogoBase64
    };

    fetch('/api/settings/branding', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
    })
    .then(res => res.json())
    .then(data => {
        if (data.status === "ok") {
            showToast("Firm branding saved successfully!", "success");
            closeSettingsModal();
        } else {
            showToast("Could not save settings", "error");
        }
    })
    .catch(err => {
        console.error("Error saving branding:", err);
        showToast("Error saving branding settings", "error");
    });
}

function resetSettings() {
    if (!confirm("Reset all firm branding to factory defaults?")) return;

    fetch('/api/settings/branding/reset', { method: 'POST' })
        .then(res => res.json())
        .then(data => {
            if (data.status === "ok") {
                showToast("Branding reset to default", "info");
                openSettingsModal();
            }
        })
        .catch(err => console.error("Error resetting branding:", err));
}


// ================================================================
// IN-APP PDF PREVIEWER
// ================================================================

let currentPreviewType = "pitch";

function openPdfPreview(type) {
    if (!currentJobId) {
        showToast("No scan report available to preview", "error");
        return;
    }

    currentPreviewType = type;
    const isPitch = (type === "pitch");
    const frame = el("pdfPreviewFrame");

    text("pdfPreviewTitle", isPitch ? "📄 1-Page Executive Pitch Preview" : "📄 Comprehensive Audit PDF Preview");
    text("pdfPreviewSubtitle", isPitch ? "Statutory Exposure Scorecard" : "Full Forensic Compliance Report");

    frame.src = `/preview/${currentJobId}?type=${type}&t=${Date.now()}`;
    show("pdfPreviewModal");
}

function closePdfPreview() {
    hide("pdfPreviewModal");
    const frame = el("pdfPreviewFrame");
    if (frame) frame.src = "about:blank";
}

function printPreviewFrame() {
    const frame = el("pdfPreviewFrame");
    if (frame && frame.contentWindow) {
        frame.contentWindow.focus();
        frame.contentWindow.print();
    }
}

function downloadCurrentPreview() {
    if (currentPreviewType === "pitch") {
        downloadPitchPDF();
    } else {
        downloadPDF();
    }
}

function handleModalBackdropClick(event, modalId) {
    if (event.target && event.target.id === modalId) {
        if (modalId === "settingsModal") closeSettingsModal();
        if (modalId === "pdfPreviewModal") closePdfPreview();
        if (modalId === "imageLightboxModal") closeImageLightbox();
    }
}


// ================================================================
// NOTIFICATIONS (NATIVE OS + BROWSER NOTIFICATION API)
// ================================================================

function initNotifications() {
    if ("Notification" in window && Notification.permission === "default") {
        Notification.requestPermission();
    }
}

function triggerScanNotification(title, message) {
    // 1. Web Notification API (in Chromium / pywebview)
    if ("Notification" in window && Notification.permission === "granted") {
        try {
            new Notification(title, {
                body: message,
                icon: "/static/favicon.ico"
            });
        } catch (e) {
            console.debug("Web notification failed:", e);
        }
    }

    // 2. Fallback to backend OS notification trigger
    fetch('/api/notify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ title, message })
    }).catch(() => {});
}

// Request permission on startup
document.addEventListener("DOMContentLoaded", () => {
    initNotifications();
});


// ================================================================
// FORENSIC TELEMETRY, LIGHTBOX & PERSISTENT SQLITE HISTORY
// ================================================================

function downloadEvidenceJSON() {
    if (!currentJobId) return;
    window.location.href = `/download-evidence/${currentJobId}`;
}

function openImageLightbox(src, title) {
    const img = el("lightboxImg");
    if (img) img.src = src;
    text("lightboxTitle", "📸 " + (title || "Forensic Snapshot"));
    show("imageLightboxModal");
}

function closeImageLightbox() {
    hide("imageLightboxModal");
    const img = el("lightboxImg");
    if (img) img.src = "";
}

async function refreshHistoryTable() {
    try {
        const res = await fetch("/api/history");
        if (!res.ok) return;
        const scans = await res.json();
        const card = el("historyCard");
        const tbody = el("historyTableBody");
        if (!card || !tbody) return;

        if (!scans || scans.length === 0) {
            hide("historyCard");
            tbody.innerHTML = "";
            return;
        }

        show("historyCard");
        tbody.innerHTML = scans.map(s => {
            const dt = (s.created_at || "").slice(0, 16).replace("T", " ");
            const color = s.color || "#64748b";
            return `
                <tr id="hist-row-${escapeHtml(s.id)}">
                    <td class="history-domain">${escapeHtml(s.domain)}</td>
                    <td class="history-score">${s.score ?? "—"}</td>
                    <td>
                        <span class="grade-badge" style="background:${color}22; color:${color}; border-color:${color}">
                            ${escapeHtml(s.grade || "—")}
                        </span>
                    </td>
                    <td class="history-date">${escapeHtml(dt)}</td>
                    <td class="history-actions-cell">
                        <button class="btn-hist" onclick="loadHistoryScan('${escapeHtml(s.id)}')" title="View saved report &amp; PDFs">👁 View</button>
                        <button class="btn-hist btn-hist-rescan" onclick="reAuditDomain('${escapeHtml(s.domain)}')" title="Re-audit and compare Before/After delta">🔄 Re-Audit</button>
                        <button class="btn-hist btn-hist-del" onclick="deleteHistoryScan('${escapeHtml(s.id)}')" title="Remove from history">🗑</button>
                    </td>
                </tr>
            `;
        }).join("");
    } catch (e) {
        console.debug("Failed to refresh history table:", e);
    }
}

async function loadHistoryScan(jobId) {
    try {
        const res = await fetch(`/api/history/${jobId}`);
        if (!res.ok) {
            showToast("Could not load saved scan record", "error");
            return;
        }
        const data = await res.json();
        switchAuditTab("single");
        showResults(data, true);
    } catch (e) {
        showToast("Error loading historical scan", "error");
    }
}

function reAuditDomain(domain) {
    switchAuditTab("single");
    el("domainInput").value = domain;
    window.scrollTo({ top: 0, behavior: "smooth" });
    startScan();
}

async function deleteHistoryScan(jobId) {
    if (!confirm("Delete this saved scan from local history?")) return;
    try {
        const res = await fetch(`/api/history/${jobId}`, { method: "DELETE" });
        if (res.ok) {
            refreshHistoryTable();
            showToast("Scan removed from history", "info");
        }
    } catch (e) {
        showToast("Failed to delete scan record", "error");
    }
}
