// Interactive Email Analyzer (.eml Drag-and-Drop + Raw Text Submission + Live Result Panel)

(function () {
    function setLoading(isLoading) {
        const spinner = document.getElementById("analysisLoadingOverlay");
        const submitBtns = document.querySelectorAll(".js-analyze-submit");
        if (spinner) spinner.classList.toggle("d-none", !isLoading);
        submitBtns.forEach((btn) => { btn.disabled = isLoading; });
    }

    function renderResultCard(data) {
        const panel = document.getElementById("analysisResultPanel");
        if (!panel) return;
        panel.classList.remove("d-none");

        document.getElementById("resRiskLevel").textContent = data.risk_level;
        const badgeEl = document.getElementById("resRiskLevel");
        badgeEl.className = "badge fs-6 px-3 py-2 " + window.SentinelAPI.riskBadgeClass(data.risk_level);

        document.getElementById("resCompositeScore").textContent = `${data.composite_risk_score.toFixed(1)} / 100`;
        document.getElementById("resMlPrediction").textContent = `${data.ml_prediction.toUpperCase()} (${(data.ml_spam_probability * 100).toFixed(1)}%)`;
        document.getElementById("resMlConfidence").textContent = `${data.ml_confidence.toFixed(1)}% (${data.ml_model_name})`;
        document.getElementById("resCertainty").textContent = data.security_certainty;
        document.getElementById("resCertaintyNote").textContent = data.certainty_note;
        document.getElementById("resSummary").textContent = data.executive_summary;
        document.getElementById("resPhishScore").textContent = `${data.phishing_score.toFixed(1)}/100`;
        document.getElementById("resUrlScore").textContent = `${data.url_risk_score.toFixed(1)}/100`;
        document.getElementById("resSenderAuth").textContent = `SPF:${data.auth_spf} | DKIM:${data.auth_dkim} | DMARC:${data.auth_dmarc}`;

        const reportLink = document.getElementById("resFullReportLink");
        const phishLink = document.getElementById("resPhishDeepLink");
        const spamLink = document.getElementById("resSpamDeepLink");
        if (reportLink) reportLink.href = `/reports?analysis_uuid=${encodeURIComponent(data.analysis_uuid)}`;
        if (phishLink) phishLink.href = `/phishing-analysis?analysis_uuid=${encodeURIComponent(data.analysis_uuid)}`;
        if (spamLink) spamLink.href = `/spam-results?analysis_uuid=${encodeURIComponent(data.analysis_uuid)}`;

        const signalsList = document.getElementById("resSignalsList");
        if (signalsList) {
            signalsList.innerHTML = "";
            if (data.signals.length === 0) {
                const li = document.createElement("li");
                li.className = "list-group-item bg-transparent text-muted-custom";
                li.textContent = "No phishing or social-engineering threat signals triggered.";
                signalsList.appendChild(li);
            } else {
                data.signals.forEach((sig) => {
                    const li = document.createElement("li");
                    li.className = "list-group-item bg-transparent border-secondary-subtle";
                    const title = document.createElement("strong");
                    title.textContent = `[${sig.severity.toUpperCase()}] ${sig.indicator_name.replaceAll("_", " ")}: `;
                    const desc = document.createElement("span");
                    desc.textContent = sig.explanation;
                    li.appendChild(title);
                    li.appendChild(desc);
                    signalsList.appendChild(li);
                });
            }
        }

        const urlsList = document.getElementById("resUrlsList");
        if (urlsList) {
            urlsList.innerHTML = "";
            if (data.urls.length === 0) {
                const li = document.createElement("li");
                li.className = "list-group-item bg-transparent text-muted-custom";
                li.textContent = "No URLs extracted from message body.";
                urlsList.appendChild(li);
            } else {
                data.urls.forEach((u) => {
                    const li = document.createElement("li");
                    li.className = "list-group-item bg-transparent border-secondary-subtle";
                    const code = document.createElement("code");
                    code.className = "defanged-chip me-2";
                    code.textContent = u.defanged_url;
                    const meta = document.createElement("span");
                    meta.className = "small text-muted-custom";
                    meta.textContent = `Risk ${u.risk_score.toFixed(0)}/100 — ${(u.reasons[0] || "")}`;
                    li.appendChild(code);
                    li.appendChild(meta);
                    urlsList.appendChild(li);
                });
            }
        }
        panel.scrollIntoView({ behavior: "smooth", block: "start" });
    }

    function renderBatchPanel(batchData) {
        const panel = document.getElementById("batchResultPanel");
        const stats = document.getElementById("batchSummaryStats");
        const tbody = document.getElementById("batchResultsBody");
        if (!panel || !stats || !tbody) return;

        panel.classList.remove("d-none");
        stats.textContent = `Submitted: ${batchData.total_submitted} | Succeeded: ${batchData.succeeded} | Failed: ${batchData.failed} | High Risk: ${batchData.high_risk_count}`;
        tbody.innerHTML = "";

        let firstOk = null;
        batchData.items.forEach((item) => {
            const tr = document.createElement("tr");
            const tdName = document.createElement("td");
            tdName.className = "mono-code small";
            tdName.textContent = item.filename;

            const tdStatus = document.createElement("td");
            const stBadge = document.createElement("span");
            stBadge.className = item.status === "ok" ? "badge badge-risk-safe" : "badge badge-risk-high";
            stBadge.textContent = item.status.toUpperCase();
            tdStatus.appendChild(stBadge);

            const tdMl = document.createElement("td");
            const tdScore = document.createElement("td");
            const tdRisk = document.createElement("td");
            const tdLink = document.createElement("td");
            tdLink.className = "text-end";

            if (item.status === "ok" && item.analysis) {
                if (!firstOk) firstOk = item.analysis;
                tdMl.textContent = `${item.analysis.ml_prediction.toUpperCase()} (${(item.analysis.ml_spam_probability * 100).toFixed(0)}%)`;
                tdScore.textContent = `${item.analysis.composite_risk_score.toFixed(1)}/100`;
                const rBadge = document.createElement("span");
                rBadge.className = "badge " + window.SentinelAPI.riskBadgeClass(item.analysis.risk_level);
                rBadge.textContent = item.analysis.risk_level;
                tdRisk.appendChild(rBadge);

                const link = document.createElement("a");
                link.href = `/reports?analysis_uuid=${encodeURIComponent(item.analysis.analysis_uuid)}`;
                link.className = "btn btn-outline-info btn-sm py-0 px-2";
                link.textContent = "Inspect";
                tdLink.appendChild(link);
            } else {
                tdMl.textContent = "N/A";
                tdScore.textContent = "-";
                tdRisk.textContent = item.error || "Rejected";
                tdRisk.className = "small text-danger";
            }

            tr.append(tdName, tdStatus, tdMl, tdScore, tdRisk, tdLink);
            tbody.appendChild(tr);
        });

        if (firstOk) {
            renderResultCard(firstOk);
        }
        panel.scrollIntoView({ behavior: "smooth", block: "start" });
    }

    document.addEventListener("DOMContentLoaded", function () {
        const textForm = document.getElementById("rawEmailForm");
        const emlForm = document.getElementById("emlUploadForm");
        const dropzone = document.getElementById("emlDropzone");
        const fileInput = document.getElementById("emlFileInput");
        const fileNameLabel = document.getElementById("selectedEmlName");

        if (textForm) {
            textForm.addEventListener("submit", async function (e) {
                e.preventDefault();
                const raw_email = document.getElementById("rawEmailInput").value;
                const subject = document.getElementById("optionalSubjectInput").value || null;
                const sender = document.getElementById("optionalSenderInput").value || null;

                setLoading(true);
                try {
                    const data = await window.SentinelAPI.request("/api/v1/analysis/text", {
                        method: "POST",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({ raw_email, subject, sender }),
                    });
                    renderResultCard(data);
                    window.SentinelAPI.showToast("Email analysis completed cleanly.", "success");
                } catch (err) {
                    window.SentinelAPI.showToast(err.message, "error");
                } finally {
                    setLoading(false);
                }
            });
        }

        const loadSampleBtn = document.getElementById("loadPhishSampleBtn");
        if (loadSampleBtn) {
            loadSampleBtn.addEventListener("click", function () {
                document.getElementById("optionalSenderInput").value = '"Security Support" <alerts@verify-portal.example>';
                document.getElementById("optionalSubjectInput").value = "URGENT: Account Suspended in 2 Hours - Verify Password & MFA";
                document.getElementById("rawEmailInput").value =
                    "From: \"Microsoft 365 Security\" <alerts@verify-portal.example>\n" +
                    "Reply-To: helpdesk@external-drop.example\n" +
                    "Subject: URGENT: Account Suspended in 2 Hours - Verify Password & MFA\n" +
                    "Authentication-Results: mx.example.com; spf=fail; dmarc=fail\n\n" +
                    "Unusual sign-in activity detected. Your corporate account will be permanently suspended within 2 hours.\n" +
                    "Verify your password and one-time MFA code immediately at http://198.51.100.77/auth/microsoft-verify\n" +
                    "or https://xn--microsft-verify-99a.example/reset?redirect=http://evil.example";
            });
        }

        function updateSelectedLabel() {
            if (!fileInput.files || fileInput.files.length === 0) return;
            if (fileInput.files.length === 1) {
                fileNameLabel.textContent = `Selected: ${fileInput.files[0].name}`;
            } else {
                fileNameLabel.textContent = `Selected ${fileInput.files.length} .eml files for batch scan`;
            }
        }

        if (dropzone && fileInput) {
            dropzone.addEventListener("click", () => fileInput.click());
            dropzone.addEventListener("dragover", (e) => {
                e.preventDefault();
                dropzone.classList.add("dragover");
            });
            dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
            dropzone.addEventListener("drop", (e) => {
                e.preventDefault();
                dropzone.classList.remove("dragover");
                if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
                    fileInput.files = e.dataTransfer.files;
                    updateSelectedLabel();
                }
            });
            fileInput.addEventListener("change", updateSelectedLabel);
        }

        if (emlForm && fileInput) {
            emlForm.addEventListener("submit", async function (e) {
                e.preventDefault();
                if (!fileInput.files || fileInput.files.length === 0) {
                    window.SentinelAPI.showToast("Please select one or more .eml files before uploading.", "warning");
                    return;
                }
                if (fileInput.files.length > 10) {
                    window.SentinelAPI.showToast("Maximum 10 .eml files are allowed per batch.", "warning");
                    return;
                }

                const formData = new FormData();
                const isBatch = fileInput.files.length > 1;
                if (isBatch) {
                    Array.from(fileInput.files).forEach((f) => formData.append("files", f));
                } else {
                    formData.append("file", fileInput.files[0]);
                }

                setLoading(true);
                try {
                    if (isBatch) {
                        const batchData = await window.SentinelAPI.request("/api/v1/analysis/batch", {
                            method: "POST",
                            body: formData,
                        });
                        renderBatchPanel(batchData);
                        window.SentinelAPI.showToast(`Batch complete: ${batchData.succeeded}/${batchData.total_submitted} files analyzed.`, "success");
                    } else {
                        const batchPanel = document.getElementById("batchResultPanel");
                        if (batchPanel) batchPanel.classList.add("d-none");
                        const data = await window.SentinelAPI.request("/api/v1/analysis/eml", {
                            method: "POST",
                            body: formData,
                        });
                        renderResultCard(data);
                        window.SentinelAPI.showToast(".eml message parsed and analyzed successfully.", "success");
                    }
                } catch (err) {
                    window.SentinelAPI.showToast(err.message, "error");
                } finally {
                    setLoading(false);
                }
            });
        }
    });
})();
