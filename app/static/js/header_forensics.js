// Interactive Raw SMTP Header & Chronological Received Hop Forensics Inspector

(function () {
    document.addEventListener("DOMContentLoaded", function () {
        const form = document.getElementById("headerForensicsForm");
        const input = document.getElementById("rawHeadersInput");
        const resultBox = document.getElementById("headerForensicsResult");
        const hopsBody = document.getElementById("headerHopsBody");
        const summaryEl = document.getElementById("headerAlignSummary");
        const sampleBtn = document.getElementById("loadHeaderSampleBtn");

        if (sampleBtn && input) {
            sampleBtn.addEventListener("click", function () {
                input.value =
                    'From: "PayPal Security" <alerts@verify-portal.example>\n' +
                    "Reply-To: helpdesk@external-drop.example\n" +
                    "Return-Path: <bounce@unknown-relay.example>\n" +
                    "Subject: Account Verification Required\n" +
                    "Authentication-Results: mx.corp.example; spf=fail; dkim=none; dmarc=fail\n" +
                    "Received: from relay-edge.unknown.example (198.51.100.88) by mx.corp.example with ESMTPS; Wed, 23 Dec 2026 07:45:00 +0000\n" +
                    "Received: from localhost.localdomain (127.0.0.1) by relay-edge.unknown.example with SMTP; Wed, 23 Dec 2026 07:44:52 +0000";
            });
        }

        if (!form || !input || !resultBox || !hopsBody || !summaryEl) return;

        form.addEventListener("submit", async function (e) {
            e.preventDefault();
            try {
                const data = await window.SentinelAPI.request("/api/v1/analysis/headers", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ raw_headers: input.value }),
                });

                summaryEl.textContent =
                    `From: ${data.sender_email || "N/A"} | Reply-To Mismatch: ${data.reply_to_mismatch} | ` +
                    `Return-Path Mismatch: ${data.return_path_mismatch} | ` +
                    `SPF=${data.auth_spf.toUpperCase()} DKIM=${data.auth_dkim.toUpperCase()} DMARC=${data.auth_dmarc.toUpperCase()}`;

                hopsBody.innerHTML = "";
                if (!data.hops || data.hops.length === 0) {
                    const tr = document.createElement("tr");
                    const td = document.createElement("td");
                    td.colSpan = 6;
                    td.className = "text-muted-custom small";
                    td.textContent = "No Received relay headers present in input.";
                    tr.appendChild(td);
                    hopsBody.appendChild(tr);
                } else {
                    data.hops.forEach((h) => {
                        const tr = document.createElement("tr");
                        const tdIdx = document.createElement("td");
                        tdIdx.textContent = String(h.hop_index);
                        const tdFrom = document.createElement("td");
                        tdFrom.className = "mono-code small";
                        tdFrom.textContent = h.from_host;
                        const tdBy = document.createElement("td");
                        tdBy.className = "mono-code small";
                        tdBy.textContent = h.by_host;
                        const tdIp = document.createElement("td");
                        tdIp.className = "mono-code small";
                        tdIp.textContent = (h.ip_addresses || []).join(", ") || "None";
                        const tdFlag = document.createElement("td");
                        const badge = document.createElement("span");
                        badge.className = h.is_private_or_loopback ? "badge badge-risk-medium" : "badge badge-risk-safe";
                        badge.textContent = h.is_private_or_loopback ? "Private/Loopback" : "Public Relay";
                        tdFlag.appendChild(badge);
                        const tdTs = document.createElement("td");
                        tdTs.className = "small text-muted-custom";
                        tdTs.textContent = h.timestamp_raw || "-";

                        tr.append(tdIdx, tdFrom, tdBy, tdIp, tdFlag, tdTs);
                        hopsBody.appendChild(tr);
                    });
                }

                resultBox.classList.remove("d-none");
                window.SentinelAPI.showToast("Header relay hop trace completed.", "success");
            } catch (err) {
                window.SentinelAPI.showToast(err.message, "error");
            }
        });
    });
})();
