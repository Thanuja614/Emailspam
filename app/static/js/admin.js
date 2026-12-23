// Admin Operations Console Interactive User, Model, and Contact Governance

(function () {
    document.addEventListener("DOMContentLoaded", function () {
        document.querySelectorAll(".js-toggle-user-active").forEach((btn) => {
            btn.addEventListener("click", async function () {
                const userId = btn.getAttribute("data-user-id");
                const nextActive = btn.getAttribute("data-next-active") === "true";
                btn.disabled = true;
                try {
                    await window.SentinelAPI.request(`/api/v1/admin/users/${userId}`, {
                        method: "PATCH",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({ is_active: nextActive }),
                    });
                    window.location.reload();
                } catch (err) {
                    btn.disabled = false;
                    window.SentinelAPI.showToast(err.message, "error");
                }
            });
        });

        document.querySelectorAll(".js-toggle-user-role").forEach((btn) => {
            btn.addEventListener("click", async function () {
                const userId = btn.getAttribute("data-user-id");
                const nextRole = btn.getAttribute("data-next-role");
                btn.disabled = true;
                try {
                    await window.SentinelAPI.request(`/api/v1/admin/users/${userId}`, {
                        method: "PATCH",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({ role: nextRole }),
                    });
                    window.location.reload();
                } catch (err) {
                    btn.disabled = false;
                    window.SentinelAPI.showToast(err.message, "error");
                }
            });
        });

        document.querySelectorAll(".js-activate-model").forEach((btn) => {
            btn.addEventListener("click", async function () {
                const algo = btn.getAttribute("data-algorithm");
                btn.disabled = true;
                try {
                    await window.SentinelAPI.request("/api/v1/admin/models/activate", {
                        method: "POST",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({ algorithm_name: algo }),
                    });
                    window.location.reload();
                } catch (err) {
                    btn.disabled = false;
                    window.SentinelAPI.showToast(err.message, "error");
                }
            });
        });

        document.querySelectorAll(".js-triage-contact").forEach((sel) => {
            sel.addEventListener("change", async function () {
                const inquiryId = sel.getAttribute("data-inquiry-id");
                try {
                    await window.SentinelAPI.request(`/api/v1/admin/contacts/${inquiryId}`, {
                        method: "PATCH",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({ status: sel.value }),
                    });
                    window.SentinelAPI.showToast("Contact inquiry status updated.", "success");
                } catch (err) {
                    window.SentinelAPI.showToast(err.message, "error");
                }
            });
        });

        const policyForm = document.getElementById("domainPolicyForm");
        const policyTableBody = document.getElementById("domainPolicyTableBody");

        function buildDomainPolicyRow(policy) {
            const tr = document.createElement("tr");
            tr.setAttribute("data-policy-id", String(policy.id));

            const domainTd = document.createElement("td");
            domainTd.className = "fw-semibold";
            const codeEl = document.createElement("code");
            codeEl.textContent = policy.domain;
            domainTd.appendChild(codeEl);

            const ruleTd = document.createElement("td");
            const badge = document.createElement("span");
            badge.className = policy.policy_type === "block" ? "badge bg-danger" : "badge bg-success";
            badge.textContent = policy.policy_type;
            ruleTd.appendChild(badge);

            const notesTd = document.createElement("td");
            notesTd.className = "text-muted-custom small";
            notesTd.textContent = policy.notes || "-";

            const actionTd = document.createElement("td");
            actionTd.className = "text-end";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.className = "btn btn-outline-danger btn-sm js-delete-domain-policy";
            delBtn.setAttribute("data-policy-id", String(policy.id));
            delBtn.textContent = "Delete";
            actionTd.appendChild(delBtn);

            tr.appendChild(domainTd);
            tr.appendChild(ruleTd);
            tr.appendChild(notesTd);
            tr.appendChild(actionTd);
            return tr;
        }

        if (policyForm && policyTableBody) {
            policyForm.addEventListener("submit", async function (event) {
                event.preventDefault();
                const domain = document.getElementById("policyDomainInput").value.trim();
                const policyType = document.getElementById("policyTypeSelect").value;
                const notes = document.getElementById("policyNotesInput").value.trim();
                if (!domain) return;

                try {
                    const saved = await window.SentinelAPI.request("/api/v1/admin/domain-policies", {
                        method: "POST",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({ domain, policy_type: policyType, notes }),
                    });
                    const emptyRow = policyTableBody.querySelector("tr:not([data-policy-id])");
                    if (emptyRow) emptyRow.remove();
                    const existingRow = policyTableBody.querySelector(`tr[data-policy-id="${saved.id}"]`);
                    const nextRow = buildDomainPolicyRow(saved);
                    if (existingRow) {
                        existingRow.replaceWith(nextRow);
                    } else {
                        policyTableBody.prepend(nextRow);
                    }
                    policyForm.reset();
                    window.SentinelAPI.showToast(`Domain policy saved for ${saved.domain}.`, "success");
                } catch (err) {
                    window.SentinelAPI.showToast(err.message, "error");
                }
            });

            policyTableBody.addEventListener("click", async function (event) {
                const btn = event.target.closest(".js-delete-domain-policy");
                if (!btn) return;
                const policyId = btn.getAttribute("data-policy-id");
                if (!policyId) return;

                try {
                    await window.SentinelAPI.request(`/api/v1/admin/domain-policies/${policyId}`, {
                        method: "DELETE",
                    });
                    const row = policyTableBody.querySelector(`tr[data-policy-id="${policyId}"]`);
                    if (row) row.remove();
                    if (!policyTableBody.querySelector("tr[data-policy-id]")) {
                        const emptyRow = document.createElement("tr");
                        const td = document.createElement("td");
                        td.colSpan = 4;
                        td.className = "text-muted-custom small";
                        td.textContent = "No sender domain policies configured yet.";
                        emptyRow.appendChild(td);
                        policyTableBody.appendChild(emptyRow);
                    }
                    window.SentinelAPI.showToast("Domain policy deleted.", "success");
                } catch (err) {
                    window.SentinelAPI.showToast(err.message, "error");
                }
            });
        }
    });
})();
