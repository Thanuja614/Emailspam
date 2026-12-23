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
    });
})();
