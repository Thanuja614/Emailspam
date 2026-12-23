// Interactive History Deletion and Report Actions

(function () {
    document.addEventListener("DOMContentLoaded", function () {
        document.querySelectorAll(".js-delete-analysis").forEach((btn) => {
            btn.addEventListener("click", async function () {
                const uuid = btn.getAttribute("data-uuid");
                if (!uuid) return;
                if (!window.confirm("Delete this email analysis record permanently? This cannot be undone.")) {
                    return;
                }
                btn.disabled = true;
                try {
                    await window.SentinelAPI.request(`/api/v1/reports/${encodeURIComponent(uuid)}`, {
                        method: "DELETE",
                    });
                    const row = btn.closest("tr");
                    if (row) row.remove();
                    window.SentinelAPI.showToast("Analysis record deleted.", "success");
                } catch (err) {
                    btn.disabled = false;
                    window.SentinelAPI.showToast(err.message, "error");
                }
            });
        });

        const printBtn = document.getElementById("printReportBtn");
        if (printBtn) {
            printBtn.addEventListener("click", () => window.print());
        }
    });
})();
