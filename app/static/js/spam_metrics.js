// Model Comparison Chart.js Visualization for Spam Detection Results Page

(function () {
    let comparisonChart = null;

    function renderComparison(models) {
        const canvas = document.getElementById("mlComparisonChart");
        if (!canvas || typeof Chart === "undefined" || !models || models.length === 0) return;

        const styles = getComputedStyle(document.documentElement);
        const text = styles.getPropertyValue("--chart-text").trim() || "#cbd5e1";
        const grid = styles.getPropertyValue("--chart-grid").trim() || "rgba(148,163,184,0.12)";

        if (comparisonChart) comparisonChart.destroy();
        comparisonChart = new Chart(canvas, {
            type: "bar",
            data: {
                labels: models.map((m) => m.algorithm_name.replace("_", " ").toUpperCase()),
                datasets: [
                    {
                        label: "Accuracy (%)",
                        data: models.map((m) => +(m.accuracy * 100).toFixed(2)),
                        backgroundColor: "#38bdf8",
                        borderRadius: 4,
                    },
                    {
                        label: "Precision (%)",
                        data: models.map((m) => +(m.precision_score * 100).toFixed(2)),
                        backgroundColor: "#10b981",
                        borderRadius: 4,
                    },
                    {
                        label: "Recall (%)",
                        data: models.map((m) => +(m.recall_score * 100).toFixed(2)),
                        backgroundColor: "#f59e0b",
                        borderRadius: 4,
                    },
                    {
                        label: "F1-Score (%)",
                        data: models.map((m) => +(m.f1_score * 100).toFixed(2)),
                        backgroundColor: "#6366f1",
                        borderRadius: 4,
                    },
                ],
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                scales: {
                    x: { ticks: { color: text }, grid: { display: false } },
                    y: { min: 0, max: 100, ticks: { color: text }, grid: { color: grid } },
                },
                plugins: { legend: { labels: { color: text } } },
            },
        });
    }

    async function loadMetrics() {
        if (!document.getElementById("mlComparisonChart")) return;
        try {
            const payload = await window.SentinelAPI.request("/api/v1/ml/models");
            window.__latestMlModels = payload.models || [];
            renderComparison(window.__latestMlModels);
        } catch (err) {
            // Non-fatal if user navigates rapidly.
        }
    }

    document.addEventListener("DOMContentLoaded", loadMetrics);
    window.addEventListener("sentinelThemeChanged", function () {
        if (window.__latestMlModels) {
            renderComparison(window.__latestMlModels);
        }
    });
})();
