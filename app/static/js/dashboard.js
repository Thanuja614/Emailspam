// Interactive Chart.js Visualizations for the Main Security Dashboard

(function () {
    let riskChart = null;
    let trendChart = null;
    let categoryChart = null;

    function getThemeColors() {
        const styles = getComputedStyle(document.documentElement);
        return {
            text: styles.getPropertyValue("--chart-text").trim() || "#cbd5e1",
            grid: styles.getPropertyValue("--chart-grid").trim() || "rgba(148,163,184,0.12)",
            safe: styles.getPropertyValue("--risk-safe").trim() || "#10b981",
            medium: styles.getPropertyValue("--risk-medium").trim() || "#f59e0b",
            high: styles.getPropertyValue("--risk-high").trim() || "#ef4444",
            accent: styles.getPropertyValue("--accent-primary").trim() || "#38bdf8",
        };
    }

    function renderCharts(summary) {
        if (typeof Chart === "undefined" || !summary) return;
        const colors = getThemeColors();

        const riskCanvas = document.getElementById("riskDistributionChart");
        if (riskCanvas) {
            if (riskChart) riskChart.destroy();
            const labels = summary.risk_distribution.map((r) => r.label);
            const counts = summary.risk_distribution.map((r) => r.count);
            riskChart = new Chart(riskCanvas, {
                type: "doughnut",
                data: {
                    labels,
                    datasets: [{
                        data: counts,
                        backgroundColor: [colors.safe, colors.medium, colors.high],
                        borderWidth: 0,
                        hoverOffset: 6,
                    }],
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    cutout: "68%",
                    plugins: {
                        legend: { position: "bottom", labels: { color: colors.text, padding: 14 } },
                    },
                },
            });
        }

        const trendCanvas = document.getElementById("dailyTrendChart");
        if (trendCanvas) {
            if (trendChart) trendChart.destroy();
            trendChart = new Chart(trendCanvas, {
                type: "line",
                data: {
                    labels: summary.daily_trend.map((d) => d.date.slice(5)),
                    datasets: [
                        {
                            label: "Legitimate",
                            data: summary.daily_trend.map((d) => d.legitimate),
                            borderColor: colors.safe,
                            backgroundColor: "rgba(16, 185, 129, 0.12)",
                            fill: true,
                            tension: 0.3,
                        },
                        {
                            label: "Spam",
                            data: summary.daily_trend.map((d) => d.spam),
                            borderColor: colors.medium,
                            backgroundColor: "rgba(245, 158, 11, 0.10)",
                            fill: true,
                            tension: 0.3,
                        },
                        {
                            label: "High Risk / Phishing",
                            data: summary.daily_trend.map((d) => d.high_risk),
                            borderColor: colors.high,
                            backgroundColor: "rgba(239, 68, 68, 0.12)",
                            fill: true,
                            tension: 0.3,
                        },
                    ],
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    scales: {
                        x: { ticks: { color: colors.text }, grid: { color: colors.grid } },
                        y: { beginAtZero: true, ticks: { precision: 0, color: colors.text }, grid: { color: colors.grid } },
                    },
                    plugins: { legend: { labels: { color: colors.text } } },
                },
            });
        }

        const catCanvas = document.getElementById("threatCategoriesChart");
        if (catCanvas) {
            if (categoryChart) categoryChart.destroy();
            const cats = summary.top_threat_categories.length
                ? summary.top_threat_categories
                : [{ category: "No Threat Signals Yet", count: 0 }];
            categoryChart = new Chart(catCanvas, {
                type: "bar",
                data: {
                    labels: cats.map((c) => c.category),
                    datasets: [{
                        label: "Triggered Signals",
                        data: cats.map((c) => c.count),
                        backgroundColor: colors.accent,
                        borderRadius: 6,
                    }],
                },
                options: {
                    indexAxis: "y",
                    responsive: true,
                    maintainAspectRatio: false,
                    scales: {
                        x: { beginAtZero: true, ticks: { precision: 0, color: colors.text }, grid: { color: colors.grid } },
                        y: { ticks: { color: colors.text }, grid: { display: false } },
                    },
                    plugins: { legend: { display: false } },
                },
            });
        }
    }

    async function loadDashboard() {
        const container = document.getElementById("dashboardRoot");
        if (!container) return;
        try {
            const summary = await window.SentinelAPI.request("/api/v1/dashboard/summary?days=14");
            window.__latestDashboardSummary = summary;
            renderCharts(summary);
        } catch (err) {
            window.SentinelAPI.showToast(err.message || "Could not load dashboard chart telemetry.", "warning");
        }
    }

    document.addEventListener("DOMContentLoaded", loadDashboard);
    window.addEventListener("sentinelThemeChanged", function () {
        if (window.__latestDashboardSummary) {
            renderCharts(window.__latestDashboardSummary);
        }
    });
})();
