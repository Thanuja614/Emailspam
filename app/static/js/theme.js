// Persistent Dark/Light Theme Manager & Responsive Sidebar Controller

(function () {
    const STORAGE_KEY = "sentinelmail_theme";

    function applyTheme(theme) {
        const normalized = theme === "light" ? "light" : "dark";
        document.documentElement.setAttribute("data-theme", normalized);
        localStorage.setItem(STORAGE_KEY, normalized);

        const labelEl = document.getElementById("themeToggleLabel");
        const iconEl = document.getElementById("themeToggleIcon");
        if (labelEl) {
            labelEl.textContent = normalized === "dark" ? "Light Mode" : "Dark Mode";
        }
        if (iconEl) {
            iconEl.className = normalized === "dark" ? "bi bi-sun-fill" : "bi bi-moon-stars-fill";
        }
        window.dispatchEvent(new CustomEvent("sentinelThemeChanged", { detail: { theme: normalized } }));
    }

    // Apply saved theme immediately on script execution to avoid visual flash.
    const saved = localStorage.getItem(STORAGE_KEY) || "dark";
    applyTheme(saved);

    document.addEventListener("DOMContentLoaded", function () {
        applyTheme(localStorage.getItem(STORAGE_KEY) || "dark");

        const toggleBtn = document.getElementById("themeToggleBtn");
        if (toggleBtn) {
            toggleBtn.addEventListener("click", function () {
                const current = document.documentElement.getAttribute("data-theme") || "dark";
                applyTheme(current === "dark" ? "light" : "dark");
            });
        }

        const sidebarToggle = document.getElementById("sidebarToggleBtn");
        const sidebar = document.getElementById("appSidebar");
        if (sidebarToggle && sidebar) {
            sidebarToggle.addEventListener("click", function () {
                sidebar.classList.toggle("open");
            });
        }
    });
})();
