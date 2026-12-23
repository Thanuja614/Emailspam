// Shared Fetch API Client with Automatic CSRF Header Injection and Safe Toast Feedback

window.SentinelAPI = (function () {
    function getCsrfToken() {
        const meta = document.querySelector('meta[name="csrf-token"]');
        return meta ? meta.getAttribute("content") || "" : "";
    }

    function showToast(message, variant = "info") {
        const container = document.getElementById("dynamicAlertRegion");
        if (!container) return;

        const alertDiv = document.createElement("div");
        const bsVariant = variant === "error" ? "danger" : variant;
        alertDiv.className = `alert alert-${bsVariant} alert-dismissible fade show shadow-sm`;
        alertDiv.setAttribute("role", "alert");

        // Use textContent strictly so untrusted error strings never execute as HTML.
        const msgSpan = document.createElement("span");
        msgSpan.textContent = message;
        alertDiv.appendChild(msgSpan);

        const closeBtn = document.createElement("button");
        closeBtn.type = "button";
        closeBtn.className = "btn-close";
        closeBtn.setAttribute("data-bs-dismiss", "alert");
        closeBtn.setAttribute("aria-label", "Close");
        alertDiv.appendChild(closeBtn);

        container.innerHTML = "";
        container.appendChild(alertDiv);
        window.scrollTo({ top: 0, behavior: "smooth" });
    }

    async function request(url, options = {}) {
        const method = (options.method || "GET").toUpperCase();
        const headers = new Headers(options.headers || {});
        if (method !== "GET" && method !== "HEAD") {
            headers.set("X-CSRF-Token", getCsrfToken());
        }

        const resp = await fetch(url, {
            ...options,
            headers,
            credentials: "same-origin",
        });

        const contentType = resp.headers.get("content-type") || "";
        const data = contentType.includes("application/json") ? await resp.json() : await resp.text();

        if (!resp.ok) {
            const msg = typeof data === "object" && data && data.detail
                ? data.detail
                : `Request failed with status ${resp.status}.`;
            throw new Error(msg);
        }
        return data;
    }

    function riskBadgeClass(riskLevel) {
        const lower = (riskLevel || "").toLowerCase();
        if (lower.includes("high")) return "badge-risk-high";
        if (lower.includes("medium") || lower.includes("suspicious")) return "badge-risk-medium";
        return "badge-risk-safe";
    }

    return {
        request,
        showToast,
        riskBadgeClass,
        getCsrfToken,
    };
})();
