/* AttackTrace Real-Time Socket.IO Client & Helpers */
window.AttackTrace = (function () {
  const csrfToken = document.querySelector('meta[name="csrf-token"]')?.content || "";
  let socket = null;

  function escapeHtml(str) {
    if (str === null || str === undefined) return "";
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#039;");
  }

  function sevBadge(sev) {
    const s = (sev || "info").toLowerCase();
    return `<span class="badge badge-sev-${escapeHtml(s)} text-uppercase">${escapeHtml(s)}</span>`;
  }

  function sourceTag(isSynthetic) {
    return isSynthetic
      ? `<span class="badge badge-synthetic">SYNTHETIC</span>`
      : `<span class="badge badge-real">REAL</span>`;
  }

  async function apiFetch(url, options = {}) {
    const headers = Object.assign(
      { "X-CSRFToken": csrfToken },
      options.headers || {}
    );
    if (options.body && !(options.body instanceof FormData) && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    const resp = await fetch(url, Object.assign({}, options, { headers }));
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.error || `Request failed (${resp.status})`);
    }
    return data;
  }

  function showToast(title, body, variant = "info") {
    const container = document.getElementById("toast-container");
    if (!container) return;
    const id = "t_" + Date.now() + "_" + Math.floor(Math.random() * 1000);
    const borderClass =
      variant === "critical" || variant === "danger"
        ? "border-danger"
        : variant === "high" || variant === "warning"
        ? "border-warning"
        : "border-info";
    const el = document.createElement("div");
    el.className = `toast show bg-dark text-light ${borderClass} mb-2`;
    el.id = id;
    el.innerHTML = `
      <div class="toast-header bg-dark text-light border-secondary">
        <strong class="me-auto">${escapeHtml(title)}</strong>
        <button type="button" class="btn-close btn-close-white" onclick="document.getElementById('${id}')?.remove()"></button>
      </div>
      <div class="toast-body small">${escapeHtml(body)}</div>
    `;
    container.prepend(el);
    setTimeout(() => el.remove(), 7000);
  }

  function playAlertTone() {
    if (window.AT_SOUND_ALERTS !== true) return;
    try {
      const ctx = new (window.AudioContext || window.webkitAudioContext)();
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = "sine";
      osc.frequency.setValueAtTime(740, ctx.currentTime);
      gain.gain.setValueAtTime(0.08, ctx.currentTime);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start();
      osc.stop(ctx.currentTime + 0.16);
    } catch (_) {}
  }

  function notifyBrowser(alertObj) {
    if (window.AT_BROWSER_NOTIFS !== true || !("Notification" in window)) return;
    if (Notification.permission === "granted") {
      new Notification(`AttackTrace [${alertObj.severity.toUpperCase()}]`, {
        body: `${alertObj.rule_name} on ${alertObj.hostname}`,
      });
    }
  }

  function initSocket() {
    if (typeof io === "undefined") return null;
    const badge = document.getElementById("ws-status-badge");
    socket = io({ transports: ["polling", "websocket"] });

    socket.on("connect", () => {
      if (badge) {
        badge.className = "badge bg-success-subtle text-success border border-success";
        badge.innerHTML = '<i class="bi bi-broadcast me-1"></i>Live Connected';
      }
    });

    socket.on("disconnect", () => {
      if (badge) {
        badge.className = "badge bg-danger-subtle text-danger border border-danger";
        badge.innerHTML = '<i class="bi bi-wifi-off me-1"></i>Reconnecting...';
      }
    });

    socket.on("new_alert", (alertObj) => {
      showToast(
        `New Alert [${(alertObj.severity || "").toUpperCase()}]`,
        `${alertObj.rule_name} on ${alertObj.hostname}`,
        alertObj.severity
      );
      playAlertTone();
      notifyBrowser(alertObj);
    });

    return socket;
  }

  function toggleSidebar() {
    document.getElementById("soc-sidebar")?.classList.toggle("show");
  }

  return {
    escapeHtml,
    sevBadge,
    sourceTag,
    apiFetch,
    showToast,
    initSocket,
    toggleSidebar,
    getSocket: () => socket,
  };
})();

document.addEventListener("DOMContentLoaded", () => {
  if (document.getElementById("ws-status-badge")) {
    window.AttackTrace.initSocket();
  }
});
