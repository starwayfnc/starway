// auth.js - Unified Login, Role Guard & Request Interceptor for Starway
(function () {
  const AUTH_SCRIPT_URL = "https://script.google.com/macros/s/AKfycbwOXSqV7odExw90aOMLG2dVq-t6P6JAl6BBDzTlF2Ybxdokr3zXP7Q7D5b_ZIDEz_SZIA/exec";
  const SESSION_KEY = "starway_auth_session";
  const SESSION_HOURS_KEY = "starway_session_hours";
  const EXPIRED_FLAG_KEY = "starway_session_expired";
  const LEGACY_KEYS = ["starway_user", "sw_auth_user"];
  const DEFAULT_SESSION_TTL_MS = 8 * 60 * 60 * 1000;

  function getConfiguredSessionTtlMs() {
    try {
      const hours = Number(localStorage.getItem(SESSION_HOURS_KEY));
      if (isFinite(hours) && hours > 0) return hours * 60 * 60 * 1000;
    } catch (e) {}
    try {
      const rawCfg = localStorage.getItem("starway_penalty_config");
      if (rawCfg) {
        const cfg = JSON.parse(rawCfg);
        const hours = Number(cfg && cfg.sessionHours);
        if (isFinite(hours) && hours > 0) return hours * 60 * 60 * 1000;
      }
    } catch (e) {}
    return DEFAULT_SESSION_TTL_MS;
  }

  let pendingRedirectUrl = null;

  function clearAllSessionStorage() {
    pendingRedirectUrl = null;
    try { sessionStorage.removeItem(SESSION_KEY); } catch (e) {}
    try { localStorage.removeItem(SESSION_KEY); } catch (e) {}
    LEGACY_KEYS.forEach(function (k) {
      try { sessionStorage.removeItem(k); } catch (e) {}
      try { localStorage.removeItem(k); } catch (e) {}
    });
  }

  function parseSessionObject(raw) {
    if (!raw) return null;
    const parsed = typeof raw === "string" ? JSON.parse(raw) : raw;
    if (!parsed || typeof parsed !== "object") return null;

    const createdTs = Number(parsed.ts || parsed.loginAt || 0);
    const explicitExp = Number(parsed.expiresAt || 0);
    const isExpired = explicitExp
      ? Date.now() > explicitExp
      : (!createdTs || Date.now() - createdTs > DEFAULT_SESSION_TTL_MS);

    if (!parsed.user || !parsed.pin || isExpired) {
      if (isExpired && parsed.user) {
        try { localStorage.setItem(EXPIRED_FLAG_KEY, "1"); } catch (e) {}
      }
      return null;
    }

    return {
      user: String(parsed.user).trim(),
      username: String(parsed.username || parsed.user).trim(),
      pin: String(parsed.pin).trim(),
      name: String(parsed.name || parsed.user).trim(),
      role: String(parsed.role || "partner").trim().toLowerCase(),
      ts: createdTs || Date.now(),
      expiresAt: explicitExp || ((createdTs || Date.now()) + getConfiguredSessionTtlMs())
    };
  }

  function writeSession(sessionObj) {
    const now = Date.now();
    const normalized = {
      user: String(sessionObj.user || sessionObj.username || "").trim(),
      username: String(sessionObj.username || sessionObj.user || "").trim(),
      pin: String(sessionObj.pin || "").trim(),
      name: String(sessionObj.name || sessionObj.user || "").trim(),
      role: String(sessionObj.role || "partner").trim().toLowerCase(),
      ts: Number(sessionObj.ts || sessionObj.loginAt || now),
      expiresAt: Number(sessionObj.expiresAt || (now + getConfiguredSessionTtlMs()))
    };
    const serialized = JSON.stringify(normalized);
    try { localStorage.setItem(SESSION_KEY, serialized); } catch (e) {}
    try { sessionStorage.setItem(SESSION_KEY, serialized); } catch (e) {}
    try { localStorage.removeItem(EXPIRED_FLAG_KEY); } catch (e) {}
    return normalized;
  }

  function getSession() {
    try {
      let parsed = null;
      const localRaw = localStorage.getItem(SESSION_KEY);
      if (localRaw) parsed = parseSessionObject(localRaw);

      if (!parsed) {
        const sessionRaw = sessionStorage.getItem(SESSION_KEY);
        if (sessionRaw) {
          parsed = parseSessionObject(sessionRaw);
          if (parsed) writeSession(parsed);
        }
      }

      if (!parsed) {
        clearAllSessionStorage();
        return null;
      }
      return parsed;
    } catch (e) {
      return null;
    }
  }

  function getRole() {
    const s = getSession();
    return s && s.role ? String(s.role).trim().toLowerCase() : "";
  }

  function isAdmin() { return getRole() === "admin"; }
  function isStaffOrAdmin() {
    const r = getRole();
    return r === "admin" || r === "staff";
  }

  function isIndexPage() {
    const path = (window.location.pathname || "").toLowerCase();
    return path === "/" || path.endsWith("/") || path.endsWith("/index.html") || path === "index.html";
  }

  function getCurrentPageName() {
    const path = (window.location.pathname || "").toLowerCase();
    const parts = path.split("/");
    return parts[parts.length - 1] || "index.html";
  }

  function canAccessPage(pageName, session) {
    if (!session) return false;
    const role = String(session.role || "").trim().toLowerCase();
    const p = String(pageName || "").toLowerCase();

    if (role === "admin") return true;
    if (role === "partner") return true; // Partner can open pages in read-only mode
    if (role === "staff") {
      return p === "npe.html" || p === "nfe.html" || p === "pdl.html" || p === "llu.html" || p === "all.html" || p === "glv.html";
    }
    return false;
  }

  function ensureOverlayExists() {
    let overlay = document.getElementById("starway-login-overlay");
    if (overlay) return overlay;

    overlay = document.createElement("div");
    overlay.id = "starway-login-overlay";
    overlay.style.cssText = [
      "position:fixed",
      "inset:0",
      "background:rgba(12, 15, 20, 0.88)",
      "backdrop-filter:blur(4px)",
      "z-index:99999",
      "display:none",
      "align-items:center",
      "justify-content:center",
      "padding:16px",
      "font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif"
    ].join(";");

    overlay.innerHTML = `
      <div style="background:#1e232a; border:1px solid #2b323b; border-radius:16px; padding:26px 22px; width:100%; max-width:360px; box-shadow:0 14px 36px rgba(0,0,0,0.65); color:#ffffff; box-sizing:border-box; position:relative;">
        <button id="swCloseLoginBtn" type="button" aria-label="Close login"
          style="position:absolute; top:14px; right:14px; background:#15191e; border:1px solid #2b323b; color:#94a3b8; width:30px; height:30px; border-radius:8px; cursor:pointer; font-size:16px; line-height:1;">
          &times;
        </button>
        <h2 style="margin:0 0 6px 0; color:#00bcd4; text-align:center; font-size:21px; font-weight:800; letter-spacing:0.6px;">STARWAY SIGN IN</h2>
        <p style="margin:0 0 16px 0; color:#94a3b8; text-align:center; font-size:12.5px;">Authorized Personnel Only</p>
        <div id="swExpiredBanner" style="display:none; margin-bottom:14px; padding:8px 10px; border-radius:8px; background:rgba(244,63,94,0.14); border:1px solid rgba(244,63,94,0.5); color:#fda4af; font-size:12px; font-weight:600; text-align:center;">
          Your session has expired. Please sign in again.
        </div>

        <form id="swLoginForm">
          <div style="margin-bottom:13px;">
            <label for="swUser" style="display:block; font-size:12px; font-weight:600; color:#94a3b8; margin-bottom:5px;">Username</label>
            <input id="swUser" type="text" required autocomplete="username" placeholder="Enter username"
              style="width:100%; padding:10px 12px; border-radius:10px; border:1px solid #2b323b; background:#15191e; color:#ffffff; font-size:14px; box-sizing:border-box; outline:none;">
          </div>

          <div style="margin-bottom:18px;">
            <label for="swPin" style="display:block; font-size:12px; font-weight:600; color:#94a3b8; margin-bottom:5px;">PIN</label>
            <input id="swPin" type="password" inputmode="numeric" required autocomplete="current-password" placeholder="••••"
              style="width:100%; padding:10px 12px; border-radius:10px; border:1px solid #2b323b; background:#15191e; color:#ffffff; font-size:16px; letter-spacing:3px; box-sizing:border-box; outline:none;">
          </div>

          <button id="swLoginBtn" type="submit"
            style="width:100%; padding:11px; background:#00bcd4; color:#0b1320; border:none; border-radius:10px; font-size:14.5px; font-weight:800; cursor:pointer;">
            Sign In
          </button>

          <div id="swLoginErr" style="margin-top:11px; text-align:center; font-size:12.5px; color:#f87171; font-weight:600; min-height:18px;"></div>
        </form>
      </div>
    `;

    (document.body || document.documentElement).appendChild(overlay);

    document.getElementById("swCloseLoginBtn").addEventListener("click", function () {
      pendingRedirectUrl = null;
      if (isIndexPage()) {
        overlay.style.display = "none";
        document.documentElement.style.overflow = "";
      } else {
        window.location.replace("index.html");
      }
    });

    document.getElementById("swLoginForm").addEventListener("submit", async function (e) {
      e.preventDefault();
      const btn = document.getElementById("swLoginBtn");
      const err = document.getElementById("swLoginErr");
      const user = document.getElementById("swUser").value.trim();
      const pin = document.getElementById("swPin").value.trim();

      btn.disabled = true;
      btn.textContent = "Verifying...";
      err.style.color = "#f87171";
      err.textContent = "";

      try {
        const loginUrl = `${AUTH_SCRIPT_URL}?action=login&user=${encodeURIComponent(user)}&pin=${encodeURIComponent(pin)}`;
        const res = await originalFetch(loginUrl);
        if (!res.ok) {
          err.textContent = `Server error (HTTP ${res.status}).`;
          return;
        }
        const rawText = await res.text();
        let data = null;
        try {
          data = JSON.parse(rawText);
        } catch (parseErr) {
          err.textContent = "Server returned non-JSON response. Check Apps Script deployment.";
          console.error("Login raw response:", rawText);
          return;
        }

        if (data && data.ok && data.user) {
          const configuredHours = Number(data.sessionHours) > 0
            ? Number(data.sessionHours)
            : (getConfiguredSessionTtlMs() / (60 * 60 * 1000));
          try { localStorage.setItem(SESSION_HOURS_KEY, String(configuredHours)); } catch (e) {}
          const ttlMs = configuredHours * 60 * 60 * 1000;
          const newSession = writeSession({
            user: user,
            username: user,
            pin: pin,
            name: data.user.name,
            role: data.user.role,
            ts: Date.now(),
            expiresAt: Date.now() + ttlMs
          });

          const target = pendingRedirectUrl;
          pendingRedirectUrl = null;
          overlay.style.display = "none";
          document.documentElement.style.overflow = "";

          if (target) {
            const targetFile = target.split("?")[0].split("/").pop();
            if (canAccessPage(targetFile, newSession)) {
              window.location.href = target;
              return;
            }
          }

          if (typeof window.renderSessionBar === "function") window.renderSessionBar();
          if (typeof window.applyRoleMenuVisibility === "function") window.applyRoleMenuVisibility();
        } else {
          err.textContent = (data && data.error) ? data.error : "Invalid Username or PIN.";
        }
      } catch (ex) {
        err.textContent = "Network error. Check connection and try again.";
      } finally {
        btn.disabled = false;
        btn.textContent = "Sign In";
      }
    });

    return overlay;
  }

  function openLoginModal(targetUrl, showExpiredMsg) {
    pendingRedirectUrl = targetUrl || null;
    const overlay = ensureOverlayExists();
    const expBanner = document.getElementById("swExpiredBanner");
    if (expBanner) {
      const wasExpired = showExpiredMsg || localStorage.getItem(EXPIRED_FLAG_KEY) === "1";
      expBanner.style.display = wasExpired ? "block" : "none";
    }
    document.documentElement.style.overflow = "hidden";
    overlay.style.display = "flex";
    const userInput = document.getElementById("swUser");
    if (userInput) {
      document.getElementById("swLoginErr").textContent = "";
      setTimeout(function () { userInput.focus(); }, 20);
    }
  }

  window.getStarwayUser = getSession;
  window.getStarwayRole = getRole;
  window.isStarwayAdmin = isAdmin;
  window.isStarwayStaffOrAdmin = isStaffOrAdmin;
  window.openStarwayLogin = openLoginModal;
  window.starwayLogout = function () {
    try { localStorage.removeItem(EXPIRED_FLAG_KEY); } catch (e) {}
    clearAllSessionStorage();
    location.reload();
  };

  const originalFetch = window.fetch;
  window.fetch = function (resource, init) {
    init = init || {};
    const urlStr = typeof resource === "string" ? resource : (resource && resource.url ? resource.url : "");
    const session = getSession();

    if (session && urlStr.includes("script.google.com/macros/s/")) {
      try {
        const urlObj = new URL(urlStr, window.location.href);
        const isExplicitLogin = urlObj.searchParams.get("action") === "login";
        if (!isExplicitLogin) {
          if (!urlObj.searchParams.has("user")) urlObj.searchParams.set("user", session.user);
          if (!urlObj.searchParams.has("pin")) urlObj.searchParams.set("pin", session.pin);
        }
        resource = (typeof resource === "object" && resource && "url" in resource)
          ? new Request(urlObj.toString(), resource)
          : urlObj.toString();
      } catch (e) {}

      if (init.method && init.method.toUpperCase() === "POST" && typeof init.body === "string") {
        try {
          const bodyObj = JSON.parse(init.body);
          if (!bodyObj.authUser) bodyObj.authUser = session.user;
          if (!bodyObj.authPin) bodyObj.authPin = session.pin;
          init.body = JSON.stringify(bodyObj);
        } catch (e) {}
      }
    }
    return originalFetch.call(this, resource, init);
  };

  if (!isIndexPage()) {
    const session = getSession();
    if (!session) {
      document.documentElement.style.overflow = "hidden";
      if (document.body) document.body.style.visibility = "hidden";
      window.addEventListener("DOMContentLoaded", function () {
        if (document.body) document.body.style.visibility = "visible";
        openLoginModal(window.location.href, false);
      });
    } else if (!canAccessPage(getCurrentPageName(), session)) {
      window.location.replace("index.html");
    }
  } else {
    window.addEventListener("DOMContentLoaded", function () {
      if (!getSession() && localStorage.getItem(EXPIRED_FLAG_KEY) === "1") {
        openLoginModal(null, true);
      }
    });
  }
})();