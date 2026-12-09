// auth.js - Shared Login, Role Guard & Request Interceptor for Starway
(function () {
  const AUTH_SCRIPT_URL = "https://script.google.com/macros/s/AKfycbwOXSqV7odExw90aOMLG2dVq-t6P6JAl6BBDzTlF2Ybxdokr3zXP7Q7D5b_ZIDEz_SZIA/exec";
  const SESSION_KEY = "starway_auth_session";
  const LEGACY_KEYS = ["starway_user", "sw_auth_user"];
  const SESSION_TTL_MS = 8 * 60 * 60 * 1000; // 8 hours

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
      : (!createdTs || Date.now() - createdTs > SESSION_TTL_MS);

    if (!parsed.user || !parsed.pin || isExpired) {
      return null;
    }

    return {
      user: String(parsed.user).trim(),
      username: String(parsed.username || parsed.user).trim(),
      pin: String(parsed.pin).trim(),
      name: String(parsed.name || parsed.user).trim(),
      role: String(parsed.role || "partner").trim().toLowerCase(),
      ts: createdTs,
      expiresAt: explicitExp || (createdTs + SESSION_TTL_MS)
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
      expiresAt: Number(sessionObj.expiresAt || (now + SESSION_TTL_MS))
    };
    const serialized = JSON.stringify(normalized);
    try { localStorage.setItem(SESSION_KEY, serialized); } catch (e) {}
    try { sessionStorage.setItem(SESSION_KEY, serialized); } catch (e) {}
    return normalized;
  }

  function getSession() {
    try {
      let parsed = null;
      const localRaw = localStorage.getItem(SESSION_KEY);
      if (localRaw) {
        parsed = parseSessionObject(localRaw);
      }

      if (!parsed) {
        const sessionRaw = sessionStorage.getItem(SESSION_KEY);
        if (sessionRaw) {
          parsed = parseSessionObject(sessionRaw);
          if (parsed) {
            writeSession(parsed);
          }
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

  function isAdmin() {
    return getRole() === "admin";
  }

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

    if (p === "pdl.html" || p === "llu.html" || p === "all.html" || p === "glv.html") {
      return role === "admin" || role === "partner" || role === "staff";
    }
    if (p === "npe.html" || p === "nfe.html") {
      return role === "admin" || role === "staff";
    }
    if (
      p === "ecu.html" ||
      p === "ece.html" ||
      p === "pre.html" ||
      p === "wam.html" ||
      p === "npr.html" ||
      p === "nle.html"
    ) {
      return role === "admin";
    }
    return role === "admin";
  }

  function ensureOverlayExists() {
    let overlay = document.getElementById("starway-login-overlay");
    if (overlay) return overlay;

    overlay = document.createElement("div");
    overlay.id = "starway-login-overlay";
    overlay.style.cssText = [
      "position:fixed",
      "inset:0",
      "background:#15191e",
      "z-index:99999",
      "display:none",
      "align-items:center",
      "justify-content:center",
      "padding:16px",
      "font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif"
    ].join(";");

    overlay.innerHTML = `
      <div style="background:#1e232a; border:1px solid #2b323b; border-radius:16px; padding:28px 24px; width:100%; max-width:360px; box-shadow:0 12px 32px rgba(0,0,0,0.65); color:#ffffff; box-sizing:border-box; position:relative;">
        <button id="swCloseLoginBtn" type="button" aria-label="Close login"
          style="position:absolute; top:14px; right:14px; background:transparent; border:1px solid #2b323b; color:#94a3b8; width:30px; height:30px; border-radius:8px; cursor:pointer; font-size:16px; line-height:1;">
          &times;
        </button>
        <h2 style="margin:0 0 6px 0; color:#00bcd4; text-align:center; font-size:22px; font-weight:700; letter-spacing:0.8px;">STARWAY LOGIN</h2>
        <p style="margin:0 0 22px 0; color:#94a3b8; text-align:center; font-size:13px;">Authorized Personnel Only</p>

        <form id="swLoginForm">
          <div style="margin-bottom:14px;">
            <label for="swUser" style="display:block; font-size:12px; font-weight:600; color:#94a3b8; margin-bottom:6px;">Username</label>
            <input id="swUser" type="text" required autocomplete="username" placeholder="Enter username"
              style="width:100%; padding:11px 12px; border-radius:8px; border:1px solid #2b323b; background:#15191e; color:#ffffff; font-size:14px; box-sizing:border-box; outline:none;">
          </div>

          <div style="margin-bottom:20px;">
            <label for="swPin" style="display:block; font-size:12px; font-weight:600; color:#94a3b8; margin-bottom:6px;">Security PIN</label>
            <input id="swPin" type="password" inputmode="numeric" required autocomplete="current-password" placeholder="••••"
              style="width:100%; padding:11px 12px; border-radius:8px; border:1px solid #2b323b; background:#15191e; color:#ffffff; font-size:16px; letter-spacing:3px; box-sizing:border-box; outline:none;">
          </div>

          <button id="swLoginBtn" type="submit"
            style="width:100%; padding:12px; background:#00bcd4; color:#0f172a; border:none; border-radius:8px; font-size:15px; font-weight:700; cursor:pointer;">
            Unlock System
          </button>

          <div id="swLoginErr" style="margin-top:12px; text-align:center; font-size:13px; color:#f87171; font-weight:600; min-height:18px;"></div>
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
        // Keep overlay visible with a "Returning to menu..." message while redirecting
        const errEl = document.getElementById("swLoginErr");
        if (errEl) {
          errEl.style.color = "#94a3b8";
          errEl.textContent = "Returning to menu...";
        }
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
        const data = await res.json();

        if (data && data.ok) {
          const newSession = writeSession({
            user: user,
            username: user,
            pin: pin,
            name: data.user.name,
            role: data.user.role,
            ts: Date.now(),
            expiresAt: Date.now() + SESSION_TTL_MS
          });

          const target = pendingRedirectUrl;
          pendingRedirectUrl = null;

          if (target) {
            const targetFile = target.split("?")[0].split("/").pop();
            if (canAccessPage(targetFile, newSession)) {
              window.location.href = target;
              return;
            }
          }
          location.reload();
        } else {
          err.textContent = (data && data.error) ? data.error : "Invalid Username or PIN.";
        }
      } catch (ex) {
        err.textContent = "Network error. Check connection and try again.";
      } finally {
        btn.disabled = false;
        btn.textContent = "Unlock System";
      }
    });

    return overlay;
  }

  function openLoginModal(targetUrl) {
    pendingRedirectUrl = targetUrl || null;
    const overlay = ensureOverlayExists();
    document.documentElement.style.overflow = "hidden";
    overlay.style.display = "flex";
    const userInput = document.getElementById("swUser");
    if (userInput) {
      document.getElementById("swLoginErr").textContent = "";
      setTimeout(function () { userInput.focus(); }, 20);
    }
  }

  function showRestrictedNotice(message) {
    const notice = document.createElement("div");
    notice.style.cssText = [
      "position:fixed",
      "inset:0",
      "background:#15191e",
      "z-index:99999",
      "display:flex",
      "align-items:center",
      "justify-content:center",
      "padding:16px",
      "font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif"
    ].join(";");

    notice.innerHTML = `
      <div style="background:#1e232a; border:1px solid #2b323b; border-radius:16px; padding:28px 24px; width:100%; max-width:360px; text-align:center; color:#ffffff; box-sizing:border-box;">
        <h2 style="margin:0 0 10px 0; color:#f43f5e; font-size:20px;">Access Restricted</h2>
        <p style="margin:0 0 20px 0; color:#94a3b8; font-size:13.5px;">${message}</p>
        <a href="index.html" style="display:inline-block; padding:11px 18px; background:#00bcd4; color:#0b1320; border-radius:8px; font-weight:700; text-decoration:none;">Back to Menu</a>
      </div>
    `;
    (document.body || document.documentElement).appendChild(notice);
  }

  window.getStarwayUser = getSession;
  window.getStarwayRole = getRole;
  window.isStarwayAdmin = isAdmin;
  window.isStarwayStaffOrAdmin = isStaffOrAdmin;
  window.openStarwayLogin = openLoginModal;
  window.starwayLogout = function () {
    clearAllSessionStorage();
    location.reload();
  };

  const originalFetch = window.fetch;
  window.fetch = function (resource, init) {
    init = init || {};
    const urlStr = typeof resource === "string" ? resource : (resource && resource.url ? resource.url : "");
    const session = getSession();

    if (session && urlStr.includes("script.google.com/macros/s/")) {
      const urlObj = new URL(urlStr);
      urlObj.searchParams.set("user", session.user);
      urlObj.searchParams.set("pin", session.pin);
      resource = urlObj.toString();

      if (init.method && init.method.toUpperCase() === "POST" && typeof init.body === "string") {
        try {
          const bodyObj = JSON.parse(init.body);
          bodyObj.authUser = session.user;
          bodyObj.authPin = session.pin;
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
      if (document.body) {
        document.body.style.visibility = "hidden";
      }
      window.addEventListener("DOMContentLoaded", function () {
        if (document.body) {
          document.body.style.visibility = "visible";
        }
        openLoginModal(window.location.href);
      });
    } else if (!canAccessPage(getCurrentPageName(), session)) {
      document.documentElement.style.overflow = "hidden";
      window.addEventListener("DOMContentLoaded", function () {
        showRestrictedNotice("Your account role does not have permission to open this page.");
      });
    }
  }
})();