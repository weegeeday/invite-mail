const RESERVED_USERS = new Set([
  "admin", "administrator", "postmaster", "abuse", "hostmaster",
  "webmaster", "root", "support", "security", "noreply", "no-reply", "mail"
]);

function htmlPage(title, body) {
  return new Response(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>${title}</title>
  <style>
    :root { color-scheme: dark; }
    body { margin:0; font-family: system-ui, -apple-system, sans-serif; background:#0f172a; color:#e2e8f0; display:flex; min-height:100vh; align-items:center; justify-content:center; padding:20px; }
    .card { width:100%; max-width:420px; background:#1e293b; border:1px solid #334155; border-radius:12px; padding:28px; box-shadow:0 20px 40px rgba(0,0,0,.4); }
    h1 { margin:0 0 8px; font-size:22px; }
    p.sub { margin:0 0 20px; color:#94a3b8; font-size:14px; }
    label { display:block; font-size:13px; color:#cbd5e1; margin:12px 0 6px; }
    input { width:100%; box-sizing:border-box; padding:10px 12px; border-radius:8px; border:1px solid #475569; background:#0f172a; color:#f8fafc; font-size:14px; }
    .row { display:flex; align-items:center; gap:6px; }
    .suffix { color:#94a3b8; font-size:13px; white-space:nowrap; }
    button, .btn { width:100%; margin-top:18px; padding:11px; border:0; border-radius:8px; background:#2563eb; color:#fff; font-weight:600; font-size:14px; cursor:pointer; text-align:center; text-decoration:none; display:inline-block; box-sizing:border-box; }
    button:hover, .btn:hover { background:#1d4ed8; }
    .msg { padding:10px 12px; border-radius:8px; margin-bottom:14px; font-size:13px; }
    .err { background:#7f1d1d; border:1px solid #ef4444; color:#fecaca; }
    .ok { background:#14532d; border:1px solid #22c55e; color:#bbf7d0; }
    .rules { list-style:none; padding:0; margin:10px 0 0; font-size:12px; display:grid; gap:4px; color:#94a3b8; }
    .rules li.pass { color:#4ade80; }
    .rules li.fail { color:#f87171; }
    button:disabled { opacity:.5; cursor:not-allowed; }
    .qr-wrap { display:flex; justify-content:center; margin:16px 0 8px; background:#fff; padding:12px; border-radius:10px; }
    .footer-link { display:block; text-align:center; margin-top:16px; font-size:12px; color:#94a3b8; text-decoration:none; }
    .footer-link:hover { color:#cbd5e1; text-decoration:underline; }
    code { background:#0f172a; padding:2px 6px; border-radius:4px; font-size:12px; word-break:break-all; }
  </style>
</head>
<body><div class="card">${body}</div></body>
</html>`, { headers: { "content-type": "text/html; charset=utf-8" } });
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c => ({ "&":"&amp;", "<":"&lt;", ">":"&gt;", '"':"&quot;", "'":"&#39;" }[c]));
}

async function stalwartJmap(env, methodCalls) {
  const headers = {
    "content-type": "application/json",
    "authorization": env.STALWART_AUTH_HEADER
  };
  if (env.CF_ACCESS_CLIENT_ID && env.CF_ACCESS_CLIENT_SECRET) {
    headers["CF-Access-Client-Id"] = env.CF_ACCESS_CLIENT_ID;
    headers["CF-Access-Client-Secret"] = env.CF_ACCESS_CLIENT_SECRET;
  }
  const res = await fetch(env.STALWART_JMAP_URL, {
    method: "POST",
    headers,
    body: JSON.stringify({
      using: ["urn:ietf:params:jmap:core", "urn:stalwart:jmap"],
      methodCalls
    })
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(`Stalwart HTTP ${res.status}: ${text.slice(0, 200)}`);
  }
  return res.json();
}

async function getDomainId(env) {
  const data = await stalwartJmap(env, [["x:Domain/get", { ids: null }, "d1"]]);
  const list = data?.methodResponses?.[0]?.[1]?.list || [];
  const match = list.find(d => (d.name || "").toLowerCase() === env.MAIL_DOMAIN.toLowerCase());
  if (!match) throw new Error(`Domain ${env.MAIL_DOMAIN} not found in Stalwart`);
  return match.id;
}

async function isUsernameTaken(env, username) {
  try {
    const email = `${username}@${env.MAIL_DOMAIN}`.toLowerCase();
    const data = await stalwartJmap(env, [["x:Account/get", { ids: null }, "a1"]]);
    const list = data?.methodResponses?.[0]?.[1]?.list || [];
    return list.some(acc => {
      const name = (acc.name || "").toLowerCase();
      if (name === username || name === email) return true;
      const aliases = acc.aliases || {};
      return Object.keys(aliases).some(a => a.toLowerCase() === email);
    });
  } catch {
    // Fall back to Stalwart's atomic duplicate check during x:Account/set
    return false;
  }
}

async function createMailbox(env, username, password) {
  if (await isUsernameTaken(env, username)) {
    throw new Error("That username is already taken. Please choose another.");
  }
  const domainId = await getDomainId(env);
  const quotaBytes = Number(env.QUOTA_BYTES || "1073741824");
  const data = await stalwartJmap(env, [[
    "x:Account/set",
    {
      create: {
        u1: {
          "@type": "User",
          name: username,
          domainId,
          credentials: { "0": { "@type": "Password", secret: password } },
          quotas: { maxDiskQuota: quotaBytes },
          roles: { "@type": "User" }
        }
      }
    },
    "c1"
  ]]);
  const resp = data?.methodResponses?.[0]?.[1];
  if (resp?.notCreated?.u1) {
    const err = resp.notCreated.u1;
    if (err.type === "alreadyExists" || /exist|taken|duplicate/i.test(err.description || "")) {
      throw new Error("That username is already taken. Please choose another.");
    }
    const props = Array.isArray(err.properties) && err.properties.length ? ` (${err.properties.join(", ")})` : "";
    throw new Error(`${err.description || err.type || "Account creation failed"}${props}`);
  }
  if (!resp?.created?.u1) {
    throw new Error("Unexpected JMAP response from Stalwart");
  }
  return resp.created.u1;
}

function validatePassword(password, confirmPassword) {
  if (password !== confirmPassword) return "Passwords do not match.";
  if (password.length < 10) return "Password must be at least 10 characters.";
  if (!/[a-z]/.test(password) || !/[A-Z]/.test(password) || !/[0-9!@#$%^&*()_+\-=[\]{};':"\\|,.<>/?]/.test(password)) {
    return "Password must include uppercase, lowercase, and at least one number or symbol.";
  }
  return null;
}

function renderSignup(domain, code = "", message = "", isError = false, username = "") {
  const alert = message ? `<div class="msg ${isError ? "err" : "ok"}">${escapeHtml(message)}</div>` : "";
  return htmlPage("Invite-Only Email Signup", `
    <h1>Create Your Email</h1>
    <p class="sub">Invite-only mailbox on <strong>@${escapeHtml(domain)}</strong> (1 GB storage)</p>
    ${alert}
    <form method="POST" action="/signup">
      <label for="code">Invite Code</label>
      <input id="code" name="code" required value="${escapeHtml(code)}" placeholder="Paste your single-use invite code" />
      <label for="username">Username</label>
      <div class="row">
        <input id="username" name="username" required value="${escapeHtml(username)}" pattern="[a-z0-9._-]{2,32}" placeholder="yourname" />
        <span class="suffix">@${escapeHtml(domain)}</span>
      </div>
      <label for="password">Password</label>
      <input id="password" name="password" type="password" required minlength="10" autocomplete="new-password" />
      <label for="confirmPassword">Confirm Password</label>
      <input id="confirmPassword" name="confirmPassword" type="password" required minlength="10" autocomplete="new-password" />
      <ul class="rules" id="pw-rules">
        <li id="r-len">• At least 10 characters</li>
        <li id="r-case">• Uppercase &amp; lowercase letters</li>
        <li id="r-num">• At least one number or symbol</li>
        <li id="r-match">• Passwords match</li>
      </ul>
      <button id="submit-btn" type="submit">Create Mailbox</button>
    </form>
    <script>
      (() => {
        const pw = document.getElementById("password");
        const cpw = document.getElementById("confirmPassword");
        const btn = document.getElementById("submit-btn");
        const rules = {
          len: document.getElementById("r-len"),
          case: document.getElementById("r-case"),
          num: document.getElementById("r-num"),
          match: document.getElementById("r-match")
        };
        const set = (el, ok, text) => {
          el.className = ok ? "pass" : "fail";
          el.textContent = (ok ? "✓ " : "• ") + text;
        };
        const update = () => {
          const v = pw.value, c = cpw.value;
          const okLen = v.length >= 10;
          const okCase = /[a-z]/.test(v) && /[A-Z]/.test(v);
          const okNum = /[0-9!@#$%^&*()_+\\-=\\[\\]{};':"\\\\|,.<>\\/?]/.test(v);
          const okMatch = v.length > 0 && v === c;
          set(rules.len, okLen, "At least 10 characters");
          set(rules.case, okCase, "Uppercase & lowercase letters");
          set(rules.num, okNum, "At least one number or symbol");
          set(rules.match, okMatch, "Passwords match");
          btn.disabled = !(okLen && okCase && okNum && okMatch);
        };
        pw.addEventListener("input", update);
        cpw.addEventListener("input", update);
        update();
      })();
    </script>
    <a class="footer-link" href="/admin">Admin: Generate Invite</a>
  `);
}

export default {
  async fetch(request, env) {
    try {
      return await handleRequest(request, env);
    } catch (err) {
      return htmlPage("Worker Error", `<h1>Something went wrong</h1><div class="msg err">${escapeHtml(err?.stack || err?.message || String(err))}</div>`);
    }
  }
};

async function handleRequest(request, env) {
    const url = new URL(request.url);

    if (request.method === "GET" && (url.pathname === "/" || url.pathname === "/signup")) {
      return renderSignup(env.MAIL_DOMAIN, url.searchParams.get("code") || "");
    }

    if (request.method === "POST" && url.pathname === "/signup") {
      const form = await request.formData();
      const code = String(form.get("code") || "").trim();
      const username = String(form.get("username") || "").trim().toLowerCase();
      const password = String(form.get("password") || "");
      const confirmPassword = String(form.get("confirmPassword") || "");

      if (!code) return renderSignup(env.MAIL_DOMAIN, code, "Invite code is required.", true, username);
      if (!/^[a-z0-9._-]{2,32}$/.test(username) || RESERVED_USERS.has(username)) {
        return renderSignup(env.MAIL_DOMAIN, code, "Invalid or reserved username (use 2-32 lowercase letters, numbers, ., _, -).", true, username);
      }
      const pwError = validatePassword(password, confirmPassword);
      if (pwError) {
        return renderSignup(env.MAIL_DOMAIN, code, pwError, true, username);
      }

      const inviteRaw = await env.INVITES.get(`code:${code}`);
      if (!inviteRaw) {
        return renderSignup(env.MAIL_DOMAIN, code, "Invalid, expired, or already-used invite code.", true, username);
      }
      try {
        const parsed = JSON.parse(inviteRaw);
        if (parsed?.createdAt && Date.now() - parsed.createdAt > 30 * 60 * 1000) {
          await env.INVITES.delete(`code:${code}`);
          return renderSignup(env.MAIL_DOMAIN, code, "This invite code has expired (30 minute limit).", true, username);
        }
      } catch {}

      try {
        await createMailbox(env, username, password);
        await env.INVITES.delete(`code:${code}`);
      } catch (err) {
        return renderSignup(env.MAIL_DOMAIN, code, `Could not create mailbox: ${err.message}`, true, username);
      }

      const email = `${username}@${env.MAIL_DOMAIN}`;
      return htmlPage("Mailbox Created", `
        <h1>Welcome!</h1>
        <p class="sub">Your mailbox <strong>${escapeHtml(email)}</strong> (1 GB) is ready.</p>
        <div class="msg ok">Your invite code has been redeemed.</div>
        <a class="btn" href="${escapeHtml(env.WEBMAIL_URL)}">Open Webmail</a>
      `);
    }

    if (request.method === "GET" && url.pathname === "/admin") {
      return htmlPage("Generate Invite Code", `
        <h1>Generate Single-Use Invite</h1>
        <p class="sub">Enter your admin secret to mint a new single-use invite link.</p>
        <form method="POST" action="/admin">
          <label for="secret">Admin Secret</label>
          <input id="secret" name="secret" type="password" required />
          <button type="submit">Create Invite Link</button>
        </form>
      `);
    }

    if (request.method === "POST" && url.pathname === "/admin") {
      const form = await request.formData();
      const secret = String(form.get("secret") || "");
      if (!env.ADMIN_SECRET || secret !== env.ADMIN_SECRET) {
        return htmlPage("Unauthorized", `<div class="msg err">Invalid admin secret.</div><a class="btn" href="/admin">Try Again</a>`);
      }
      const bytes = new Uint8Array(12);
      crypto.getRandomValues(bytes);
      const code = Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
      await env.INVITES.put(`code:${code}`, JSON.stringify({ createdAt: Date.now() }), { expirationTtl: 1800 });
      const link = `${url.origin}/signup?code=${code}`;
      return htmlPage("Invite Created", `
        <h1>Invite Link Ready</h1>
        <p class="sub">Single-use link (1 GB quota, expires in 30 minutes):</p>
        <div class="msg ok"><code id="invite-link">${escapeHtml(link)}</code></div>
        <div class="qr-wrap"><canvas id="qr-canvas"></canvas></div>
        <button type="button" id="copy-btn" onclick="navigator.clipboard.writeText(document.getElementById('invite-link').textContent).then(()=>{this.textContent='Copied!';})">Copy Link</button>
        <a class="btn" href="/admin">Generate Another</a>
        <script src="https://cdn.jsdelivr.net/npm/qrcode@1.5.4/build/qrcode.min.js"></script>
        <script>
          window.addEventListener("load", () => {
            if (window.QRCode) {
              QRCode.toCanvas(document.getElementById("qr-canvas"), ${JSON.stringify(link)}, { width: 200, margin: 1 });
            }
          });
        </script>
      `);
    }

    return new Response("Not Found", { status: 404 });
}
