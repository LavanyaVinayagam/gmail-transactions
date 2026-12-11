// Keeps each user's Gmail connected: the first "Connect Gmail" sends a one-time Google
// authorization code here; the server swaps it for a long-lived refresh token, stores it
// encrypted with the user's account, and from then on hands the browser fresh 1-hour
// access tokens without asking Google (or the user) again.
//
// Needs GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET (the "Web application" OAuth client) in .env.
"use strict";
const users = require("./users");

const TOKEN_URL = "https://oauth2.googleapis.com/token";
const SCOPE = "https://www.googleapis.com/auth/gmail.readonly";

function creds() {
  const id = process.env.GOOGLE_CLIENT_ID, secret = process.env.GOOGLE_CLIENT_SECRET;
  return id && secret ? { id, secret } : null;
}

async function tokenRequest(params) {
  const res = await fetch(TOKEN_URL, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(params),
  });
  const j = await res.json().catch(() => ({}));
  if (!res.ok) { const e = new Error(j.error_description || j.error || `Google error ${res.status}`); e.code = j.error; throw e; }
  return j;
}
async function gmailAddress(accessToken) {
  const res = await fetch("https://gmail.googleapis.com/gmail/v1/users/me/profile", { headers: { authorization: `Bearer ${accessToken}` } });
  if (!res.ok) throw new Error(`Could not read the Gmail profile (${res.status}).`);
  return (await res.json()).emailAddress.toLowerCase();
}
const ok = (body) => ({ status: 200, body });
const fail = (status, error, extra) => ({ status, body: { error, ...extra } });

// Each returns { status, body }. `username` is the signed-in site user.
async function handle(action, input, username) {
  const user = await users.get(username);
  if (!user) return fail(401, "Sign in first.");
  const c = creds();

  if (action === "status") {
    const admin = users.isAdmin(user);
    return ok({ username: user.username, gmail: user.gmail, connected: !!(user.google && user.google.refresh),
      approved: users.isApproved(user), admin,
      pendingApprovals: admin ? (await users.list()).filter((u) => !users.isApproved(u)).length : 0,
      email: user.google ? user.google.email : null, clientId: process.env.GOOGLE_CLIENT_ID || null, scope: SCOPE });
  }
  if (!c) return fail(500, "Gmail linking is not set up on the server (GOOGLE_CLIENT_SECRET missing in .env).");

  // First-time connect: authorization code from the Google popup -> refresh token.
  if (action === "connect") {
    if (!users.isApproved(user)) return fail(403, "Waiting for the admin to allow your Gmail. Try again once you're approved.", { waiting: true });
    let t;
    try {
      t = await tokenRequest({ code: String(input.code || ""), client_id: c.id, client_secret: c.secret,
        redirect_uri: "postmessage", grant_type: "authorization_code" });
    } catch (e) { return fail(400, `Google sign-in failed: ${e.message}`); }
    if (!String(t.scope || "").includes(SCOPE)) return fail(400, "Please tick the box that allows reading your Gmail, then try again.");
    const email = await gmailAddress(t.access_token);
    if (user.gmail && user.gmail !== email) {
      return fail(400, `You signed up with ${user.gmail} but connected ${email}. Choose ${user.gmail} in the Google window.`);
    }
    if (!t.refresh_token) {
      return fail(400, "Google did not grant lasting access. Remove “Transactions” at myaccount.google.com/permissions, then connect again.");
    }
    await users.update(user.username, { gmail: user.gmail || email, google: { refresh: users.seal(t.refresh_token), email } });
    return ok({ access_token: t.access_token, expires_in: t.expires_in, email });
  }

  // Every later visit: fresh access token from the stored refresh token.
  if (action === "token") {
    const refresh = user.google && users.open(user.google.refresh);
    if (!refresh) return fail(409, "Gmail is not connected.", { reconnect: true });
    try {
      const t = await tokenRequest({ refresh_token: refresh, client_id: c.id, client_secret: c.secret, grant_type: "refresh_token" });
      return ok({ access_token: t.access_token, expires_in: t.expires_in, email: user.google.email });
    } catch (e) {
      if (e.code === "invalid_grant") { // revoked by the user, password change, or 7-day limit while the Google app is in Testing
        await users.update(user.username, { google: null });
        return fail(409, "Google access ended. Connect Gmail again.", { reconnect: true });
      }
      return fail(502, `Google error: ${e.message}`);
    }
  }

  if (action === "disconnect") {
    const refresh = user.google && users.open(user.google.refresh);
    if (refresh) {
      try { await fetch("https://oauth2.googleapis.com/revoke", { method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ token: refresh }) }); } catch {}
    }
    await users.update(user.username, { google: null });
    return ok({ ok: true });
  }
  return fail(404, "Unknown action");
}

module.exports = { handle };
