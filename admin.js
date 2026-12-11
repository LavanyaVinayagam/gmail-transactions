// Admin actions for the Transactions site (admins = ADMIN_USERS in .env, default AUTH_USER).
// A new sign-up can't connect Gmail until an admin:
//   1. adds the user's Gmail under "Test users" in Google Cloud (GOOGLE_AUDIENCE_URL), then
//   2. clicks "Approve" on /admin.
"use strict";
const users = require("./users");

// Google Cloud links for this app's OAuth setup (override in .env if the project changes).
const links = () => ({
  testUsers: process.env.GOOGLE_AUDIENCE_URL || "https://console.cloud.google.com/auth/audience?project=transactions-517213",
  client: process.env.GOOGLE_CLIENT_URL ||
    "https://console.cloud.google.com/auth/clients/684135301732-7skodnpoc2pth6b967191cjnre4hv0rt.apps.googleusercontent.com?project=transactions-517213",
});

const view = (u) => ({
  username: u.username, gmail: u.gmail, phone: u.phone || null, method: u.method === "sms" ? "sms" : "app",
  approved: users.isApproved(u), admin: users.isAdmin(u), gmailConnected: !!(u.google && u.google.refresh),
  connectedAs: u.google ? u.google.email : null, created: u.created || null,
});

// Each returns { status, body }. `username` is the signed-in site user.
async function handle(action, input, username) {
  const me = await users.get(username);
  if (!me) return { status: 401, body: { error: "Sign in first." } };
  if (!users.isAdmin(me)) return { status: 403, body: { error: "Admins only." } };

  if (action === "list") {
    const all = (await users.list()).map(view).sort((a, b) => (a.approved - b.approved) || String(b.created).localeCompare(String(a.created)));
    return { status: 200, body: { users: all, links: links() } };
  }
  const target = await users.get(input.username);
  if (!target) return { status: 404, body: { error: "No such user." } };
  if (users.isAdmin(target)) return { status: 400, body: { error: "Admin accounts can't be changed here." } };

  if (action === "approve") { await users.update(target.username, { approved: true, approvedAt: new Date().toISOString() }); return { status: 200, body: { ok: true } }; }
  if (action === "revoke") { await users.update(target.username, { approved: false, google: null }); return { status: 200, body: { ok: true } }; }
  if (action === "delete") { await users.remove(target.username); return { status: 200, body: { ok: true } }; }
  return { status: 404, body: { error: "Unknown action" } };
}

module.exports = { handle, links };
