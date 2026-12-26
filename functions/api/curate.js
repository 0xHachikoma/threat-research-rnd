/**
 * Cloudflare Pages Function: POST /api/curate
 * Accept, edit, dismiss and submit from the page. Uses the same GITHUB_PAT and ADMIN_PASSCODE as /api/submit.
 * An empty action list is how the page checks the passcode at login.
 */

const REPO = "0xHachikoma/threat-research-rnd";
const WORKFLOW_FILE = "curate.yml";
const ALLOWED = new Set(["accept", "dismiss", "submit", "approve", "discard"]);
const MAX_ACTIONS = 25;
const MAX_BYTES = 60000; // GitHub caps workflow inputs at 65,535 characters

function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const maxLen = Math.max(a.length, b.length);
  let diff = a.length ^ b.length;
  for (let i = 0; i < maxLen; i++) diff |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  return diff === 0;
}

const reply = (body, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

export async function onRequestPost({ request, env }) {
  if (!env.GITHUB_PAT || !env.ADMIN_PASSCODE) return reply({ error: "Server missing GITHUB_PAT or ADMIN_PASSCODE." }, 500);
  if (!(request.headers.get("Content-Type") || "").includes("application/json")) return reply({ error: "Send JSON." }, 415);

  let payload;
  try {
    payload = await request.json();
  } catch {
    return reply({ error: "Invalid JSON body." }, 400);
  }
  if (!timingSafeEqual(String(payload?.passcode || "").trim(), env.ADMIN_PASSCODE)) return reply({ error: "Invalid passcode." }, 401);

  const actions = payload?.actions;
  if (!Array.isArray(actions) || actions.length > MAX_ACTIONS || !actions.every((a) => a && ALLOWED.has(a.do))) {
    return reply({ error: "Invalid list of decisions." }, 400);
  }
  if (!actions.length) return reply({ ok: true });
  const body = JSON.stringify(actions);
  if (new TextEncoder().encode(body).length > MAX_BYTES) return reply({ error: "Too much at once: apply fewer changes." }, 413);

  const res = await fetch(`https://api.github.com/repos/${REPO}/actions/workflows/${WORKFLOW_FILE}/dispatches`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${env.GITHUB_PAT}`,
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      "Content-Type": "application/json",
      "User-Agent": "threat-research-rnd-cf-pages",
    },
    body: JSON.stringify({ ref: "main", inputs: { actions: body } }),
  });
  if (!res.ok) return reply({ error: `GitHub API returned ${res.status}: ${(await res.text()).slice(0, 200)}` }, 502);
  return reply({ ok: true, queued: actions.length });
}

export async function onRequestGet() {
  return reply({ error: "Method not allowed. Use POST." }, 405);
}
