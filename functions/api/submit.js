/**
 * Cloudflare Pages Function — POST /api/submit
 * Place at: functions/api/submit.js (repo ROOT, NOT inside web/)
 *
 * Required Cloudflare Pages Environment Variables (Encrypted):
 *   - GITHUB_PAT      : Fine-grained PAT scoped ONLY to Actions (Read & Write) on threat-research-rnd
 *   - ADMIN_PASSCODE  : Personal passphrase required to dispatch a teardown
 */

const REPO_OWNER = "0xHachikoma";
const REPO_NAME = "threat-research-rnd";
const WORKFLOW_FILE = "valence.yml";
const REF = "main";

function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const maxLen = Math.max(a.length, b.length);
  let diff = a.length ^ b.length;
  for (let i = 0; i < maxLen; i++) {
    diff |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  }
  return diff === 0;
}

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

export async function onRequestPost(context) {
  const { request, env } = context;

  if (!env.GITHUB_PAT || !env.ADMIN_PASSCODE) {
    return jsonResponse(
      { error: "Server missing GITHUB_PAT or ADMIN_PASSCODE env vars." },
      500
    );
  }

  let payload;
  try {
    payload = await request.json();
  } catch {
    return jsonResponse({ error: "Invalid JSON body." }, 400);
  }

  const submittedUrl = String(payload?.url || "").trim();
  const passcode = String(payload?.passcode || "").trim();

  if (!timingSafeEqual(passcode, env.ADMIN_PASSCODE)) {
    return jsonResponse({ error: "Invalid passcode." }, 401);
  }

  let parsed;
  try {
    parsed = new URL(submittedUrl);
  } catch {
    return jsonResponse({ error: "Invalid URL format." }, 400);
  }
  if (parsed.protocol !== "https:") {
    return jsonResponse({ error: "URL must start with https://." }, 400);
  }

  const dispatchUrl = `https://api.github.com/repos/${REPO_OWNER}/${REPO_NAME}/actions/workflows/${WORKFLOW_FILE}/dispatches`;
  const ghRes = await fetch(dispatchUrl, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${env.GITHUB_PAT}`,
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      "Content-Type": "application/json",
      "User-Agent": "threat-research-rnd-cf-pages",
    },
    body: JSON.stringify({
      ref: REF,
      inputs: { manual_url: parsed.toString() },
    }),
  });

  if (ghRes.status !== 204) {
    const errText = await ghRes.text();
    return jsonResponse(
      { error: `GitHub API returned ${ghRes.status}: ${errText.slice(0, 200)}` },
      502
    );
  }

  return jsonResponse({ ok: true, queued_url: parsed.toString() }, 200);
}

export async function onRequestGet() {
  return jsonResponse({ error: "Method not allowed. Use POST." }, 405);
}