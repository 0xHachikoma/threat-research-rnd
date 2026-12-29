
    // Strip legacy Key Terms Glossary sections from older teardowns at render time
    function stripLegacyGlossary(container) {
      if (!container) return;
      container.querySelectorAll("h2, h3").forEach(h => {
        if (/^Key Terms Glossary$/i.test((h.textContent || "").trim())) {
          let el = h.nextElementSibling;
          while (el && !/^H[1-3]$/.test(el.tagName)) {
            const nxt = el.nextElementSibling;
            el.remove();
            el = nxt;
          }
          h.remove();
        }
      });
    }

  const REPO = "0xHachikoma/threat-research-rnd";
  const BRANCH = "main";
  const RAW_BASE = `https://raw.githubusercontent.com/${REPO}/${BRANCH}`;

  const THEMES = ["dark", "light", "sepia"];
  const SIZES = ["15px", "15.5px", "17px", "18.5px"];
  const RANKS = [
    [0, "Triage Analyst"],
    [2, "Log Whisperer"],
    [5, "Hunt Lead"],
    [10, "Packet Surgeon"],
    [20, "Threat Archaeologist"],
  ];

  let items = [];
  let library = { primitives: {}, moves: {}, cases: {} };
  let activeTag = "all";
  let currentPath = "";
  let currentTitle = "";
  let currentSourceUrl = "";
  let currentArtifacts = {};
  let sectionNodes = [];
  let defangOn = false;
  let activeRuleArtifact = { type: "", value: "" };
  let activeRuleFmt = "sigma";

  const lsGet = (k, fallback) => {
    try { const v = localStorage.getItem(k); return v === null ? fallback : JSON.parse(v); } catch { return fallback; }
  };
  const lsSet = (k, v) => { try { localStorage.setItem(k, JSON.stringify(v)); } catch {} };

  const toast = (msg) => {
    const t = document.getElementById("toast");
    t.textContent = msg;
    t.classList.add("show");
    clearTimeout(t._id);
    t._id = setTimeout(() => t.classList.remove("show"), 1450);
  };

  const escapeHtml = (s) => String(s).replace(/[&<>"']/g, c => ({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" }[c]));
  const defang = (s) => String(s).replace(/^https/i, "hxxps").replace(/^http/i, "hxxp").replace(/\./g, "[.]").replace(/:\/\//g, "[:]//");
  const getReadSet = () => new Set(lsGet("rnd_read_paths", []));
  const markRead = (path) => {
    const r = getReadSet();
    if (!r.has(path)) {
      r.add(path);
      lsSet("rnd_read_paths", [...r]);
      toast("Marked as read ✓");
    }
  };
  const getRank = (count) => {
    let rank = RANKS[0][1];
    for (const [min, label] of RANKS) if (count >= min) rank = label;
    return rank;
  };

  // Restore saved preferences
  let themeIdx = Math.max(0, THEMES.indexOf(lsGet("rnd_theme", "dark")));
  let sizeIdx = Math.min(SIZES.length - 1, Math.max(0, lsGet("rnd_size_idx", 1)));
  const applyPrefs = () => {
    document.documentElement.setAttribute("data-theme", THEMES[themeIdx]);
    document.documentElement.style.setProperty("--body-size", SIZES[sizeIdx]);
    const showNotes = lsGet("rnd_show_notes", true);
    const btn = document.getElementById("notesToggle");
    btn.classList.toggle("off", !showNotes);
    btn.querySelector("span:nth-child(2)").textContent = showNotes ? "Notes: ON" : "Notes: OFF";
  };
  applyPrefs();

  function rebuildSectionNav() {
    const articleEl = document.getElementById("articleBody");
    const rail = document.getElementById("dotRail");
    const jumpList = document.getElementById("jumpList");
    if (!articleEl || !rail || !jumpList) return;
    const hideNotes = articleEl.classList.contains("hide-notes");
    sectionNodes = [...articleEl.querySelectorAll("h2, h3")].filter(h => {
      if ((h.textContent || "").trim().length <= 1) return false;
      if (hideNotes && h.closest(".suppl-block")) return false;
      return true;
    });
    rail.innerHTML = sectionNodes.map((h, i) => `<button class="rail-dot" data-idx="${i}" type="button"><span>${escapeHtml(h.textContent.trim())}</span></button>`).join("");
    jumpList.innerHTML = sectionNodes.map((h, i) => `<button class="jump-item" data-idx="${i}" type="button">${escapeHtml(h.textContent.trim())}</button>`).join("");
    rail.querySelectorAll(".rail-dot").forEach(b => b.addEventListener("click", () => sectionNodes[b.dataset.idx]?.scrollIntoView({ behavior: "smooth" })));
    jumpList.querySelectorAll(".jump-item").forEach(b => b.addEventListener("click", () => {
      sectionNodes[b.dataset.idx]?.scrollIntoView({ behavior: "smooth" });
      document.getElementById("jumpSheet").classList.remove("open");
    }));
  }

  const toggleNotes = () => {
    const next = !lsGet("rnd_show_notes", true);
    lsSet("rnd_show_notes", next);
    const art = document.getElementById("articleBody");
    if (art) art.classList.toggle("hide-notes", !next);
    applyPrefs();
    rebuildSectionNav();
    updateProgress();
    toast(next ? "Analyst Notes: ON" : "Analyst Notes: OFF");
  };
  const cycleTheme = () => {
    themeIdx = (themeIdx + 1) % THEMES.length;
    lsSet("rnd_theme", THEMES[themeIdx]);
    applyPrefs();
    toast(`Theme: ${THEMES[themeIdx]}`);
  };
  const cycleSize = () => {
    sizeIdx = (sizeIdx + 1) % SIZES.length;
    lsSet("rnd_size_idx", sizeIdx);
    applyPrefs();
    toast(`Text size: ${SIZES[sizeIdx]}`);
  };

  // Parse README index (supports both v6 and v7 bullet formats)
  function parseReadmeIndex(md) {
    const marker = "<!-- TEARDOWN_INDEX -->";
    const idx = md.indexOf(marker);
    const section = idx !== -1 ? md.slice(idx + marker.length) : md;
    const entries = [];
    for (const line of section.split("\n")) {
      const m = line.match(/^\s*-\s*(?:\[[ xX]\]\s*)?(?:\*\*([^*]+)\*\*\s*[\u2014–\-·]\s*|\[(\d{4}-\d{2}-\d{2})\]\s+)\[([^\]]+)\]\((teardowns\/[^)]+)\)(.*)$/);
      if (!m) continue;
      const [, dateV6, dateV7, title, path, rest] = m;
      const minsMatch = rest.match(/~(\d+\s*min)/i);
      const docsMatch = rest.match(/(\d+\s*docs?)/i);
      const tags = [...rest.matchAll(/`?(#[a-z0-9-]+)`?/gi)].map(t => t[1].toLowerCase().replace(/^#/, ""));
      entries.push({
        date: (dateV6 || dateV7).trim(),
        title: title.trim(),
        path: path.trim(),
        mins: minsMatch ? minsMatch[1] : "",
        docs: docsMatch ? docsMatch[1].replace(/\b1\s+docs\b/i, "1 doc") : "",
        tags,
      });
    }
    return entries;
  }

  function renderIndex() {
    document.body.className = "view-index";
    currentPath = "";
    if (location.hash) history.pushState(null, "", location.pathname + location.search);
    closeAllDrawers();
    const app = document.getElementById("app");
    const readSet = getReadSet();
    const allTags = [...new Set(items.flatMap(i => i.tags))].slice(0, 6);
    const filtered = activeTag === "all" ? items : items.filter(i => i.tags.includes(activeTag));
    const readCount = items.filter(i => readSet.has(i.path)).length;

    app.innerHTML = `
      <div class="idx-hero">
        <h1>Valence</h1>
        <p>Verbatim primary-source threat research with toggleable tradecraft notes, live-checked prior art, counter-evidence, and primitive collisions.</p>
        <div class="rank-strip">
          <span class="rank-badge" id="rankSparkBtn" role="button" tabindex="0" title="Click for a real question from Orbitals">★ ${escapeHtml(getRank(readCount))}</span>
          <span>·</span>
          <span>${readCount}/${items.length} read</span>
          <span>·</span>
          <span>● read · ○ unread</span>
          <span>·</span>
          <a href="#orbitals" id="toOrbitals">orbitals</a>
        </div>
        <div id="sparkMount"></div>
      </div>
      ${allTags.length ? `<div class="filters">
        <button class="filter-btn ${activeTag === "all" ? "active" : ""}" data-tag="all">all</button>
        ${allTags.map(t => `<button class="filter-btn ${activeTag === t ? "active" : ""}" data-tag="${escapeHtml(t)}">${escapeHtml(t)}</button>`).join("")}
      </div>` : ""}
      <div id="listWrap">
        ${filtered.length ? filtered.map(it => `
          <div class="row" data-path="${escapeHtml(it.path)}">
            <span class="read-dot ${readSet.has(it.path) ? "done" : ""}"></span>
            <span class="row-date">${escapeHtml(it.date)}</span>
            <span class="row-title">${escapeHtml(it.title)}</span>
            <span class="row-meta">${escapeHtml([it.mins, it.docs].filter(Boolean).join(" · "))}</span>
          </div>
        `).join("") : `<div class="empty">No entries yet.</div>`}
      </div>
      <div class="idx-footer">
        <a href="https://github.com/0xHachikoma/threat-research-rnd/actions" target="_blank" rel="noopener">Runs</a>
        <a href="https://github.com/0xHachikoma/threat-research-rnd" target="_blank" rel="noopener">GitHub</a>
      </div>
    `;

    document.getElementById("toOrbitals").addEventListener("click", (e) => { e.preventDefault(); renderOrbitals("orbitals"); });
    const sparkBtn = document.getElementById("rankSparkBtn");
    const sparkMount = document.getElementById("sparkMount");
    if (sparkBtn && sparkMount) {
      const renderSpark = () => {
        const pool = sparkQuestions();
        if (!pool.length) {
          sparkMount.innerHTML = `<div class="spark-drawer"><div><div class="spark-tag">Rank Strip Spark</div><p class="spark-sub">No Orbitals questions loaded yet.</p></div><button class="filter-btn" type="button" id="sparkClose">close</button></div>`;
        } else {
          const item = pool[sparkIdx % pool.length];
          sparkMount.innerHTML = `<div class="spark-drawer">
            <div>
              <div class="spark-tag">Ask of any system · ${escapeHtml(item.id)}</div>
              <p class="spark-q">${escapeHtml(item.question)}</p>
              <p class="spark-sub">${escapeHtml(item.name)}</p>
            </div>
            <div class="spark-actions">
              <button class="filter-btn" type="button" id="sparkNext">next</button>
              <button class="filter-btn" type="button" id="sparkClose">close</button>
            </div>
          </div>`;
        }
        const closeBtn = document.getElementById("sparkClose");
        if (closeBtn) closeBtn.addEventListener("click", () => { sparkOpen = false; sparkMount.innerHTML = ""; });
        const nextBtn = document.getElementById("sparkNext");
        if (nextBtn) nextBtn.addEventListener("click", () => { sparkIdx++; renderSpark(); });
      };
      const toggleSpark = () => {
        sparkOpen = !sparkOpen;
        if (sparkOpen) { sparkIdx++; renderSpark(); }
        else { sparkMount.innerHTML = ""; }
      };
      sparkBtn.addEventListener("click", toggleSpark);
      sparkBtn.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggleSpark(); }
      });
      if (sparkOpen) renderSpark();
    }
    app.querySelectorAll(".filter-btn").forEach(b => b.addEventListener("click", () => {
      activeTag = b.dataset.tag;
      renderIndex();
    }));
    app.querySelectorAll(".row").forEach(r => r.addEventListener("click", () => openTeardown(r.dataset.path)));
    document.getElementById("progressFill").style.width = "0%";
  }

  const SYNTHETIC_TERMS = new Set(["lab_demo.py", "lab_venv", "/tmp/lab_demo.py", "/tmp/lab_venv"]);
  const isSyntheticLab = (v) => {
    const s = String(v || "").toLowerCase();
    return SYNTHETIC_TERMS.has(s) || s.startsWith("/tmp/lab_venv/");
  };

  // Extract structured artifacts from rendered article text (pure client-side)
  function extractArtifacts(text, rootEl) {
    const clean = (x) => String(x || "").trim().replace(/[.,;:]+$/, "");
    const uniq = (arr) => [...new Set(arr.map(clean).filter(Boolean))].slice(0, 25);
    const eventIds = uniq([...text.matchAll(/\bEvent\s*(?:ID)?\s*[:#]?\s*(\d{3,4})\b/gi)].map(m => `Event ID ${m[1]}`));
    const cves = uniq(text.match(/\bCVE-\d{4}-\d{4,7}\b/gi) || []);
    const processes = uniq((text.match(/(?<![A-Za-z0-9_-])\.?[A-Za-z0-9_.-]*[A-Za-z0-9_-]\.(?:exe|dll|sys|ps1|bat|cmd|vbs|sh|py|js|jsp|plist|dylib|so|json|ini|yaml|yml|toml|xml|cfg|conf)\b/gi) || []).filter(v => !isSyntheticLab(v)));
    const paths = uniq([
      ...(text.match(/[A-Za-z]:\\(?:(?:<[^>\s]+>|[^\s"'`|,;)])+\\)*(?:<[^>\s]+>|[^\s"'`|,;)])+/g) || []),
      ...(text.match(/(?:~\/|\/(?:tmp|etc|var|opt|Users|Library|home|bin|usr)\/)(?:<[^>\s]+>|[^\s"'`|,;)])+/g) || []),
    ].filter(v => !isSyntheticLab(v)));
    const hashes = uniq(text.match(/\b(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})\b/gi) || []);
    const ips = uniq(text.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || []);
    const already = new Set([...eventIds, ...cves, ...processes, ...paths, ...hashes, ...ips].map(x => x.toLowerCase()));
    const codeIds = [];
    if (rootEl) {
      rootEl.querySelectorAll("p code, li code, td code").forEach(el => {
        const v = clean(el.textContent || "");
        if (v.length >= 3 && v.length <= 48 && !/\s/.test(v) && !already.has(v.toLowerCase()) && !isSyntheticLab(v) && !/^\d+$/.test(v)) {
          codeIds.push(v);
        }
      });
    }
    return {
      "Event IDs": eventIds,
      "CVEs": cves,
      "Processes / Files": processes,
      "Paths": paths,
      "Identifiers / Keys": uniq(codeIds),
      "Hashes": hashes,
      "IPs": ips,
    };
  }

  // Orbitals: built from data/library.json
  const findingsBy = (kind, key) => Object.values(library.cases).flatMap(c =>
    c.findings
      .filter(f => kind === "primitives" ? f.primitive === key : f.moves.includes(key))
      .map(f => ({ c, f })));
  const hasArticle = (path) => items.some(it => it.path === path);
  const hostOf = (url) => { try { return new URL(url).hostname.replace(/^www\./, ""); } catch { return "source"; } };
  const shortTitle = (title) => title.replace(/\s+(?:\||·)\s+[^|·]{1,36}$/, "");
  const caseLink = (c, label) => hasArticle(c.path)
    ? `<a data-open="${escapeHtml(c.path)}">${escapeHtml(label || shortTitle(c.title))}</a>`
    : `<a href="${escapeHtml(/^https:\/\//.test(c.url) ? c.url : "#")}" target="_blank" rel="noopener noreferrer">${escapeHtml(label || shortTitle(c.title))} ↗</a>`;
  const wireOpen = (root) => root.querySelectorAll("a[data-open]").forEach(a =>
    a.addEventListener("click", () => openTeardown(a.dataset.open)));
  const usedKeys = (kind) => Object.keys(library[kind])
    .filter(k => findingsBy(kind, k).length)
    .sort((a, b) => findingsBy(kind, b).length - findingsBy(kind, a).length);
  const nameOf = (entry) => entry.nickname || entry.name;

  const shelfExpanded = new Set();
  const PASS_KEY = "valence_pass";
  const isAdmin = () => !!sessionStorage.getItem(PASS_KEY);

  let sparkOpen = false;
  let sparkIdx = 0;
  let asmLimit = 60;
  let asmTimer = null;

  const SEARCH_TERMS = {
    primitives: {
      "second-door": '"shadow API" OR "undocumented endpoint" OR "alternate code path" bypass',
      "shared-space": '"tenant isolation" OR "sandbox escape" OR "shared memory" vulnerability',
      "fail-open": '"fail-open" authentication OR authorization bypass',
      "checked-not-used": 'TOCTOU OR "time-of-check" "time-of-use" OR "double fetch" vulnerability',
      "two-readings": '"parser differential" OR "request smuggling" OR "canonicalization" bypass',
      "data-as-command": '"command injection" OR "prompt injection" OR deserialization RCE',
      "inherited-authority": '"privilege escalation" OR "overprivileged" OR "ambient authority"',
      "borrowed-hands": 'CSRF OR "clickjacking" OR "social engineering" token hijack',
      "exposed-secret": '"hardcoded secret" OR "credential leak" OR "token exposure" writeup',
      "trusted-supplier": '"supply chain" compromise OR "dependency confusion" OR "typosquatting"',
      "confused-helper": '"confused deputy" OR "delegate" OR "IAM passrole" privilege escalation',
      "blind-spot": '"detection evasion" OR "logging bypass" OR "AV bypass" OR "telemetry blind spot"',
      "built-in-autostart": 'persistence mechanism OR "autorun" OR "launchagent" OR "scheduled task"',
      "telltale-response": '"timing side-channel" OR "oracle" OR "user enumeration" vulnerability',
      "header-omission": '"missing security header" OR "HTTP header" bypass vulnerability',
      "relative-path-traversal": '"path traversal" OR "zip slip" OR "symlink" vulnerability'
    },
    moves: {
      "watch-official-client": '"traffic interception" OR "API discovery" proxy research',
      "read-shipped-code": '"source code audit" OR "variant analysis" vulnerability research',
      "replay-outside-ui": '"API fuzzing" OR "direct request" authorization bypass',
      "change-one-input": '"differential fuzzing" OR "mutation testing" vulnerability',
      "compare-two-states": '"state machine" OR "diffing" vulnerability analysis',
      "check-the-promise": '"security guarantee" OR "threat model" bypass writeup',
      "probe-the-boundary": '"trust boundary" OR "sandbox escape" testing writeup',
      "automate-across-all": '"CodeQL" OR "Semgrep" "variant analysis" vulnerability',
      "diff-shipped-vs-documented": '"patch diffing" OR "undocumented" API research',
      "build-on-prior-work": '"variant analysis" OR "N-day" bypass research',
      "take-apart-the-sample": '"malware analysis" OR "reverse engineering" technical writeup',
      "pivot-on-infrastructure": '"infrastructure tracking" OR "threat hunting" pivot writeup',
      "triage-an-anomaly": '"incident response" OR "threat hunting" anomaly investigation'
    }
  };

  function gapResearchUrl(kKind, kKey, kEntry) {
    const mapped = (SEARCH_TERMS[kKind] && SEARCH_TERMS[kKind][kKey]) || "";
    const fallback = String(kKey || (kEntry && kEntry.name) || "").replace(/-/g, " ");
    const base = mapped || `${fallback} vulnerability`;
    const query = `${base} ("root cause" OR "technical writeup" OR "security research") -site:medium.com`;
    return "https://www.google.com/search?q=" + encodeURIComponent(query);
  }

  // telltale-response (oracle/side-channel) belongs with entry/recon, not persistence
  const STAGE_BUCKETS = {
    entry: new Set(["second-door", "two-readings", "data-as-command", "borrowed-hands", "trusted-supplier", "relative-path-traversal", "header-omission", "telltale-response"]),
    escalation: new Set(["confused-helper", "inherited-authority", "fail-open", "checked-not-used", "exposed-secret", "shared-space"]),
    persistence: new Set(["built-in-autostart", "blind-spot"])
  };

  function safeHttpUrl(u) {
    const s = String(u || "").trim();
    return /^https?:\/\//i.test(s) ? s : "";
  }

  const ECO_RULES = [
    ["AWS", /\b(aws|cloudtrail|iam)\b/i],
    ["macOS", /\b(macos|apple|tcc|facetime)\b/i],
    ["GitHub", /\b(github|gheist)\b/i],
    ["Windows", /\b(windows|visual studio|ssms)\b/i],
    ["Linux", /\b(linux|kernel)\b/i],
    ["Appliance / Edge", /\b(barracuda|crushftp|edge appliance|edge appliances|firewall|vpn appliance)\b/i],
    ["Identity / Cloud", /\b(entra|global admin|azure)\b/i],
    ["Supply Chain", /\b(pyxcp|pypi|npm|supply chain)\b/i]
  ];

  function inferEcosystem(title, url) {
    const blob = String(title || "") + " " + String(url || "");
    for (const [label, re] of ECO_RULES) {
      if (re.test(blob)) return label;
    }
    return "Web / Other";
  }

  function sparkQuestions() {
    const prims = (library && library.primitives) || {};
    return Object.keys(prims)
      .filter(k => prims[k] && (isAdmin() || prims[k].status !== "proposed") && typeof prims[k].question === "string" && prims[k].question.trim())
      .map(k => ({ id: k, name: prims[k].name || k, question: prims[k].question.trim() }));
  }

  function flattenFindings() {
    const cases = (library && library.cases) || {};
    const prims = (library && library.primitives) || {};
    const out = [];
    for (const cid of Object.keys(cases)) {
      const c = cases[cid];
      if (!c || !Array.isArray(c.findings)) continue;
      const cTitle = String(c.title || cid || "Untitled case");
      const cUrl = safeHttpUrl(c.url);
      const eco = inferEcosystem(cTitle, cUrl);
      for (const f of c.findings) {
        if (!f || typeof f !== "object") continue;
        const rawList = Array.isArray(f.primitives)
          ? f.primitives.filter(Boolean)
          : (f.primitive ? [f.primitive] : []);
        // Gate unapproved proposed primitives from public visitors
        const pList = rawList.filter(pid => isAdmin() || !prims[pid] || prims[pid].status !== "proposed");
        if (rawList.length && !pList.length && !isAdmin()) continue;
        const stages = new Set();
        for (const pid of pList) {
          for (const [st, set] of Object.entries(STAGE_BUCKETS)) {
            if (set.has(pid)) stages.add(st);
          }
        }
        out.push({
          title: String(f.title || "Untitled finding"),
          caseTitle: cTitle,
          url: cUrl,
          path: c.path || "",
          eco,
          primitives: pList,
          stages: Array.from(stages),
          broken_assumption: String(f.broken_assumption || "").trim()
        });
      }
    }
    return out;
  }

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && sparkOpen) {
      sparkOpen = false;
      const sm = document.getElementById("sparkMount");
      if (sm) sm.innerHTML = "";
    }
  });

  function renderOrbitals(route) {
    const [, kindArg, key] = String(route || "orbitals").split("/");
    const isChains = kindArg === "chains";
    const isAssumptions = kindArg === "assumptions";
    const kind = kindArg === "moves" ? "moves" : "primitives";
    const hash = "#" + ["orbitals", kindArg, key].filter(Boolean).join("/");
    document.body.className = "view-index";
    currentPath = "";
    if (location.hash !== hash) history.pushState(null, "", hash);
    closeAllDrawers();
    const app = document.getElementById("app");
    const read = getReadSet();
    // readers never see undecided suggestions; a primitive you wrote shows even before any article uses it
    const keys = usedKeys(kind).filter(k => isAdmin() || library[kind][k].status !== "proposed");
    if (kind === "primitives") keys.push(...Object.keys(library.primitives)
      .filter(k => library.primitives[k].added_by === "reader" && !keys.includes(k) && !findingsBy(kind, k).length));
    const entry = library[kind][key];
    const readIn = (leaves) => leaves.filter(({ c }) => read.has(c.path)).length;
    const tabs = `<div class="filters">
      <button class="filter-btn" type="button" data-go="articles">← articles</button>
      <button class="filter-btn ${!isChains && !isAssumptions && kind === "primitives" ? "active" : ""}" type="button" data-go="orbitals/primitives">why it broke</button>
      <button class="filter-btn ${!isChains && !isAssumptions && kind === "moves" ? "active" : ""}" type="button" data-go="orbitals/moves">how it was found</button>
      <button class="filter-btn ${isChains ? "active" : ""}" type="button" data-go="orbitals/chains">pattern chains</button>
      <button class="filter-btn ${isAssumptions ? "active" : ""}" type="button" data-go="orbitals/assumptions">assumptions</button>
    </div>`;

    if (isChains) {
      const all = flattenFindings();
      const ecosystems = Array.from(new Set(all.map(f => f.eco))).sort();
      app.innerHTML = `
        <div class="idx-hero">
          <h1>Pattern Chains</h1>
          <p>Verbatim cross-case composition (random sample, zero generated claims). Every step respects your filter and links directly to its source finding.</p>
        </div>
        ${tabs}
        <div class="chain-note">Conceptual pattern composition across stages (not a claimed live exploit linking these specific vendors).</div>
        <div class="chain-toolbar">
          <select class="lab-select" id="chainEco">
            <option value="any">All ecosystems</option>
            ${ecosystems.map(ec => `<option value="${escapeHtml(ec)}">${escapeHtml(ec)}</option>`).join("")}
          </select>
          <button class="filter-btn active" type="button" id="chainShuffle">shuffle real chain</button>
        </div>
        <div id="chainMount"></div>
      `;
      const mount = document.getElementById("chainMount");
      const ecoSel = document.getElementById("chainEco");
      const pick = (stage, used, ecoPref) => {
        let pool = all.filter(f => f.stages.includes(stage));
        if (ecoPref !== "any") pool = pool.filter(f => f.eco === ecoPref);
        if (!pool.length) return null;
        const withAssump = pool.filter(f => f.broken_assumption);
        if (withAssump.length) pool = withAssump;
        const fresh = pool.filter(f => !used.has(f.caseTitle));
        const src = fresh.length ? fresh : pool;
        return src[Math.floor(Math.random() * src.length)];
      };
      const drawChain = () => {
        if (!all.length) {
          mount.innerHTML = `<div class="empty">No findings loaded yet. Run an article first.</div>`;
          return;
        }
        const ecoPref = ecoSel.value;
        const used = new Set();
        const n1 = pick("entry", used, ecoPref); if (n1) used.add(n1.caseTitle);
        const n2 = pick("escalation", used, ecoPref); if (n2) used.add(n2.caseTitle);
        const n3 = pick("persistence", used, ecoPref);
        const stages = [
          { label: "1. Entry / Boundary", node: n1 },
          { label: "2. Escalation / Access", node: n2 },
          { label: "3. Persistence / Evasion", node: n3 }
        ];
        const filled = stages.filter(s => s.node);
        const uniqueEcos = Array.from(new Set(filled.map(s => s.node.eco)));
        mount.innerHTML = `<div class="chain-grid">${stages.map((s, idx) => `
          <div class="stage-card">
            <div class="stage-top">
              <span class="stage-lbl">${escapeHtml(s.label)}</span>
              ${s.node ? `<span class="stage-eco">${escapeHtml(s.node.eco)}</span>` : ""}
            </div>
            ${s.node ? `
              <h3 class="stage-title">${escapeHtml(s.node.title)}</h3>
              <p class="stage-ba"><strong>Broken assumption:</strong> ${escapeHtml(s.node.broken_assumption || "Not recorded for this finding.")}</p>
              ${s.node.url ? `<a class="stage-link" href="${escapeHtml(s.node.url)}" target="_blank" rel="noopener noreferrer" title="${escapeHtml(s.node.caseTitle)}">${escapeHtml(s.node.caseTitle)} ↗</a>` : `<span class="stage-eco">${escapeHtml(s.node.caseTitle)}</span>`}
            ` : `<p class="stage-ba">No saved finding matches this stage${ecoPref !== "any" ? ` in ${escapeHtml(ecoPref)}` : ""}.</p>`}
          </div>
          ${idx < stages.length - 1 ? `<div class="chain-arrow">→</div>` : ""}
        `).join("")}</div>
        <div class="chain-eco-summary">${!filled.length
          ? "No findings match this filter."
          : (uniqueEcos.length === 1
            ? `Same ecosystem (${escapeHtml(uniqueEcos[0])}) across ${filled.length} matched stage${filled.length === 1 ? "" : "s"}.`
            : `Cross-ecosystem sample (${uniqueEcos.map(escapeHtml).join(" -> ")}).`)}</div>`;
      };
      ecoSel.addEventListener("change", drawChain);
      document.getElementById("chainShuffle").addEventListener("click", drawChain);
      drawChain();
    } else if (isAssumptions) {
      const all = flattenFindings().filter(f => f.broken_assumption);
      const primKeys = Object.keys((library && library.primitives) || {}).filter(k => isAdmin() || library.primitives[k].status !== "proposed").sort();
      app.innerHTML = `
        <div class="idx-hero">
          <h1>Broken Assumptions</h1>
          <p>${all.length} verbatim engineering assumptions disproved across ${Object.keys((library && library.cases) || {}).length} saved articles.</p>
        </div>
        ${tabs}
        <div class="asm-toolbar">
          <input class="lab-input" id="asmSearch" type="text" placeholder="Filter assumptions (e.g. log, parser, token, path)..." />
          <select class="lab-select" id="asmPrim">
            <option value="all">All primitives</option>
            ${primKeys.map(pk => `<option value="${escapeHtml(pk)}">${escapeHtml(pk)}</option>`).join("")}
          </select>
          <button class="filter-btn active" type="button" id="asmCopy">copy checklist</button>
        </div>
        <div id="asmMount"></div>
      `;
      const mount = document.getElementById("asmMount");
      const qEl = document.getElementById("asmSearch");
      const pEl = document.getElementById("asmPrim");
      const copyBtn = document.getElementById("asmCopy");
      let lastFiltered = [];
      const drawAsm = () => {
        const q = qEl.value.trim().toLowerCase();
        const pf = pEl.value;
        lastFiltered = all.filter(f => {
          if (pf !== "all" && !f.primitives.includes(pf)) return false;
          if (q) {
            const hay = (f.broken_assumption + " " + f.title + " " + f.caseTitle + " " + f.primitives.join(" ")).toLowerCase();
            if (!hay.includes(q)) return false;
          }
          return true;
        });
        if (!lastFiltered.length) {
          mount.innerHTML = `<div class="empty">No matching broken assumptions.</div>`;
          return;
        }
        const slice = lastFiltered.slice(0, asmLimit);
        mount.innerHTML = `<div class="asm-list">${slice.map(f => `
          <div class="asm-item">
            <div class="asm-top">
              <span class="asm-prim">${escapeHtml(f.primitives.join(", ") || "unclassified")}</span>
              <span class="asm-eco">${escapeHtml(f.eco)}</span>
            </div>
            <p class="asm-q">"${escapeHtml(f.broken_assumption)}"</p>
            <div class="asm-meta">
              <span>${escapeHtml(f.title)}</span>
              ${f.url ? `<a href="${escapeHtml(f.url)}" target="_blank" rel="noopener noreferrer">source ↗</a>` : ""}
            </div>
          </div>
        `).join("")}</div>
        <div class="asm-foot">
          <span>Showing ${slice.length} of ${lastFiltered.length}${lastFiltered.length !== all.length ? ` (${all.length} total)` : ""}</span>
          ${lastFiltered.length > slice.length ? `<button class="filter-btn" type="button" id="asmMore">show more (+60)</button>` : ""}
        </div>`;
        const moreBtn = document.getElementById("asmMore");
        if (moreBtn) moreBtn.addEventListener("click", () => { asmLimit += 60; drawAsm(); });
      };
      qEl.addEventListener("input", () => {
        clearTimeout(asmTimer);
        asmTimer = setTimeout(() => { asmLimit = 60; drawAsm(); }, 120);
      });
      pEl.addEventListener("change", () => { asmLimit = 60; drawAsm(); });
      copyBtn.addEventListener("click", () => {
        const md = lastFiltered.map(f => `- [ ] Verify assumption does not hold: "${f.broken_assumption}" (${f.primitives.join(", ") || "general"})`).join("\n");
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(md).catch(() => {});
        }
        copyBtn.textContent = `copied ${lastFiltered.length}`;
        setTimeout(() => { copyBtn.textContent = "copy checklist"; }, 1400);
      });
      drawAsm();
    } else if (entry) {
      const leaves = findingsBy(kind, key);
      app.innerHTML = `
        <div class="idx-hero">
          <h1>${escapeHtml(nameOf(entry))}</h1>
          <p>${escapeHtml(entry.nickname ? entry.name + ". " : "")}${escapeHtml(entry.idea || "")}</p>
          ${entry.question ? `<div class="tree-ask">${escapeHtml(entry.question)}</div>` : ""}
          <div style="margin-top:8px"><a class="shelf-gap-link" href="${gapResearchUrl(kind, key, entry)}" target="_blank" rel="noopener noreferrer">find more research on Google ↗</a></div>
        </div>
        ${tabs}
        ${leaves.map(({ c, f }) => `<div class="tree-item">
          <h3>${escapeHtml(f.title)}</h3>
          <div class="row-meta">${read.has(c.path) ? "read · " : ""}${escapeHtml(hostOf(c.url))} · ${caseLink(c, "open article")}</div>
          <details><summary>what broke</summary><p>${escapeHtml(f.what_happened)}</p></details>
          ${f.how_found.length ? `<details><summary>how they found it (${f.how_found.length} ${f.how_found.length === 1 ? "step" : "steps"})</summary>
            <ol>${f.how_found.map(h => `<li>${escapeHtml(h.step)}</li>`).join("")}</ol></details>` : ""}
        </div>`).join("")}`;
    } else {
      app.innerHTML = `
        <div class="idx-hero">
          <h1>Orbitals</h1>
          <p>${Object.keys(library.cases).length} articles, ${keys.length} ${kind === "moves" ? "ways of finding things" : "reasons things break"}.</p>
        </div>
        ${tabs}
        <div id="adminTools"></div>
        <div class="shelf-grid">${keys.map(k => {
          const e = library[kind][k];
          const leaves = findingsBy(kind, k);
          const done = readIn(leaves);
          const pct = leaves.length ? Math.round((done / leaves.length) * 100) : 0;
          const expId = kind + ":" + k;
          const isOpen = shelfExpanded.has(expId);
          const shown = isOpen ? leaves : leaves.slice(0, 2);
          return `<div class="shelf-card">
            <div class="shelf-top">
              <div>
                <button class="shelf-title-btn" type="button" data-go="orbitals/${kind}/${escapeHtml(k)}">${escapeHtml(nameOf(e))}</button>
                ${kind === "primitives" && e.nickname ? `<div class="full-name">${escapeHtml(e.name)}</div>` : ""}
                <div class="shelf-sub">${escapeHtml(e.idea || "")}</div>
              </div>
              <div class="shelf-badges">
                ${e.status === "proposed" && isAdmin() ? `<span class="shelf-pill accent">proposed</span>` : ""}
                <span class="shelf-pill teal">${done}/${leaves.length}</span>
              </div>
            </div>
            <div class="shelf-bar" title="${done} of ${leaves.length} read"><span style="width:${pct}%"></span></div>
            ${e.question ? `<div class="shelf-q">${escapeHtml(e.question)}</div>` : ""}
            <div class="shelf-cases">
              ${shown.map(({ c, f }) => `<div class="shelf-case">
                <span class="shelf-case-title"><span class="shelf-case-dot ${read.has(c.path) ? "done" : ""}"></span>${caseLink(c, f.title)}</span>
                <span class="shelf-case-host">${escapeHtml(hostOf(c.url))}</span>
              </div>`).join("")}
            </div>
            ${e.status === "proposed" && isAdmin() ? `<div>
              <button class="cbtn main" type="button" data-card="accept" data-key="${escapeHtml(k)}">Accept</button>
              <button class="cbtn" type="button" data-card="edit" data-key="${escapeHtml(k)}">Edit, then accept</button>
              <button class="cbtn" type="button" data-card="dismiss" data-key="${escapeHtml(k)}">Dismiss</button>
              ${leaves[0]?.f.evidence ? `<button class="cbtn" type="button" data-card="why" data-key="${escapeHtml(k)}">Show why</button>` : ""}
            </div>` : ""}
            <div class="shelf-foot">
              <div style="display:flex;align-items:center;gap:12px">
                ${leaves.length > 2
                  ? `<button class="shelf-more" type="button" data-expand="${escapeHtml(expId)}">${isOpen ? "Show less" : `+ ${leaves.length - 2} more`}</button>`
                  : ""}
                <a class="shelf-gap-link" href="${gapResearchUrl(kind, k, e)}" target="_blank" rel="noopener noreferrer" title="Search Google for technical writeups">find research ↗</a>
              </div>
              <button class="shelf-open-all" type="button" data-go="orbitals/${kind}/${escapeHtml(k)}">view details →</button>
            </div>
          </div>`;
        }).join("") || `<div class="empty">Nothing filed yet. Run an article first.</div>`}</div>`;
    }

    app.querySelectorAll("[data-go]").forEach(b => {
      const open = () => {
        if (b.dataset.go === "articles") return renderIndex();
        renderOrbitals(b.dataset.go);
        window.scrollTo({ top: 0 });
      };
      b.addEventListener("click", open);
      if (b.tagName !== "BUTTON") b.addEventListener("keydown", (e) => { if (e.key === "Enter") open(); });
    });
    app.querySelectorAll("[data-expand]").forEach(b => {
      b.addEventListener("click", () => {
        const id = b.dataset.expand;
        shelfExpanded.has(id) ? shelfExpanded.delete(id) : shelfExpanded.add(id);
        renderOrbitals(hash.slice(1));
      });
    });
    wireOpen(app);
    const tools = document.getElementById("adminTools");
    if (tools && isAdmin() && kind === "primitives") {
      tools.append(btn("New primitive", () => openForm({ mode: "submit" }), true));
      Object.entries(library.drafts || {}).forEach(([id, d]) => tools.append(draftItem(id, d)));
    }
    app.querySelectorAll("[data-card]").forEach(b => b.addEventListener("click", () => cardAction(b.dataset.card, b.dataset.key)));
  }

  // Déjà vu: collapsed 1-line summary (C) -> clickable Orbitals chips (A) -> top 2 most recent links
  function renderDejaVu(path) {
    const box = document.getElementById("dejavuPill");
    const current = Object.values((library && library.cases) || {}).find(c => c && c.path === path);
    if (!box || !current) return;
    const keys = [...new Set((current.findings || []).map(f => f && f.primitive).filter(Boolean))];
    const entries = keys.map(key => {
      const prim = library.primitives && library.primitives[key];
      if (!prim || prim.status === "proposed") return null;
      const others = [...new Map(findingsBy("primitives", key)
        .filter(x => x.c && x.c.url !== current.url).map(x => [x.c.url, x.c])).values()]
        .sort((a, b) => String(b.date || "").localeCompare(String(a.date || "")));
      return {
        key,
        short: prim.nickname || prim.name || key,
        full: prim.name || "",
        others
      };
    }).filter(Boolean);
    if (!entries.length) {
      box.classList.remove("show");
      box.innerHTML = "";
      return;
    }
    const recurring = entries.filter(e => e.others.length > 0).length;
    const fresh = entries.length - recurring;
    const summaryParts = [];
    if (recurring) summaryParts.push(`<strong>${recurring} recurring pattern${recurring === 1 ? "" : "s"}</strong> seen in other articles`);
    if (fresh) summaryParts.push(`<strong>${fresh} new orbital${fresh === 1 ? "" : "s"}</strong>`);

    box.innerHTML = `
      <button class="dv-toggle" type="button" aria-expanded="false">
        <span>${summaryParts.join(" · ")}</span>
        <span class="dv-act">show ▾</span>
      </button>
      <div class="dv-chips">
        ${entries.map(e => `<button class="dv-chip" type="button" data-key="${escapeHtml(e.key)}">
          <span>${escapeHtml(e.short)}</span>
          <span class="dv-cnt">${e.others.length ? e.others.length : "new"}</span>
        </button>`).join("")}
      </div>
      <div class="dv-drawer"></div>
    `;
    box.classList.add("show");

    const toggle = box.querySelector(".dv-toggle");
    const act = box.querySelector(".dv-act");
    const chipsWrap = box.querySelector(".dv-chips");
    const drawer = box.querySelector(".dv-drawer");
    let activeKey = null;

    toggle.addEventListener("click", () => {
      const open = chipsWrap.classList.toggle("open");
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
      act.textContent = open ? "hide ▴" : "show ▾";
      if (!open) {
        activeKey = null;
        drawer.classList.remove("open");
        box.querySelectorAll(".dv-chip").forEach(c => c.classList.remove("active"));
      }
    });

    box.querySelectorAll(".dv-chip").forEach(chip => {
      chip.addEventListener("click", () => {
        const key = chip.dataset.key;
        if (activeKey === key) {
          activeKey = null;
          drawer.classList.remove("open");
          chip.classList.remove("active");
          return;
        }
        activeKey = key;
        box.querySelectorAll(".dv-chip").forEach(c => c.classList.toggle("active", c === chip));
        const item = entries.find(e => e.key === key);
        if (!item) return;
        const top2 = item.others.slice(0, 2);
        drawer.innerHTML = `
          <p class="dv-def"><strong>${escapeHtml(item.short)}:</strong> ${escapeHtml(item.full)}</p>
          ${top2.length ? `<ul>${top2.map(c => `<li>${caseLink(c)}</li>`).join("")}</ul>` : `<p class="dv-def" style="margin:0;">First article in your library with this pattern.</p>`}
          <div class="dv-foot">
            <button type="button" data-open-orb="${escapeHtml(item.key)}">${item.others.length > 2 ? `Showing 2 most recent · open all ${item.others.length} in Orbitals →` : "Open in Orbitals →"}</button>
          </div>
        `;
        drawer.classList.add("open");
        wireOpen(drawer);
        const orbBtn = drawer.querySelector("[data-open-orb]");
        if (orbBtn) orbBtn.addEventListener("click", () => renderOrbitals("orbitals/primitives/" + orbBtn.dataset.openOrb));
      });
    });
  }

  function renderArtifactsDrawer() {
    const body = document.getElementById("artifactsBody");
    const groups = Object.entries(currentArtifacts).filter(([, arr]) => arr.length);
    const total = groups.reduce((acc, [, arr]) => acc + arr.length, 0);
    document.getElementById("artifactCount").textContent = String(total);
    if (!groups.length) {
      body.innerHTML = `<div class="empty" style="padding:28px 0;">No structured artifacts detected in this article.</div>`;
      return;
    }
    body.innerHTML = groups.map(([label, arr]) => `
      <div class="sd-group">
        <div class="sd-group-title">${escapeHtml(label)} (${arr.length})</div>
        <div class="chip-list">
          ${arr.map(v => {
            const shown = defangOn && (label === "IPs" || label === "Paths") ? defang(v) : v;
            return `<button class="artifact-chip" type="button" data-type="${escapeHtml(label)}" data-val="${escapeHtml(v)}">${escapeHtml(shown)}</button>`;
          }).join("")}
        </div>
      </div>
    `).join("");

    body.querySelectorAll(".artifact-chip").forEach(chip => chip.addEventListener("click", () => {
      openRuleModal(chip.dataset.type, chip.dataset.val);
    }));
  }

  // Hunt Rule Starter Generator
  function buildRule(type, val, fmt) {
    const safe = val.replace(/'/g, "");
    const eid = (safe.match(/\d{3,4}/) || [""])[0];
    if (fmt === "sigma") {
      if (type === "Event IDs" && eid) {
        return `title: Detect ${safe}\nstatus: experimental\nlogsource:\n  product: windows\ndetection:\n  selection:\n    EventID: ${eid}\n  condition: selection\nlevel: medium`;
      }
      return `title: Hunt ${safe}\nstatus: experimental\nlogsource:\n  product: windows\n  category: process_creation\ndetection:\n  selection:\n    - Image|endswith: '${safe}'\n    - CommandLine|contains: '${safe}'\n  condition: selection\nlevel: medium`;
    }
    if (fmt === "kql") {
      if (type === "Event IDs" && eid) return `Event\n| where EventID == ${eid}\n| project TimeGenerated, Computer, RenderedDescription`;
      return `DeviceProcessEvents\n| where FileName has "${safe}" or ProcessCommandLine has "${safe}"\n| project Timestamp, DeviceName, InitiatingProcessFileName, ProcessCommandLine`;
    }
    if (type === "Event IDs" && eid) return `index=windows EventCode=${eid} | stats count by host, Account_Name`;
    return `index=* "${safe}" | stats count min(_time) max(_time) by host, user`;
  }
  function openRuleModal(type, value) {
    activeRuleArtifact = { type, value };
    document.getElementById("ruleCode").textContent = buildRule(type, value, activeRuleFmt);
    document.getElementById("ruleModal").classList.add("open");
  }

  // Pins storage & Junior Brief export
  const getPins = () => lsGet("rnd_pins", []);
  const savePins = (pins) => { lsSet("rnd_pins", pins); renderPinsDrawer(); };
  function renderPinsDrawer() {
    const pins = getPins();
    const curPins = pins.filter(p => p.path === currentPath);
    document.getElementById("pinCount").textContent = String(curPins.length);
    const body = document.getElementById("pinsBody");
    if (!pins.length) {
      body.innerHTML = `<div class="empty" style="padding:28px 0;">Select any line in the article and tap <strong>Pin Highlight</strong>.</div>`;
      return;
    }
    body.innerHTML = pins.map((p, idx) => `
      <div class="pin-card">
        <div>${escapeHtml(p.text)}</div>
        <div class="pin-meta">
          <span>${escapeHtml(p.title.slice(0, 32))}</span>
          <button class="pin-del" data-idx="${idx}" type="button">remove</button>
        </div>
      </div>
    `).join("");
    body.querySelectorAll(".pin-del").forEach(b => b.addEventListener("click", () => {
      const next = getPins();
      next.splice(Number(b.dataset.idx), 1);
      savePins(next);
    }));
  }

  // Inline Base64 / UTF-16LE / Hex Live Decoder
  function tryDecodeSelection(raw) {
    const s = raw.trim().replace(/^["'`]+|["'`]+$/g, "");
    if (s.length < 8) return "";
    // Hex string check
    if (/^[0-9a-fA-F]{12,}$/.test(s) && s.length % 2 === 0 && !/^[0-9]+$/.test(s)) {
      try {
        const bytes = new Uint8Array(s.match(/.{2}/g).map(b => parseInt(b, 16)));
        const txt = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
        if (/^[\x20-\x7E\r\n\t]+$/.test(txt)) return `HEX → ${txt}`;
      } catch {}
    }
    // Base64 / PowerShell UTF-16LE check
    if (/^[A-Za-z0-9+/=]{8,}$/.test(s) && s.length % 4 === 0) {
      try {
        const bin = atob(s);
        const bytes = Uint8Array.from(bin, c => c.charCodeAt(0));
        // PowerShell -EncodedCommand is UTF-16LE (every other byte is 0x00 for ASCII)
        const nulls = bytes.filter((b, i) => i % 2 === 1 && b === 0).length;
        if (bytes.length >= 4 && nulls >= bytes.length / 3) {
          const u16 = new TextDecoder("utf-16le").decode(bytes);
          if (/^[\x20-\x7E\r\n\t]+$/.test(u16)) return `B64 (UTF-16LE) → ${u16}`;
        }
        const utf8 = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
        if (/^[\x20-\x7E\r\n\t]+$/.test(utf8)) return `B64 (UTF-8) → ${utf8}`;
      } catch {}
    }
    return "";
  }

  async function openTeardown(path) {
    document.body.className = "view-article";
    currentPath = path;
    const _tl = document.getElementById("timeLeft");
    const _ac = document.getElementById("artifactCount");
    if (_tl) _tl.textContent = "…";
    if (_ac) _ac.textContent = "0";
    if (location.hash !== "#" + encodeURIComponent(path)) {
      history.pushState(null, "", "#" + encodeURIComponent(path));
    }
    closeAllDrawers();
    const app = document.getElementById("app");
    app.innerHTML = `<div class="empty">Loading…</div>`;
    window.scrollTo({ top: 0 });

    try {
      const res = await fetch(`${RAW_BASE}/${path}?t=${Date.now()}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const md = await res.text();
      const html = DOMPurify.sanitize(marked.parse(md, { breaks: false, gfm: true }));
      const showNotes = lsGet("rnd_show_notes", true);

      app.innerHTML = `
        <div class="resume-pill" id="resumePill" style="display:none;">
          <span id="resumeText"></span>
          <div class="resume-pill-actions">
            <button class="hud-btn notes-pill" id="resumeGoBtn" type="button">Resume</button>
            <button class="hud-btn" id="resumeDismissBtn" type="button">Dismiss</button>
          </div>
        </div>
        <div class="dejavu-pill" id="dejavuPill"></div>
        <article class="prose ${showNotes ? "" : "hide-notes"}" id="articleBody">${html}</article>
      `;

      const articleEl = document.getElementById("articleBody");

      // Upgrade legacy markdown headers cleanly into Apple/Google editorial eyebrow + title
      const h1El = articleEl.querySelector("h1");
      if (h1El) {
        let t = (h1El.textContent || "").trim();
        t = t.replace(/^Teardown:\s*/i, "");
        const short = t.replace(/\s+(?:\||·|\u2014|–|-)\s+(?:[A-Z][\w\s.&-]{1,36})$/, "").trim();
        if (!/\s(a|an|the|with|of|and|to|for|in|on)$/i.test(short)) t = short;
        h1El.textContent = t;
      }
      // Convert legacy "* Primary Source: ... - Original Article" list into a clean eyebrow link
      articleEl.querySelectorAll(":scope > ul").forEach(ul => {
        const li = ul.querySelector("li");
        const txt = (li?.textContent || "").trim();
        if (ul.children.length === 1 && /^Primary Source:/i.test(txt)) {
          const a = li.querySelector("a[href]");
          const eyebrow = document.createElement("div");
          eyebrow.className = "article-eyebrow";
          let host = "";
          if (a) {
            try { host = new URL(a.href).hostname.replace(/^www\./, ""); } catch {}
          }
          eyebrow.innerHTML = `${host ? `<span>${escapeHtml(host)}</span> · ` : ""}${a ? `<a href="${escapeHtml(a.href)}" target="_blank" rel="noopener">Read original ↗</a>` : ""}`;
          ul.replaceWith(eyebrow);
        }
      });
      // Normalize v7 bold metadata paragraph (above or below h1) into unified minimal .article-eyebrow BELOW h1
      if (h1El) {
        articleEl.querySelectorAll(":scope > p").forEach(pEl => {
          const a = pEl.querySelector("a[href]");
          const txt = (pEl.textContent || "").trim();
          if (a && /(?:read original|original article)/i.test(a.textContent || "") && txt.length < 180) {
            let host = "";
            try { host = new URL(a.href).hostname.replace(/^www\./, ""); } catch {}
            const dateMatch = txt.match(/\b(\d{4}-\d{2}-\d{2})\b/);
            const eyebrow = document.createElement("div");
            eyebrow.className = "article-eyebrow";
            eyebrow.innerHTML = `${host ? `<span>${escapeHtml(host)}</span>` : ""}${dateMatch ? ` · <span>${dateMatch[1]}</span>` : ""} · <a href="${escapeHtml(a.href)}" target="_blank" rel="noopener">read original ↗</a>`;
            pEl.remove();
            h1El.insertAdjacentElement("afterend", eyebrow);
          }
        });
        // Also ensure any existing .article-eyebrow sits cleanly BELOW h1
        const existingEb = articleEl.querySelector(".article-eyebrow");
        if (existingEb && existingEb.compareDocumentPosition(h1El) & Node.DOCUMENT_POSITION_FOLLOWING) {
          h1El.insertAdjacentElement("afterend", existingEb);
        }
      }

      
      // Open external article links in a new tab and style numeric [[N]] citations as pills
      articleEl.querySelectorAll("a[href]").forEach(a => {
        const href = (a.getAttribute("href") || "").trim();
        const txt = (a.textContent || "").trim();
        if (/^https?:\/\//i.test(href)) {
          a.setAttribute("target", "_blank");
          a.setAttribute("rel", "noopener noreferrer");
        }
        if (/^\[\d+\]$/.test(txt) || /^\d+$/.test(txt) && a.closest("p, li")?.textContent?.includes("[" + txt + "]")) {
          a.classList.add("cite-pill");
        }
      });

      // Upgrade direct MP4/WebM/MOV video links into native inline <video controls> players
      articleEl.querySelectorAll("a[href]").forEach(a => {
        const href = a.getAttribute("href") || "";
        const txt = (a.textContent || "").trim();
        if (!/watch embedded video/i.test(txt) && !/\.(?:mp4|webm|mov)(?:\?|$)/i.test(href)) return;
        const vm = href.match(/vimeo\.com\/(\d+)/i);
        if (vm) {
          const wrap = document.createElement("div");
          wrap.className = "video-wrap";
          wrap.innerHTML = `<iframe src="https://player.vimeo.com/video/${vm[1]}" title="Demo video" loading="lazy" allowfullscreen></iframe>`;
          a.replaceWith(wrap);
          return;
        }
        if (/\.(?:mp4|webm|mov)(?:\?|$)/i.test(href)) {
          const vid = document.createElement("video");
          vid.className = "inline-video";
          vid.controls = true;
          vid.playsInline = true;
          vid.preload = "metadata";
          vid.src = href;
          a.replaceWith(vid);
        }
      });

            // Upgrade YouTube watch thumbnail links into clean inline responsive video embeds
      articleEl.querySelectorAll("a[href*='youtube.com/watch?v='], a[href*='youtu.be/']").forEach(a => {
        const m = a.href.match(/(?:v=|youtu\.be\/)([A-Za-z0-9_-]{6,15})/);
        if (m && a.querySelector("img")) {
          const wrap = document.createElement("div");
          wrap.className = "video-wrap";
          wrap.innerHTML = `<iframe src="https://www.youtube-nocookie.com/embed/${m[1]}" title="Demo video" loading="lazy" allowfullscreen></iframe>`;
          a.replaceWith(wrap);
        }
      });

            // Remove legacy "1. Full Original Article (Annotated Verbatim)" section header
      articleEl.querySelectorAll("h2").forEach(h => {
        if (/^1\.\s*Full Original Article/i.test((h.textContent || "").trim())) {
          h.remove();
        }
      });
      // Strip stray em dashes in generated metadata/callout blocks (never touches verbatim <p>/<li>/<pre>)
      articleEl.querySelectorAll("blockquote, .article-eyebrow").forEach(el => {
        const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
        let n;
        while ((n = walker.nextNode())) {
          if (n.nodeValue && n.nodeValue.includes("\u2014")) {
            n.nodeValue = n.nodeValue.replace(/\s*\u2014\s*/g, ": ");
          }
        }
      });
      const h1 = articleEl.querySelector("h1");
      currentTitle = h1 ? h1.textContent.trim() : path;
      const srcLink = [...articleEl.querySelectorAll("a")].find(a => /original article/i.test(a.textContent || ""));
      currentSourceUrl = srcLink ? srcLink.href : `https://github.com/${REPO}/blob/${BRANCH}/${path}`;

      stripLegacyGlossary(articleEl);
      // Enhance images (no-referrer + click-to-zoom lightbox)
      articleEl.querySelectorAll("img").forEach(img => {
        img.setAttribute("loading", "lazy");
        img.setAttribute("referrerpolicy", "no-referrer");
        img.addEventListener("click", () => {
          document.getElementById("lightboxImg").src = img.src;
          document.getElementById("lightboxCaption").textContent = img.alt || "Figure";
          document.getElementById("lightbox").classList.add("open");
        });
      });

      // Pure client-side syntax highlighter + language badge
      function highlightCodeBlock(codeEl) {
        const cls = codeEl.className || "";
        const m = cls.match(/language-([a-z0-9_+#-]+)/i);
let lang = m ? m[1].toLowerCase() : "";
        const raw = codeEl.textContent || "";
        if (!lang) {
          if (/^\s*[{\[][\s\S]*"[^"]+"\s*:/.test(raw)) lang = "json";
          else if (/\b(SELECT|INSERT|UPDATE|DELETE|FROM|WHERE)\b/i.test(raw)) lang = "sql";
          else if (/\b(powershell|Invoke-|Get-|Set-|\$env:)\b/i.test(raw)) lang = "powershell";
          else if (/\b(def |import |from .+ import |print\()/.test(raw)) lang = "python";
          else if (/^\s*(#!\/bin\/(?:ba)?sh|sudo |curl |chmod |export )/m.test(raw)) lang = "bash";
          else if (/"[^"]+"\s*:/.test(raw)) lang = "snippet";
        }
        const esc = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
        let html = esc(raw);
        // Protect strings & comments via single-pass regex
        const tokenRe = /(#[^\n]*|\/\/[^\n]*|--[^\n]*)|("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|(\$[A-Za-z_][A-Za-z0-9_]*)|\b(true|false|null|none|return|def|class|function|if|else|elif|for|while|import|from|select|where|and|or|in|let|const|var|try|catch|powershell|cmd|curl|sudo|chmod)\b|\b(0x[0-9a-fA-F]+|\d+(?:\.\d+)?)\b/gi;
        html = html.replace(tokenRe, (full, com, str, vari, kw, num) => {
          if (com) return `<span class="tk-com">${com}</span>`;
          if (str) return `<span class="tk-str">${str}</span>`;
          if (vari) return `<span class="tk-var">${vari}</span>`;
          if (kw) return `<span class="tk-kw">${kw}</span>`;
          if (num) return `<span class="tk-num">${num}</span>`;
          return full;
        });
        // Highlight JSON-like keys: "key":
        html = html.replace(/<span class="tk-str">("[^"\n]{1,64}")<\/span>(\s*:)/g, `<span class="tk-key">$1</span>$2`);
        codeEl.innerHTML = html;
        return lang;
      }

      // Add language pill, syntax highlighting, and Copy button to every code block
      articleEl.querySelectorAll("table").forEach(tbl => {
        if (tbl.parentElement && tbl.parentElement.classList.contains("table-wrap")) return;
        const wrap = document.createElement("div");
        wrap.className = "table-wrap";
        tbl.parentNode.insertBefore(wrap, tbl);
        wrap.appendChild(tbl);
      });
      articleEl.querySelectorAll("pre").forEach(pre => {
        const wrap = document.createElement("div");
        wrap.className = "code-wrap";
        pre.parentNode.insertBefore(wrap, pre);
        wrap.appendChild(pre);
        const codeEl = pre.querySelector("code");
        const lang = codeEl ? highlightCodeBlock(codeEl) : "";
        if (lang) {
          const badge = document.createElement("span");
          badge.className = "code-lang";
          badge.textContent = lang;
          wrap.appendChild(badge);
        }
        const btn = document.createElement("button");
        btn.className = "copy-btn";
        btn.type = "button";
        btn.textContent = "Copy";
        btn.addEventListener("click", () => {
          navigator.clipboard?.writeText(pre.innerText);
          btn.textContent = "Copied ✓";
          setTimeout(() => btn.textContent = "Copy", 1200);
          toast("Code copied");
        });
        wrap.appendChild(btn);
        const lineCount = (pre.innerText || "").split("\n").length;
        if (lineCount > 26) {
          wrap.classList.add("is-tall");
          const exp = document.createElement("button");
          exp.className = "code-expand-btn";
          exp.type = "button";
          exp.textContent = `Show all ${lineCount} lines ↓`;
          exp.addEventListener("click", () => {
            const open = wrap.classList.toggle("expanded");
            exp.textContent = open ? "Collapse code ↑" : `Show all ${lineCount} lines ↓`;
          });
          wrap.appendChild(exp);
        }
      });

      // Tag supplemental Analyst Notes & wrapper sections for clean Notes ON/OFF toggle
      articleEl.querySelectorAll("blockquote").forEach(bq => {
        const t = (bq.textContent || "").trim();
        if (/^(Analyst Notes|Reader Clarifications|Plain-English Walkthrough|Context:|Before You Read|Mental Model:|Pipeline v\d+)/i.test(t)) {
          bq.classList.add("suppl-block");
          if (/^(Analyst Notes|Reader Clarifications|Plain-English Walkthrough)/i.test(t)) {
            bq.classList.add("analyst-note");
          }
        }
      });
      articleEl.querySelectorAll("h2, h3").forEach(h => {
        const t = (h.textContent || "").trim();
        const isWrap = /^(Key Terms Glossary|Case Card|Research Dossier & Master Thread|(?:1|2)\.\s*Primitive Transfer Bridge|(?:2|3)\.\s*Safe Personal-Mac Lab|4\.\s*Blind Recall Check|(?:3|4|5)\.\s*Verified Sources)/i.test(t);
        if (!isWrap) return;
        const level = h.tagName;
        h.classList.add("suppl-block");
        let cur = h.nextElementSibling;
        while (cur) {
          if (cur.tagName === "HR" || cur.tagName === "H2" || (level === "H3" && cur.tagName === "H3")) break;
          cur.classList.add("suppl-block");
          cur = cur.nextElementSibling;
        }
      });

      // Remove empty DOM artifacts (<img src="">, empty <pre>, empty <h3>)
      articleEl.querySelectorAll("img").forEach(img => {
        const s = (img.getAttribute("src") || "").trim();
        if (!s) img.remove();
      });
      articleEl.querySelectorAll("pre").forEach(pre => {
        if (!(pre.textContent || "").trim()) pre.remove();
      });
      articleEl.querySelectorAll("h2, h3").forEach(h => {
        if (!(h.textContent || "").trim()) h.remove();
      });

      
      // Tag orphaned <hr> dividers bordering supplemental blocks so Notes: OFF leaves zero stray lines
      articleEl.querySelectorAll("hr").forEach(hr => {
        const prev = hr.previousElementSibling;
        const next = hr.nextElementSibling;
        if ((prev && prev.classList.contains("suppl-block")) || (next && next.classList.contains("suppl-block"))) {
          hr.classList.add("suppl-block");
        }
      });

      // Differentiate Reader Clarifications callouts visually (muted teal accent)
      articleEl.querySelectorAll("blockquote.analyst-note").forEach(bq => {
        const t = (bq.textContent || "").trim();
        if (/^Reader Clarifications/i.test(t)) {
          bq.classList.add("qa-note");
        }
      });

      // Wrap standalone article <img> elements in <figure> + visible <figcaption> with max-height cap
      articleEl.querySelectorAll("img").forEach(img => {
        if (img.closest("figure")) return;
        const s = (img.getAttribute("src") || "").trim();
        if (!s) return;
        const alt = (img.getAttribute("alt") || "").trim();
        const p = img.parentElement;
        if (p && p.tagName === "P" && p.childNodes.length === 1) {
          const fig = document.createElement("figure");
          fig.className = "prose-fig";
          if (p.classList.contains("suppl-block")) fig.classList.add("suppl-block");
          p.replaceWith(fig);
          fig.appendChild(img);
          if (alt && !/^figure$/i.test(alt)) {
            const cap = document.createElement("figcaption");
            cap.textContent = alt;
            fig.appendChild(cap);
          }
        }
      });

      
      // Unwrap raw markdown links accidentally rendered inside <code> and nowrap short flags only
      articleEl.querySelectorAll("code").forEach(code => {
        if (code.closest("pre")) return;
        const txt = (code.textContent || "").trim();
        const mdLink = txt.match(/^\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)$/);
        if (mdLink) {
          const a = document.createElement("a");
          a.href = mdLink[2];
          a.textContent = mdLink[1];
          a.setAttribute("target", "_blank");
          a.setAttribute("rel", "noopener noreferrer");
          code.replaceWith(a);
          return;
        }
        if (txt.length <= 28 && !txt.includes(" ")) {
          code.classList.add("code-short");
        }
      });

      // Upgrade Research Dossier & Master Thread subsections into cards with status badges + clean sources list
      articleEl.querySelectorAll("h2").forEach(h2 => {
        if (!/^Research Dossier/i.test((h2.textContent || "").trim())) return;
        let cur = h2.nextElementSibling;
        while (cur && cur.tagName !== "H2" && cur.tagName !== "HR") {
          if (cur.tagName === "H3") {
            const rawTitle = (cur.textContent || "").trim();
            const card = document.createElement("div");
            card.className = "dossier-card suppl-block";
            const head = document.createElement("div");
            head.className = "dossier-card-head";
            const badgeMatch = rawTitle.match(/^\[(Verified|Hypothesis|Collision)\]\s*(.+)$/i);
            const titleEl = document.createElement("h3");
            titleEl.textContent = badgeMatch ? badgeMatch[2] : rawTitle;
            head.appendChild(titleEl);
            if (badgeMatch) {
              const kind = badgeMatch[1].toLowerCase();
              const pill = document.createElement("span");
              pill.className = "status-pill status-" + kind;
              pill.textContent = badgeMatch[1];
              head.appendChild(pill);
            }
            cur.replaceWith(card);
            card.appendChild(head);

            const isSources = /^\[?Dossier Sources\]?$/i.test(rawTitle);
            if (/^\[Dossier Sources\]$/i.test(rawTitle)) {
              card.dataset.rawDossierSources = "1";
            }
            let inner = card.nextElementSibling;
            while (inner && inner.tagName !== "H3" && inner.tagName !== "H2" && inner.tagName !== "HR") {
              const nextEl = inner.nextElementSibling;
              card.appendChild(inner);
              inner = nextEl;
            }
            if (isSources) {
              const byHref = new Map();
              card.querySelectorAll("a[href]").forEach(a => {
                const href = (a.href || "").trim();
                if (!href || !/^https?:\/\//i.test(href)) return;
                const txt = (a.textContent || "").trim();
                const isPill = a.classList.contains("cite-pill") || /^\[\d+\]$/.test(txt);
                if (!byHref.has(href)) {
                  byHref.set(href, { href, num: isPill ? txt : "", title: isPill ? "" : txt });
                } else {
                  const rec = byHref.get(href);
                  if (isPill && !rec.num) rec.num = txt;
                  if (!isPill && (!rec.title || /^https?:\/\//i.test(rec.title))) rec.title = txt;
                }
              });
              const entries = [...byHref.values()];
              if (entries.length) {
                const ul = document.createElement("ul");
                ul.className = "dossier-sources-list";
                entries.forEach((rec, idx) => {
                  const li = document.createElement("li");
                  const num = document.createElement("span");
                  num.className = "src-num";
                  num.textContent = rec.num || ("[" + (idx + 1) + "]");
                  const link = document.createElement("a");
                  link.href = rec.href;
                  link.setAttribute("target", "_blank");
                  link.setAttribute("rel", "noopener noreferrer");
                  let dom = "";
                  let label = rec.title || rec.href;
                  try {
                    const u = new URL(rec.href);
                    dom = u.hostname.replace(/^www\./, "");
                    if (!label || /^https?:\/\//i.test(label)) {
                      const seg = u.pathname.split("/").filter(Boolean).pop() || dom;
                      label = seg.replace(/[-_]+/g, " ").replace(/\.html?$/i, "").slice(0, 80);
                    }
                  } catch {}
                  link.textContent = label;
                  li.appendChild(num);
                  li.appendChild(link);
                  if (dom) {
                    const ds = document.createElement("span");
                    ds.className = "src-dom";
                    ds.textContent = dom;
                    li.appendChild(ds);
                  }
                  ul.appendChild(li);
                });
                [...card.children].forEach(ch => { if (ch !== head) ch.remove(); });
                card.appendChild(ul);
              }
            }
            cur = card.nextElementSibling;
            continue;
          }
          cur = cur.nextElementSibling;
        }
      });

      
      // Strip leaked prompt directive phrases like "Link ... directly." from rendered text nodes
      const walker = document.createTreeWalker(articleEl, NodeFilter.SHOW_TEXT);
      let tnode;
      while ((tnode = walker.nextNode())) {
        if (tnode.nodeValue && /Link .+ directly\.?/i.test(tnode.nodeValue)) {
          tnode.nodeValue = tnode.nodeValue.replace(/\s*Link [^.\n]{3,90} directly\.?/gi, "");
        }
      }
      // Hide duplicate raw [Dossier Sources] card whenever the clean Dossier Sources card is present
      const rawDupCards = articleEl.querySelectorAll('.dossier-card[data-raw-dossier-sources="1"]');
      if (rawDupCards.length && articleEl.querySelectorAll(".dossier-sources-list").length > rawDupCards.length) {
        rawDupCards.forEach(c => c.remove());
      }
      // Sync .cite-pill numbers strictly by URL against Dossier Sources order so inline [N] === row [N]
      const hrefToNum = new Map();
      articleEl.querySelectorAll(".dossier-sources-list li").forEach((li, idx) => {
        const numStr = String(idx + 1);
        const ns = li.querySelector(".src-num");
        if (ns) ns.textContent = "[" + numStr + "]";
        const lk = li.querySelector("a[href]");
        if (lk) {
          hrefToNum.set(lk.href.replace(/\/+$/, ""), numStr);
          const raw = (lk.textContent || "").trim();
          if (raw && raw === raw.toLowerCase()) {
            lk.textContent = raw.replace(/\b\w/g, c => c.toUpperCase());
          }
        }
      });
      if (hrefToNum.size > 0) {
        articleEl.querySelectorAll("a.cite-pill[href]").forEach(a => {
          const key = a.href.replace(/\/+$/, "");
          if (hrefToNum.has(key)) {
            a.textContent = "[" + hrefToNum.get(key) + "]";
          }
        });
      }

      // Build desktop dot rail & mobile jump list (synced with Notes ON/OFF)
      rebuildSectionNav();

      // Extract Artifacts + Check Déjà Vu cross-article patterns
      currentArtifacts = extractArtifacts(articleEl.innerText || "", articleEl);
      renderArtifactsDrawer();
      renderPinsDrawer();
      renderDejaVu(path);
      renderCurate(path);

      // Apply saved Notes ON/OFF preference
      const artBodyEl = document.getElementById("articleBody");
      if (artBodyEl) artBodyEl.classList.toggle("hide-notes", !showNotes);

      // Scroll-position resume pill
      const posMap = lsGet("rnd_scroll_pos", {});
      const saved = posMap[path];
      if (saved && saved.pct >= 0.08 && saved.pct <= 0.90) {
        const pill = document.getElementById("resumePill");
        const txt = document.getElementById("resumeText");
        txt.textContent = saved.heading
          ? `Stopped at "${saved.heading}" (${Math.round(saved.pct * 100)}%)`
          : `Stopped at ${Math.round(saved.pct * 100)}%`;
        pill.style.display = "flex";
        document.getElementById("resumeGoBtn").addEventListener("click", () => {
          const maxH = Math.max(0, document.documentElement.scrollHeight - window.innerHeight);
          window.scrollTo({ top: Math.round(saved.pct * maxH), behavior: "smooth" });
          pill.style.display = "none";
        });
        document.getElementById("resumeDismissBtn").addEventListener("click", () => {
          pill.style.display = "none";
        });
      }

      updateProgress();
    } catch (err) {
      app.innerHTML = `<div class="empty">Could not load (${escapeHtml(err.message)}).</div>`;
    }
  }

  function updateProgress() {
    const fill = document.getElementById("progressFill");
    const tl = document.getElementById("timeLeft");
    if (!document.body.classList.contains("view-article")) { fill.style.width = "0%"; return; }
    const h = document.documentElement.scrollHeight - window.innerHeight;
    const pct = h > 0 ? Math.min(1, Math.max(0, window.scrollY / h)) : 0;
    fill.style.width = (pct * 100) + "%";
    const words = (document.getElementById("articleBody")?.innerText || "").split(/\s+/).length;
    const minsLeft = Math.max(0, Math.ceil(((1 - pct) * words) / 225));
    tl.textContent = minsLeft === 0 ? "Finished ✓" : `~${minsLeft} min left`;
    if (pct >= 0.85 && currentPath) markRead(currentPath);

    let activeIdx = 0;
    sectionNodes.forEach((n, i) => { if (n.getBoundingClientRect().top <= 140) activeIdx = i; });
    document.querySelectorAll(".rail-dot").forEach((d, i) => d.classList.toggle("active", i === activeIdx));
    if (currentPath && pct >= 0.05) {
      const posMap = lsGet("rnd_scroll_pos", {});
      const heading = (sectionNodes[activeIdx]?.textContent || "").trim().slice(0, 60);
      posMap[currentPath] = { pct, heading };
      lsSet("rnd_scroll_pos", posMap);
    }
  }
  window.addEventListener("scroll", updateProgress, { passive: true });

  const closeAllDrawers = () => {
    document.getElementById("artifactsDrawer").classList.remove("open");
    document.getElementById("pinsDrawer").classList.remove("open");
    document.getElementById("selBar").classList.remove("show");
  };

  // Wire HUD buttons
  document.getElementById("brandBtn").addEventListener("click", renderIndex);
  document.getElementById("notesToggle").addEventListener("click", toggleNotes);
  document.getElementById("themeBtn").addEventListener("click", cycleTheme);
  document.getElementById("sizeBtn").addEventListener("click", cycleSize);
  document.getElementById("helpBtn").addEventListener("click", () => document.getElementById("helpModal").classList.add("open"));
  document.getElementById("artifactsBtn").addEventListener("click", () => {
    document.getElementById("pinsDrawer").classList.remove("open");
    document.getElementById("artifactsDrawer").classList.toggle("open");
  });
  document.getElementById("closeArtifacts").addEventListener("click", () => document.getElementById("artifactsDrawer").classList.remove("open"));
  document.getElementById("pinsBtn").addEventListener("click", () => {
    document.getElementById("artifactsDrawer").classList.remove("open");
    document.getElementById("pinsDrawer").classList.toggle("open");
  });
  document.getElementById("closePins").addEventListener("click", () => document.getElementById("pinsDrawer").classList.remove("open"));
  document.getElementById("defangToggle").addEventListener("click", (e) => {
    defangOn = !defangOn;
    e.currentTarget.textContent = defangOn ? "Defang: ON" : "Defang: OFF";
    renderArtifactsDrawer();
  });
  document.getElementById("copyAllArtifacts").addEventListener("click", () => {
    const out = Object.entries(currentArtifacts).filter(([, a]) => a.length)
      .map(([k, a]) => `## ${k}\n` + a.map(v => `- ${defangOn && (k === "IPs" || k === "Paths") ? defang(v) : v}`).join("\n")).join("\n\n");
    navigator.clipboard?.writeText(out || "No artifacts");
    toast("All artifacts copied");
  });
  document.getElementById("exportBriefBtn").addEventListener("click", () => {
    const curPins = getPins().filter(p => p.path === currentPath);
    const brief = [
      `### ${currentTitle}`,
      currentSourceUrl ? `Source: ${currentSourceUrl}` : "",
      curPins.length ? "\n**Key Highlights:**\n" + curPins.map(p => `> ${p.text}`).join("\n\n") : "",
      "\n**Top Artifacts:**\n" + Object.entries(currentArtifacts).filter(([, a]) => a.length).map(([k, a]) => `- **${k}:** ${a.slice(0, 6).join(", ")}`).join("\n"),
    ].filter(Boolean).join("\n");
    navigator.clipboard?.writeText(brief);
    toast("Junior brief copied ✓");
  });
  document.getElementById("clearPinsBtn").addEventListener("click", () => {
    savePins(getPins().filter(p => p.path !== currentPath));
    toast("Cleared article pins");
  });

  // Rule modal tabs & copy
  document.querySelectorAll("[data-fmt]").forEach(btn => btn.addEventListener("click", () => {
    activeRuleFmt = btn.dataset.fmt;
    document.querySelectorAll("[data-fmt]").forEach(b => b.classList.toggle("notes-pill", b === btn));
    document.getElementById("ruleCode").textContent = buildRule(activeRuleArtifact.type, activeRuleArtifact.value, activeRuleFmt);
  }));
  document.getElementById("copyRuleBtn").addEventListener("click", () => {
    navigator.clipboard?.writeText(document.getElementById("ruleCode").textContent);
    toast(`${activeRuleFmt.toUpperCase()} rule copied ✓`);
  });
  document.getElementById("copyArtifactRaw").addEventListener("click", () => {
    const val = defangOn ? defang(activeRuleArtifact.value) : activeRuleArtifact.value;
    navigator.clipboard?.writeText(val);
    toast("Artifact copied");
  });

  // Text selection floating bar (Pin + Defang + Live Decoder)
  document.addEventListener("mouseup", () => {
    if (!document.body.classList.contains("view-article")) return;
    const sel = window.getSelection();
    const txt = (sel?.toString() || "").trim();
    const bar = document.getElementById("selBar");
    if (txt.length < 4 || !sel.rangeCount) { bar.classList.remove("show"); return; }
    const rect = sel.getRangeAt(0).getBoundingClientRect();
    const dec = tryDecodeSelection(txt);
    const decEl = document.getElementById("selDecoded");
    decEl.style.display = dec ? "block" : "none";
    decEl.textContent = dec;
    bar.style.top = Math.max(58, rect.top - 52) + "px";
    bar.style.left = Math.min(window.innerWidth - 260, Math.max(12, rect.left)) + "px";
    bar.classList.add("show");
    bar.dataset.txt = txt;
  });
  document.getElementById("pinSelectionBtn").addEventListener("click", () => {
    const txt = document.getElementById("selBar").dataset.txt || "";
    if (!txt) return;
    const next = getPins();
    next.unshift({ path: currentPath, title: currentTitle, text: txt });
    savePins(next);
    document.getElementById("selBar").classList.remove("show");
    toast("Pinned to Evidence Drawer ✓");
  });
  document.getElementById("defangSelectionBtn").addEventListener("click", () => {
    const txt = document.getElementById("selBar").dataset.txt || "";
    navigator.clipboard?.writeText(defang(txt));
    document.getElementById("selBar").classList.remove("show");
    toast("Copied defanged ✓");
  });

  // Modals close & mobile jump
  document.getElementById("mobileJumpBtn").addEventListener("click", () => document.getElementById("jumpSheet").classList.add("open"));
  ["closeLightbox","closeRule","closeHelp","closeJump"].forEach(id => {
    document.getElementById(id).addEventListener("click", (e) => e.currentTarget.closest(".overlay").classList.remove("open"));
  });
  document.querySelectorAll(".overlay").forEach(ov => ov.addEventListener("click", (e) => {
    if (e.target === ov) ov.classList.remove("open");
  }));

  // Submit Drawer (preserves existing Cloudflare Pages /api/submit contract)
  // Submit drawer is opened from the unified Admin menu popup
  document.getElementById("submitForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const url = document.getElementById("urlInput").value.trim();
    const passcode = document.getElementById("passInput").value;
    const status = document.getElementById("submitStatus");
    status.textContent = "Dispatching…";
    try {
      const res = await fetch("/api/submit", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url, passcode }),
      });
      const data = await res.json().catch(() => ({}));
      status.textContent = res.ok ? `Triggered ✓ (${data.message || "check Runs"})` : `Error: ${data.error || res.status}`;
      if (res.ok) document.getElementById("urlInput").value = "";
    } catch (err) {
      status.textContent = `Network error: ${err.message}`;
    }
  });

  // Keyboard shortcuts
  const cmdModal = document.getElementById("cmdModal");
  const cmdInput = document.getElementById("cmdInput");
  const cmdResults = document.getElementById("cmdResults");
  const searchBodyCache = new Map();
  let searchIndexStarted = false;
  let searchIndexDone = 0;
  function warmSearchIndex() {
    if (searchIndexStarted || !items.length) return;
    searchIndexStarted = true;
    items.forEach(async (it) => {
      if (searchBodyCache.has(it.path)) { searchIndexDone++; return; }
      try {
        const res = await fetch(`${RAW_BASE}/${it.path}`);
        if (res.ok) {
          const raw = await res.text();
          const clean = raw.replace(/```[a-zA-Z0-9_-]*/g, " ").replace(/[#>*_`[\]()]/g, " ").replace(/\s+/g, " ").trim();
          searchBodyCache.set(it.path, { raw: clean, lower: clean.toLowerCase() });
        } else {
          searchBodyCache.set(it.path, { raw: "", lower: "" });
        }
      } catch {
        searchBodyCache.set(it.path, { raw: "", lower: "" });
      } finally {
        searchIndexDone++;
        if (cmdModal.classList.contains("open")) renderCmdResults(cmdInput.value);
      }
    });
  }
  function getSnippet(entry, term) {
    if (!entry || !entry.lower || !term) return "";
    const i = entry.lower.indexOf(term);
    if (i === -1) return "";
    const start = Math.max(0, i - 36);
    const end = Math.min(entry.raw.length, i + term.length + 64);
    return (start > 0 ? "..." : "") + entry.raw.slice(start, end).trim() + (end < entry.raw.length ? "..." : "");
  }
  function renderCmdResults(q) {
    const term = (q || "").trim().toLowerCase();
    const out = [];
    for (const it of items) {
      const metaHay = `${it.title} ${it.date} ${(it.tags || []).join(" ")} ${it.path}`.toLowerCase();
      const bodyEntry = searchBodyCache.get(it.path);
      const bodyHit = term && bodyEntry && bodyEntry.lower.includes(term);
      if (!term || metaHay.includes(term) || bodyHit) {
        out.push({
          title: it.title,
          snippet: bodyHit && !metaHay.includes(term) ? getSnippet(bodyEntry, term) : "",
          meta: [it.date, it.mins].filter(Boolean).join(" · "),
          path: it.path
        });
      }
    }
    if (term) {
      for (const pin of getPins()) {
        if (`${pin.text || ""} ${pin.note || ""}`.toLowerCase().includes(term)) {
          out.push({ title: "Pin: " + String(pin.text || "").slice(0, 72), snippet: "", meta: "Saved pin", path: pin.path });
        }
      }
    }
    const statusHtml = (searchIndexStarted && searchIndexDone < items.length)
      ? `<div class="cmd-status">Indexing article text (${searchIndexDone}/${items.length})...</div>`
      : "";
    cmdResults.innerHTML = statusHtml + (out.length
      ? out.slice(0, 20).map(r => `<div class="cmd-row" data-p="${escapeHtml(r.path)}"><div class="cmd-title-col"><span>${escapeHtml(r.title)}</span>${r.snippet ? `<span class="cmd-snippet">${escapeHtml(r.snippet)}</span>` : ""}</div><span class="cmd-meta">${escapeHtml(r.meta)}</span></div>`).join("")
      : `<div class="cmd-row" style="color:var(--muted);">No matches</div>`);
    cmdResults.querySelectorAll(".cmd-row[data-p]").forEach(el => el.addEventListener("click", () => {
      cmdModal.classList.remove("open");
      if (el.dataset.p) openTeardown(el.dataset.p);
    }));
  }
  function openCmdSearch() {
    cmdModal.classList.add("open");
    cmdInput.value = "";
    warmSearchIndex();
    renderCmdResults("");
    setTimeout(() => cmdInput.focus(), 20);
  }
  document.getElementById("cmdSearchBtn").addEventListener("click", openCmdSearch);
  cmdInput.addEventListener("input", () => renderCmdResults(cmdInput.value));
  cmdModal.addEventListener("click", (e) => { if (e.target === cmdModal) cmdModal.classList.remove("open"); });

  document.addEventListener("keydown", (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      openCmdSearch();
      return;
    }
    if (e.key === "/" && !/input|textarea/i.test((document.activeElement || {}).tagName || "")) {
      e.preventDefault();
      openCmdSearch();
      return;
    }
    if (e.key === "Escape" && cmdModal.classList.contains("open")) {
      cmdModal.classList.remove("open");
      return;
    }
    if (["INPUT","TEXTAREA"].includes(e.target.tagName)) return;
    const k = e.key.toLowerCase();
    if (k === "escape") {
      const anyModal = document.querySelector(".overlay.open");
      if (anyModal) { anyModal.classList.remove("open"); return; }
      if (document.querySelector(".side-drawer.open")) { closeAllDrawers(); return; }
      if (document.body.classList.contains("view-article")) renderIndex();
    } else if (k === "n" && document.body.classList.contains("view-article")) {
      toggleNotes();
    } else if (k === "e" && document.body.classList.contains("view-article")) {
      document.getElementById("pinsDrawer").classList.remove("open");
      document.getElementById("artifactsDrawer").classList.toggle("open");
    } else if (k === "p" && document.body.classList.contains("view-article")) {
      document.getElementById("artifactsDrawer").classList.remove("open");
      document.getElementById("pinsDrawer").classList.toggle("open");
    } else if (k === "t") {
      cycleTheme();
    } else if (k === "s") {
      cycleSize();
    } else if (k === "?") {
      document.getElementById("helpModal").classList.toggle("open");
    } else if ((k === "j" || k === "k") && sectionNodes.length) {
      const curIdx = sectionNodes.findIndex(n => n.getBoundingClientRect().top > 40);
      const next = k === "j"
        ? Math.min(sectionNodes.length - 1, curIdx === -1 ? sectionNodes.length - 1 : curIdx)
        : Math.max(0, (curIdx === -1 ? sectionNodes.length : curIdx) - 2);
      sectionNodes[next]?.scrollIntoView({ behavior: "smooth" });
    }
  });

  // ---- Your call: decisions queue, the form, evidence highlight ----
  const queued = [];
  const caseByPath = (path) => Object.entries(library.cases).find(([, c]) => c.path === path);
  const el = (tag, props = {}, kids = []) => {
    const n = Object.assign(document.createElement(tag), props);
    kids.forEach(k => k && n.append(k));
    return n;
  };
  const btn = (text, onclick, main) => el("button", { type: "button", className: "cbtn" + (main ? " main" : ""), textContent: text, onclick });
  const plain = (s) => String(s || "").toLowerCase().replace(/[\u2018\u2019]/g, "'").replace(/[^a-z0-9']+/g, "");
  let pendingQuote = "";

  function highlight(quote) {
    const art = document.getElementById("articleBody");
    if (!art || !quote) return;
    art.querySelectorAll(".evidence-hit").forEach(n => n.classList.remove("evidence-hit"));
    const needle = plain(quote).slice(0, 70);
    const blocks = [...art.querySelectorAll("p, li, pre, td, h2, h3")].filter(n => !n.closest(".curate"));
    let hit = blocks.find(n => plain(n.textContent).includes(needle));
    if (!hit) hit = blocks.find(n => plain(n.textContent).length > 30 && plain(quote).includes(plain(n.textContent)));
    if (!hit) return toast("That sentence was not found on this page");
    hit.classList.add("evidence-hit");
    hit.scrollIntoView({ behavior: "smooth", block: "center" });
  }

  function queue(action, label) {
    queued.push({ action, label });
    drawQueue();
  }

  function drawQueue() {
    let bar = document.getElementById("queueBar");
    if (!bar) { bar = el("div", { id: "queueBar" }); document.body.append(bar); }
    bar.style.display = queued.length ? "flex" : "none";
    bar.replaceChildren(
      el("span", { textContent: queued.map(q => q.label).join("  |  ") }),
      btn(`Apply ${queued.length}`, () => sendQueue(sessionStorage.getItem(PASS_KEY)), true),
      btn("Clear", () => { queued.length = 0; drawQueue(); }));
  }

  async function sendQueue(passcode) {
    const bar = document.getElementById("queueBar");
    bar.querySelectorAll("button").forEach(b => b.disabled = true);
    try {
      const res = await fetch("/api/curate", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ passcode, actions: queued.map(q => q.action) }) });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || res.status);
      queued.length = 0;
      drawQueue();
      if (data.results) {
        toast(data.results.join("; "));
        await reloadLibrary();
      } else {
        toast("Sent to GitHub. This page updates once it is saved, usually in a few minutes.");
        waitForSave(JSON.stringify(library.cases) + JSON.stringify(library.primitives) + JSON.stringify(library.drafts || {}));
      }
    } catch (err) {
      toast(`Not saved: ${err.message}`);
      drawQueue();
    }
  }

  async function reloadLibrary() {
    const lib = await (await fetch(`${RAW_BASE}/data/library.json?t=${Date.now()}`)).json();
    library = { ...library, ...lib };
    if (currentPath) { renderDejaVuReset(); renderCurate(currentPath); }
    else if (location.hash.startsWith("#orbitals")) renderOrbitals(location.hash.slice(1));
    return JSON.stringify(library.cases) + JSON.stringify(library.primitives) + JSON.stringify(library.drafts || {});
  }

  // on the live site a GitHub run saves the change, so look again until it shows up
  async function waitForSave(before, tries = 45) {
    if (!tries) return toast("No change yet. Check Runs on GitHub.");
    await new Promise(done => setTimeout(done, 8000));
    const lib = await fetch(`${RAW_BASE}/data/library.json?t=${Date.now()}`).then(r => r.json()).catch(() => null);
    const now = lib && JSON.stringify(lib.cases) + JSON.stringify(lib.primitives) + JSON.stringify(lib.drafts || {});
    if (!now || now === before) return waitForSave(before, tries - 1);
    await reloadLibrary();
    toast("Saved.");
  }

  function renderDejaVuReset() {
    const box = document.getElementById("dejavuPill");
    if (!box) return;
    box.innerHTML = "";
    box.classList.remove("show");
    renderDejaVu(currentPath);
  }

  const RULES = { nickname: [3, 40], name: [10, 140], idea: [10, 240], question: [10, 160] };
  function fieldErrors(v) {
    const out = Object.entries(RULES).filter(([k, [lo, hi]]) => v[k].length < lo || v[k].length > hi)
      .map(([k, [lo, hi]]) => `${k}: ${lo} to ${hi} characters`);
    const words = v.nickname.split(/\s+/).filter(Boolean).length;
    if (words < 2 || words > 4) out.push("short name: 2 to 4 words");
    if (!v.question.endsWith("?")) out.push("question: must end with ?");
    if (Object.values(v).some(x => /CVE-\d{4}-\d+/i.test(x))) out.push("no CVE numbers");
    return out;
  }

  // mode "accept": edit a suggestion. mode "submit": your own, or add to an existing one.
  function openForm({ mode, values = {}, key = "", url = "", finding = "", quote = "", seen = null }) {
    let gemini = null;
    if (mode === "accept") {
      const line = (label, text) => el("p", {}, [el("strong", { textContent: label + ": " }), text || "not given"]);
      gemini = el("div", { className: "gem-note" }, [
        line("Gemini's short name", values.nickname), line("Gemini's wording", values.name),
        line("Its explanation", values.idea), line("Its question", values.question),
        seen ? line("Because of", seen.title) : null,
        seen ? line("What happened", seen.what_happened) : null,
        seen ? line("Belief that failed", seen.broken_assumption) : null,
        seen?.evidence ? line("Passage", seen.evidence) : null]);
      // fill the blanks from what it did say, so there is something to edit
      const words = String(values.name || "").split(/\s+/).length;
      values = { ...values, nickname: values.nickname || (words >= 2 && words <= 4 ? values.name : ""),
        idea: values.idea || String(seen?.broken_assumption || "").slice(0, 240) };
    }
    let modal = document.getElementById("curateModal");
    if (!modal) { modal = el("div", { id: "curateModal" }); document.body.append(modal); }
    const inputs = {};
    const field = (k, label, tag = "input") => {
      inputs[k] = el(tag, { value: values[k] || "" });
      return [el("label", { textContent: label }), inputs[k]];
    };
    const into = el("select", {}, [el("option", { value: "", textContent: "Write a new one" }),
      ...Object.entries(library.primitives).filter(([, p]) => p.status !== "proposed")
        .map(([k, p]) => el("option", { value: k, textContent: `Add to: ${p.nickname || p.name}` }))]);
    const quoteBox = el("textarea", { rows: 3, value: quote });
    const newFields = el("div", {}, [...field("nickname", "Short name (2 to 4 words)"), ...field("name", "The mistake, one sentence"),
      ...field("idea", "Explain it, one sentence"), ...field("question", "Question to ask of any system")]);
    const errors = el("div", { id: "curateErrors" });
    const current = () => Object.fromEntries(Object.entries(inputs).map(([k, n]) => [k, n.value.trim().replace(/\s+/g, " ")]));
    const save = btn(mode === "accept" ? "Queue: accept" : "Queue: submit", () => {
      const fields = current();
      if (mode === "accept") queue({ do: "accept", primitive: key, fields }, `accept ${fields.nickname}`);
      else queue({ do: "submit", url, finding, into: into.value, quote: quoteBox.value, fields }, `submit ${into.value || fields.nickname}`);
      modal.style.display = "none";
    }, true);
    const validate = () => {
      const problems = into.value ? [] : fieldErrors(current());
      if (url && !finding && quoteBox.value.trim().length < 20) problems.push("passage: select or paste the sentence that shows it");
      newFields.style.display = into.value ? "none" : "block";
      errors.textContent = problems.join(" · ");
      save.disabled = problems.length > 0;
    };
    const box = el("div", { className: "box" }, [
      el("h4", { textContent: mode === "accept" ? "Edit, then accept" : (finding ? `Your primitive for: ${finding}` : url ? "Add what was missed" : "New primitive") }),
      url ? el("label", { textContent: "Where does it go?" }) : null,
      url ? into : null,
      url ? el("label", { textContent: "Passage from the article" }) : null,
      url ? quoteBox : null,
      gemini, newFields, errors, save, btn("Cancel", () => modal.style.display = "none")]);
    box.oninput = validate;
    box.onchange = validate;
    modal.replaceChildren(box);
    modal.style.display = "block";
    validate();
  }

  function cardAction(what, key) {
    const prim = library.primitives[key];
    const leaves = findingsBy("primitives", key);
    if (what === "accept") return queue({ do: "accept", primitive: key }, `accept ${prim.nickname || prim.name}`);
    if (what === "edit") return openForm({ mode: "accept", key, values: prim, seen: leaves[0]?.f });
    if (what === "dismiss") return leaves.forEach(({ c, f }) => queue({ do: "dismiss", url: c.url, finding: f.title }, `dismiss ${prim.nickname || prim.name}`));
    const { c, f } = leaves[0];
    pendingQuote = f.evidence;
    openTeardown(c.path);
  }

  function draftItem(id, d) {
    const text = (v) => `${v.nickname} | ${v.name} | ${v.idea} | ${v.question}`;
    return el("div", { className: "curate-item" }, [
      el("p", {}, [el("strong", { textContent: "Waiting for your approval" })]),
      el("p", { textContent: "Yours: " + text(d.mine) }),
      el("p", { textContent: d.suggested ? "Gemini's tidy-up: " + text(d.suggested) : "Gemini tidy-up not available for this one." }),
      d.note ? el("p", { textContent: "Note: " + d.note }) : null,
      d.suggested ? btn("Use tidy-up", () => queue({ do: "approve", draft: id, use: "suggested" }, "approve tidy-up"), true) : null,
      btn("Keep mine", () => queue({ do: "approve", draft: id, use: "mine" }, "approve mine")),
      btn("Discard", () => queue({ do: "discard", draft: id }, "discard draft")),
      d.quote && d.url && currentPath ? btn("Show passage", () => highlight(d.quote)) : null]);
  }

  function renderCurate(path) {
    const art = document.getElementById("articleBody");
    const found = caseByPath(path);
    if (!art || !found) return;
    art.querySelector(".curate")?.remove();
    if (!isAdmin()) return;
    const [url, c] = found;
    const panel = el("div", { className: "curate suppl-block" }, [el("h4", { textContent: "Your call" })]);
    c.findings.forEach(f => {
      const prim = library.primitives[f.primitive];
      const suggested = prim?.status === "proposed";
      const label = prim ? (prim.nickname ? `${prim.nickname}. ${prim.name}` : prim.name) : "Unfiled";
      panel.append(el("div", { className: "curate-item" }, [
        el("p", {}, [el("strong", { textContent: f.title })]),
        el("p", { textContent: (suggested ? "Suggested, waiting for you: " : "Filed under: ") + label }),
        suggested ? btn("Accept", () => queue({ do: "accept", primitive: f.primitive }, `accept ${label}`), true) : null,
        suggested ? btn("Edit, then accept", () => openForm({ mode: "accept", key: f.primitive, values: prim, seen: f })) : null,
        prim ? btn("Dismiss", () => queue({ do: "dismiss", url, finding: f.title }, `dismiss on: ${f.title}`)) : null,
        btn("My own wording", () => openForm({ mode: "submit", url, finding: f.title, quote: f.evidence || "" })),
        f.evidence ? btn("Show why", () => highlight(f.evidence)) : null]));
    });
    Object.entries(library.drafts || {}).filter(([, d]) => d.url === url).forEach(([id, d]) => panel.append(draftItem(id, d)));
    panel.append(btn("Add what was missed", () => openForm({ mode: "submit", url })),
      el("p", { textContent: "Tip: select any passage in the article to file it." }));
    art.append(panel);
    if (pendingQuote) { const q = pendingQuote; pendingQuote = ""; setTimeout(() => highlight(q), 400); }
  }

  // select a passage (Notes on) to file it yourself
  document.addEventListener("mouseup", () => setTimeout(() => {
    let b = document.getElementById("selBtn");
    if (!b) { b = btn("File this passage", null, true); b.id = "selBtn"; document.body.append(b); }
    const sel = window.getSelection();
    const art = document.getElementById("articleBody");
    const text = String(sel || "").trim().replace(/\s+/g, " ");
    const inside = isAdmin() && art && sel.rangeCount && art.contains(sel.anchorNode) && !art.classList.contains("hide-notes")
      && !sel.anchorNode.parentElement.closest(".curate");
    if (!inside || text.length < 20) { b.style.display = "none"; return; }
    const r = sel.getRangeAt(0).getBoundingClientRect();
    const found = caseByPath(currentPath);
    if (!found) return;
    b.style.display = "block";
    b.style.top = `${window.scrollY + r.bottom + 6}px`;
    b.style.left = `${window.scrollX + r.left}px`;
    b.onclick = () => { b.style.display = "none"; openForm({ mode: "submit", url: found[0], quote: text.slice(0, 600) }); };
  }, 0));

  const redraw = () => currentPath ? renderCurate(currentPath) : location.hash.startsWith("#orbitals") && renderOrbitals(location.hash.slice(1));
  const KEY_SVG = `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="8" cy="15" r="4"/><path d="M10.85 12.15L19 4M18 5l2 2M15 8l2 2"/></svg>`;

  const showAdmin = () => {
    const b = document.getElementById("adminBtn");
    if (!b) return;
    b.classList.toggle("is-admin", isAdmin());
    b.title = isAdmin() ? "Admin menu" : "Admin";
    b.setAttribute("aria-label", b.title);
  };

  function getAdminOverlay() {
    let ov = document.getElementById("adminOverlay");
    if (!ov) {
      ov = document.createElement("div");
      ov.id = "adminOverlay";
      ov.addEventListener("click", (e) => { if (e.target === ov) ov.classList.remove("open"); });
      document.body.append(ov);
    }
    return ov;
  }

  function openAdminMenu() {
    const ov = getAdminOverlay();
    ov.innerHTML = `<div class="admin-card">
      <div class="ac-head">
        <div class="ac-title">${KEY_SVG}<span>Admin mode</span></div>
        <button class="ac-close" id="acCloseBtn" type="button">✕</button>
      </div>
      <button class="ac-row" id="acSubmitBtn" type="button">Submit article</button>
      <button class="ac-row" id="acNewPrimBtn" type="button">New primitive</button>
      <button class="ac-row" id="acOrbitalsBtn" type="button">Open Orbitals</button>
      <button class="ac-row logout" id="acLogoutBtn" type="button">Log out</button>
    </div>`;
    ov.classList.add("open");
    document.getElementById("acCloseBtn").addEventListener("click", () => ov.classList.remove("open"));
    document.getElementById("acSubmitBtn").addEventListener("click", () => {
      ov.classList.remove("open");
      const dr = document.getElementById("drawer");
      dr.classList.add("open");
      const passEl = document.getElementById("passInput");
      if (passEl && sessionStorage.getItem(PASS_KEY)) passEl.value = sessionStorage.getItem(PASS_KEY);
      document.getElementById("urlInput")?.focus();
      window.scrollTo({ top: 0, behavior: "smooth" });
    });
    document.getElementById("acNewPrimBtn").addEventListener("click", () => {
      ov.classList.remove("open");
      openForm({ mode: "submit" });
    });
    document.getElementById("acOrbitalsBtn").addEventListener("click", () => {
      ov.classList.remove("open");
      renderOrbitals("orbitals/primitives");
    });
    document.getElementById("acLogoutBtn").addEventListener("click", () => {
      ov.classList.remove("open");
      sessionStorage.removeItem(PASS_KEY);
      queued.length = 0;
      drawQueue();
      document.getElementById("drawer").classList.remove("open");
      showAdmin();
      redraw();
    });
  }

  function openLogin() {
    if (isAdmin()) return openAdminMenu();
    const ov = getAdminOverlay();
    ov.innerHTML = `<div class="admin-card">
      <div class="ac-head">
        <div class="ac-title">${KEY_SVG}<span>Admin</span></div>
        <button class="ac-close" id="acCloseBtn" type="button">✕</button>
      </div>
      <div class="ac-sub">Enter passcode to submit articles or edit Orbitals.</div>
      <input class="ac-input" id="acPass" type="password" placeholder="Passcode" autocomplete="current-password" />
      <div class="ac-err" id="acErr"></div>
      <div class="ac-actions">
        <button class="ac-btn" id="acCancelBtn" type="button">Cancel</button>
        <button class="ac-btn primary" id="acUnlockBtn" type="button">Unlock</button>
      </div>
    </div>`;
    ov.classList.add("open");
    const input = document.getElementById("acPass");
    const err = document.getElementById("acErr");
    const close = () => ov.classList.remove("open");
    const login = async () => {
      err.textContent = "";
      const res = await fetch("/api/curate", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ passcode: input.value, actions: [] }) }).catch(() => null);
      if (!res?.ok) { err.textContent = "Passcode not accepted."; return; }
      sessionStorage.setItem(PASS_KEY, input.value);
      showAdmin();
      redraw();
      openAdminMenu();
    };
    document.getElementById("acCloseBtn").addEventListener("click", close);
    document.getElementById("acCancelBtn").addEventListener("click", close);
    document.getElementById("acUnlockBtn").addEventListener("click", login);
    input.addEventListener("keydown", (e) => {
      if (e.key === "Enter") login();
      if (e.key === "Escape") close();
    });
    input.focus();
  }

  document.getElementById("adminBtn").addEventListener("click", () => {
    isAdmin() ? openAdminMenu() : openLogin();
  });

  async function init() {
    try {
      const res = await fetch(`${RAW_BASE}/README.md?t=${Date.now()}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const readme = await res.text();
      items = parseReadmeIndex(readme);
      try {
        const lib = await fetch(`${RAW_BASE}/data/library.json?t=${Date.now()}`);
        if (lib.ok) library = { ...library, ...(await lib.json()) };
      } catch {}
      showAdmin();
      const routeFromHash = () => {
        const h = decodeURIComponent((location.hash || "").replace(/^#/, ""));
        if (h === "admin") {
          history.replaceState(null, "", location.pathname + location.search);
          renderIndex();
          return openLogin();
        }
        if (h === "orbitals" || h.startsWith("orbitals/")) {
          renderOrbitals(h);
        } else if (h && items.some(it => it.path === h)) {
          if (h !== currentPath) openTeardown(h);
        } else {
          renderIndex();
        }
      };
      window.addEventListener("hashchange", routeFromHash);
      window.addEventListener("popstate", routeFromHash);
      routeFromHash();
    } catch (err) {
      document.getElementById("app").innerHTML = `<div class="empty">Failed to load index (${escapeHtml(err.message)}).</div>`;
    }
  }
  init();


// Mobile overflow menu wiring (keeps all core features reachable without header clutter)
(function initMobileMenu() {
  const btn = document.getElementById("mobileMenuBtn");
  const menu = document.getElementById("mobileMenu");
  if (!btn || !menu) return;

  function syncMenuMeta() {
    const ac = document.getElementById("artifactCount");
    const pc = document.getElementById("pinCount");
    const mmA = document.getElementById("mmArtifactCount");
    const mmP = document.getElementById("mmPinCount");
    const mmT = document.getElementById("mmThemeLabel");
    if (ac && mmA) mmA.textContent = ac.textContent || "0";
    if (pc && mmP) mmP.textContent = pc.textContent || "0";
    if (mmT) mmT.textContent = document.documentElement.getAttribute("data-theme") || "dark";
  }

  btn.addEventListener("click", (e) => {
    e.stopPropagation();
    syncMenuMeta();
    const isOpen = menu.classList.toggle("open");
    btn.setAttribute("aria-expanded", String(isOpen));
  });

  menu.addEventListener("click", (e) => {
    const target = e.target.closest("button[data-action]");
    if (!target) return;
    const act = target.dataset.action;
    menu.classList.remove("open");
    btn.setAttribute("aria-expanded", "false");
    const map = {
      search: "cmdSearchBtn",
      artifacts: "artifactsBtn",
      pins: "pinsBtn",
      theme: "themeBtn",
      size: "sizeBtn",
      admin: "adminBtn",
      help: "helpBtn",
    };
    const orig = document.getElementById(map[act]);
    if (orig) orig.click();
  });

  document.addEventListener("click", (e) => {
    if (!menu.contains(e.target) && e.target !== btn) {
      menu.classList.remove("open");
      btn.setAttribute("aria-expanded", "false");
    }
  });
})();
