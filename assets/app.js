/* sec-archive dashboard — data/ 의 JSON만 읽는 정적 페이지.
   외부 피드 문자열은 전부 esc()로 이스케이프, 링크는 http(s)만 허용. */
(() => {
  "use strict";

  const PAGE = 24;
  const NEWS_PAGE = 20;
  const PRIO = ["P1", "P2", "P3", "P4"];
  const state = {
    cves: [], news: [], projects: [], meta: {}, detail: {},
    filter: "all", q: "", shown: PAGE,
    newsQ: "", newsShown: NEWS_PAGE,
  };
  const $ = (id) => document.getElementById(id);

  const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const safeUrl = (u) => { try { const x = new URL(u); return /^https?:$/.test(x.protocol) ? x.href : null; } catch { return null; } };
  const kst = (iso, opt) => iso ? new Date(iso).toLocaleString("ko-KR", { timeZone: "Asia/Seoul", ...opt }) : "";
  const mmdd = (d) => (d || "").slice(5).replace("-", ".");
  const fmtEpss = (v) => (v == null ? "–" : (v * 100).toFixed(v >= 0.1 ? 0 : 1) + "%");
  const dailyPath = (kind, date) => { const [y, m] = date.split("-"); return `data/${kind}/${y}/${m}/${date}.json`; };

  async function getJSON(path) {
    const r = await fetch(path, { cache: "no-cache" });
    if (!r.ok) throw new Error(`${path} ${r.status}`);
    return r.json();
  }

  /* ── header ───────────────────────── */
  function renderHeader() {
    const t = state.meta.last_run;
    $("lastRun").textContent = t ? `${kst(t, { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", hour12: false })} 수집` : "수집 전";
  }

  /* ── bento ───────────────────────── */
  function renderBento() {
    const c = state.cves, n = state.news;
    const today = c.reduce((m, r) => (r.first_seen > m ? r.first_seen : m), "");
    const cnt = Object.fromEntries(PRIO.map((p) => [p, c.filter((r) => r.priority === p).length]));
    const newToday = c.filter((r) => r.first_seen === today).length;

    const board = c.filter((r) => r.priority === "P1")
      .sort((a, b) => b.last_updated.localeCompare(a.last_updated)).slice(0, 8);

    const vendors = Object.entries(c.reduce((m, r) => { if (r.vendor) m[r.vendor] = (m[r.vendor] || 0) + 1; return m; }, {}))
      .sort((a, b) => b[1] - a[1]).slice(0, 6);

    const epss = c.filter((r) => r.epss != null).sort((a, b) => b.epss - a.epss).slice(0, 3);

    const src = Object.entries(state.meta.sources || {})
      .filter(([k]) => ["nvd", "vulnrichment", "kev", "ghsa", "epss"].includes(k));
    const newsCve = n.filter((x) => (x.related_cve || []).length).length;

    $("bento").innerHTML = `
      <div class="tile tile--accent t-p1">
        <span class="tile__label">P1 · 실제 악용 확인</span>
        <span class="tile__big">${cnt.P1}</span>
      </div>
      <div class="tile t-prio">
        <span class="tile__label">Priority · 30d</span>
        <ul class="list">
          ${PRIO.map((p, i) => `<li><button data-prio="${p}"><span class="num ${i === 0 ? "num--fill" : ""}">${i + 1}</span>${p}</button><span>${cnt[p]}</span></li>`).join("")}
        </ul>
        <span class="tile__label" style="margin-top:auto">KEV ${c.filter((r) => r.kev).length}</span>
      </div>
      <div class="tile tile--dark t-board">
        <span class="tile__label">P1 Board</span>
        <ul class="board">
          ${board.length ? board.map((r) => `
            <li><span>${esc(mmdd(r.last_updated))}</span><span>→</span>
            <button class="${r.kev ? "hl" : ""}" data-cve="${esc(r.id)}">${esc(r.id)}</button></li>`).join("")
            : `<li class="board__empty">P1 없음</li>`}
        </ul>
      </div>
      <div class="tile t-today">
        <span class="tile__label">Today · ${esc(mmdd(today)) || "–"}</span>
        <span class="tile__mid">+${newToday}</span>
      </div>
      <div class="tile t-status">
        <span class="tile__label">Sources</span>
        <ul class="list list--sm">
          ${src.length ? src.map(([k, v]) => `<li><span><i class="dot ${v.ok ? "" : "dot--off"}"></i>${esc(k)}</span><span>${v.ok ? v.count : "fail"}</span></li>`).join("")
            : `<li><span>meta.json 없음</span></li>`}
        </ul>
      </div>
      <div class="tile tile--gray t-vendor">
        <span class="tile__label">Top vendors · 30d</span>
        <ul class="list list--sm">
          ${vendors.map(([v, k]) => `<li><span>${esc(v)}</span><span>${k}</span></li>`).join("") || "<li><span>–</span></li>"}
        </ul>
      </div>
      <div class="tile t-epss">
        <span class="tile__label">Top EPSS · 30일 내 악용 확률</span>
        <div style="margin-top:auto">
          ${epss.map((r) => `<div class="epss-row"><button class="mono" data-cve="${esc(r.id)}">${esc(r.id)}</button><b>${fmtEpss(r.epss)}</b></div>`).join("") || "–"}
        </div>
      </div>
      <div class="tile t-news">
        <span class="tile__label">News · CVE 연결</span>
        <span class="tile__mid">${newsCve}<span style="color:var(--muted);font-size:24px"> / ${n.length}</span></span>
      </div>`;
  }

  /* ── CVE grid ───────────────────────── */
  function filtered() {
    const q = state.q.toLowerCase();
    return state.cves.filter((r) => {
      if (state.filter === "kev" ? !r.kev : state.filter !== "all" && r.priority !== state.filter) return false;
      if (!q) return true;
      return [r.id, r.vendor, r.product, r.title].some((v) => (v || "").toLowerCase().includes(q));
    });
  }

  function renderCves() {
    const rows = filtered();
    $("cveCount").textContent = rows.length;
    $("cveGrid").innerHTML = rows.slice(0, state.shown).map((r) => `
      <button class="card" data-cve="${esc(r.id)}">
        <div class="card__top">
          <span class="tag">${esc(r.vendor || "Unknown")}</span>
          <span class="prio prio--${esc(r.priority)}">${esc(r.priority)}</span>
        </div>
        <div class="card__mid">
          <div class="card__id">${esc(r.id)}</div>
          ${r.title ? `<div class="card__title">${esc(r.title)}</div>` : ""}
          ${r.kev ? `<span class="card__kev">KEV</span>` : ""}
        </div>
        <div class="card__bar">
          <span>CVSS ${r.cvss ?? "–"} · EPSS ${fmtEpss(r.epss)}</span>
          <span>${esc(mmdd(r.first_seen))}</span>
        </div>
      </button>`).join("") || `<p class="empty">조건에 맞는 CVE가 없습니다.</p>`;
    $("cveMore").hidden = rows.length <= state.shown;
    $("cveLess").hidden = state.shown <= PAGE;
  }

  /* ── news ───────────────────────── */
  function filteredNews() {
    const q = state.newsQ.toLowerCase();
    if (!q) return state.news;
    return state.news.filter((x) =>
      [x.title, x.title_ko, x.source, ...(x.related_cve || [])].some((v) => (v || "").toLowerCase().includes(q)));
  }

  function renderNews() {
    const rows = filteredNews();
    $("newsCount").textContent = rows.length;
    $("newsMore").hidden = rows.length <= state.newsShown;
    $("newsLess").hidden = state.newsShown <= NEWS_PAGE;
    $("newsList").innerHTML = rows.slice(0, state.newsShown).map((x) => {
      const url = safeUrl(x.url);
      const title = esc(x.title_ko || x.title);
      return `<li class="row">
        <span class="row__date">${esc(kst(x.published || x.collected, { month: "2-digit", day: "2-digit" }))}</span>
        <span class="row__src">${esc(x.source)}</span>
        <span>${url ? `<a class="row__title" href="${esc(url)}" target="_blank" rel="noopener noreferrer">${title}</a>` : `<span class="row__title">${title}</span>`}
          ${x.title_ko && x.title_ko !== x.title ? `<span class="row__sum">${esc(x.title)}</span>` : ""}</span>
        <span class="row__cves">${(x.related_cve || []).map((c) => `<button data-cve="${esc(c)}">${esc(c)}</button>`).join("")}</span>
      </li>`;
    }).join("") || `<li class="empty">${state.newsQ ? "검색 결과가 없습니다." : "수집된 뉴스가 없습니다."}</li>`;
  }

  /* ── projects ───────────────────────── */
  function renderProjects() {
    const ps = state.projects;
    $("projCount").textContent = ps.length;
    $("projGrid").innerHTML = ps.map((p) => `
      <button class="pcard ${p.status === "Planned" ? "pcard--planned" : ""}" data-project="${esc(p.id)}">
        <div class="card__top">
          <span class="tag">${esc(p.category)}</span>
          <span class="status status--${esc(p.status)}">${esc(p.status)}</span>
        </div>
        <div class="pcard__mid">
          <div class="pcard__title">${esc(p.title)}</div>
          <div class="pcard__sub">${esc(p.subtitle)}</div>
        </div>
        <div class="card__bar">
          <span>${esc((p.stack || []).join(" · "))}</span>
          <span>${esc(p.period || "")}</span>
        </div>
      </button>`).join("") || `<p class="empty">등록된 프로젝트가 없습니다.</p>`;
  }

  function openProject(id) {
    const p = state.projects.find((x) => x.id === id);
    if (!p) return;
    const block = (h, body) => (body ? `<div class="d-block"><h4>${h}</h4>${body}</div>` : "");
    const list = (arr) => ((arr || []).length ? `<ul class="d-list">${arr.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>` : "");
    const para = (t) => (t ? `<p>${esc(t)}</p>` : "");
    $("drawerId").textContent = p.category || "";
    $("drawerBody").innerHTML = `
      <h3 class="d-title">${esc(p.title)}</h3>
      <p class="d-sub">${esc(p.subtitle)}</p>
      ${block("Status", `<p>${esc(p.status)}${p.period ? " · " + esc(p.period) : ""}</p>`)}
      ${block("개요", para(p.summary))}
      ${block("문제", para(p.problem))}
      ${block("역할", para(p.role))}
      ${block("접근", list(p.approach))}
      ${block("결과", list(p.results))}
      ${block("배운 점", para(p.lessons))}
      ${block("Stack", (p.stack || []).length ? `<div class="d-stack">${p.stack.map((x) => `<span>${esc(x)}</span>`).join("")}</div>` : "")}
      ${block("Links", (p.links || []).map((l) => [l, safeUrl(l.url)]).filter(([, u]) => u)
        .map(([l, u]) => `<div class="d-refs"><a href="${esc(u)}" target="_blank" rel="noopener noreferrer">${esc(l.label)} ↗</a></div>`).join(""))}`;
    $("drawer").hidden = $("scrim").hidden = false;
  }

  /* ── detail drawer ───────────────────────── */
  async function loadDetail(id) {
    const row = state.cves.find((r) => r.id === id);
    if (!row) return null;
    const path = dailyPath("cve", row.last_updated);
    if (!state.detail[path]) {
      try { state.detail[path] = Object.fromEntries((await getJSON(path)).map((r) => [r.id, r])); }
      catch { state.detail[path] = {}; }
    }
    return state.detail[path][id] || { ...row, scores: { cvss: row.cvss, epss: row.epss, kev: row.kev }, computed: { priority: row.priority } };
  }

  async function openDetail(id) {
    $("drawerId").textContent = id;
    $("drawerBody").innerHTML = `<p class="empty">Loading…</p>`;
    $("drawer").hidden = $("scrim").hidden = false;
    const r = await loadDetail(id);
    if (!r) { $("drawerBody").innerHTML = `<p class="empty">30일 목록에 없는 CVE입니다.</p>`; return; }
    const s = r.scores || {}, ssvc = s.ssvc || {}, c = r.computed || {};
    const cell = (k, v, hl) => `<div class="d-cell ${hl ? "d-cell--hl" : ""}"><small>${k}</small><b>${esc(v ?? "–")}</b></div>`;
    $("drawerBody").innerHTML = `
      <h3 class="d-title">${esc(r.title || r.id)}</h3>
      <p class="d-sub">${esc([r.vendor, r.product].filter(Boolean).join(" · "))}</p>
      <div class="d-block"><div class="d-grid">
        ${cell("Priority", c.priority, c.priority === "P1")}
        ${cell("CVSS", s.cvss)}
        ${cell("EPSS", fmtEpss(s.epss))}
        ${cell("KEV", s.kev ? "Yes" : "No", s.kev)}
        ${cell("KEV due", s.kev_due_date)}
        ${cell("Ransomware", s.kev_ransomware ? "Known" : "–")}
        ${cell("Exploitation", ssvc.exploitation, ssvc.exploitation === "active")}
        ${cell("Automatable", ssvc.automatable)}
        ${cell("Impact", ssvc.technical_impact)}
      </div></div>
      ${c.priority_reason ? `<div class="d-block"><h4>우선순위 근거</h4><p>${esc(c.priority_reason)}</p></div>` : ""}
      ${r.ai?.summary_ko ? `<div class="d-block"><h4>AI 요약 · ${esc(r.ai.model || "")}</h4><div class="d-ai">${esc(r.ai.summary_ko)}</div></div>` : ""}
      ${r.description ? `<div class="d-block"><h4>Description</h4><p>${esc(r.description)}</p></div>` : ""}
      <div class="d-block"><h4>Meta</h4><p class="mono" style="font-size:13px">
        published ${esc(r.published || "–")} · first_seen ${esc(r.first_seen)} · updated ${esc(r.last_updated)}<br>
        ${esc((r.cwe || []).join(", "))} ${r.sources ? "· src " + esc(r.sources.join(", ")) : ""}</p></div>
      ${(r.refs || []).length ? `<div class="d-block d-refs"><h4>References</h4>${r.refs.map(safeUrl).filter(Boolean)
        .map((u) => `<a href="${esc(u)}" target="_blank" rel="noopener noreferrer">${esc(u)}</a>`).join("")}</div>` : ""}`;
  }

  /* ── events (공통) ───────────────────────── */
  const PAGE_ID = document.body.dataset.page || "dashboard";
  const closeMenu = () => { $("menu").hidden = true; $("menuBtn").setAttribute("aria-expanded", "false"); };
  const openContact = () => { closeMenu(); $("contactModal").hidden = $("scrim").hidden = false; $("contactClose").focus(); };
  const closeOverlays = () => { $("drawer").hidden = $("contactModal").hidden = $("scrim").hidden = true; };

  document.addEventListener("click", (e) => {
    const proj = e.target.closest("[data-project]");
    if (proj) { openProject(proj.dataset.project); return; }
    const cve = e.target.closest("[data-cve]");
    if (cve) { openDetail(cve.dataset.cve); return; }
    const pr = e.target.closest("[data-prio]");
    if (pr) { setFilter(pr.dataset.prio); $("cve").scrollIntoView(); return; }
    const chip = e.target.closest("#prioFilter .chip");
    if (chip) { setFilter(chip.dataset.p); return; }
    if (!e.target.closest("#menu, #menuBtn")) closeMenu();
  });
  $("menuBtn").addEventListener("click", () => {
    const open = $("menu").hidden;
    $("menu").hidden = !open; $("menuBtn").setAttribute("aria-expanded", String(open));
  });
  $("menu").addEventListener("click", (e) => { if (e.target.closest("a")) closeMenu(); });
  $("contactBtn").addEventListener("click", openContact);
  $("contactClose").addEventListener("click", closeOverlays);
  $("drawerClose").addEventListener("click", closeOverlays);
  $("scrim").addEventListener("click", closeOverlays);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeOverlays(); });

  // 메일 주소는 HTML 원문에 그대로 두지 않고 조합해서 넣음 (단순 수집 봇 대응)
  const mail = ["guiyoumy", "naver.com"].join("@");
  $("mailLink").href = `mailto:${mail}`;
  $("mailLink").textContent = mail;

  /* ── events (대시보드) ───────────────────────── */
  function setFilter(p) {
    state.filter = p; state.shown = PAGE;
    document.querySelectorAll("#prioFilter .chip").forEach((b) => b.classList.toggle("is-on", b.dataset.p === p));
    renderCves();
  }

  // 메뉴 활성 표시: 헤더 바로 아래를 지나고 있는 섹션을 따라감
  const SECTIONS = ["dashboard", "cve", "news"];
  function updateActive() {
    let cur = SECTIONS[0];
    for (const id of SECTIONS) if ($(id).getBoundingClientRect().top <= 80) cur = id;
    if (window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 2) cur = SECTIONS[SECTIONS.length - 1];
    document.querySelectorAll(".menu__item[data-sec]").forEach((a) =>
      a.classList.toggle("is-active", a.dataset.sec === cur));
  }

  if (PAGE_ID === "dashboard") {
    $("cveSearch").addEventListener("input", (e) => { state.q = e.target.value.trim(); state.shown = PAGE; renderCves(); });
    $("cveMore").addEventListener("click", () => { state.shown += PAGE; renderCves(); });
    $("cveLess").addEventListener("click", () => {
      state.shown = Math.max(PAGE, state.shown - PAGE);
      renderCves();
      $("cvePager").scrollIntoView({ block: "end" }); // 접힌 만큼 위로 따라가 버튼 위치 유지
    });
    $("newsSearch").addEventListener("input", (e) => { state.newsQ = e.target.value.trim(); state.newsShown = NEWS_PAGE; renderNews(); });
    $("newsMore").addEventListener("click", () => { state.newsShown += NEWS_PAGE; renderNews(); });
    $("newsLess").addEventListener("click", () => {
      state.newsShown = Math.max(NEWS_PAGE, state.newsShown - NEWS_PAGE);
      renderNews();
      $("newsPager").scrollIntoView({ block: "end" });
    });
    let ticking = false;
    window.addEventListener("scroll", () => {
      if (ticking) return;
      ticking = true;
      requestAnimationFrame(() => { updateActive(); ticking = false; });
    }, { passive: true });
  }

  /* ── boot ───────────────────────── */
  (async () => {
    const meta = await getJSON("data/meta.json").catch(() => ({}));
    state.meta = meta;
    renderHeader();

    if (PAGE_ID === "dashboard") {
      const [cves, news] = await Promise.allSettled([getJSON("data/cve/index.json"), getJSON("data/news/index.json")]);
      state.cves = cves.value || [];
      state.news = news.value || [];
      renderBento(); renderCves(); renderNews();
      // 다른 페이지에서 ./#cve 등으로 들어온 경우: 데이터 렌더 후 높이가 바뀌므로 다시 위치 맞춤
      const target = location.hash && document.getElementById(location.hash.slice(1));
      if (target) target.scrollIntoView({ behavior: "instant" });
      updateActive();
    } else if (PAGE_ID === "projects") {
      state.projects = await getJSON("content/projects.json").catch(() => []);
      renderProjects();
    }
  })();
})();
