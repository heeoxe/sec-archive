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
    daily: { index: [], i: 0, files: {}, more: false },
    arch: { dates: [], stats: {}, pub: {}, kev: {}, range: 28, scope: "hi", table: false, recs: {}, cards: [], shown: PAGE, files: {} },
  };
  const $ = (id) => document.getElementById(id);

  const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const safeUrl = (u) => { try { const x = new URL(u); return /^https?:$/.test(x.protocol) ? x.href : null; } catch { return null; } };
  const kst = (iso, opt) => iso ? new Date(iso).toLocaleString("ko-KR", { timeZone: "Asia/Seoul", ...opt }) : "";
  const mmdd = (d) => (d || "").slice(5).replace("-", ".");
  const fmtEpss = (v) => (v == null ? "–" : (v * 100).toFixed(v >= 0.1 ? 0 : 1) + "%");
  const dailyPath = (kind, date) => { const [y, m] = date.split("-"); return `data/${kind}/${y}/${m}/${date}.json`; };
  const PRANK = { P1: 0, P2: 1, P3: 2, P4: 3 };
  const idNum = (id) => { const [, y, n] = id.split("-"); return +y * 1e7 + +n; }; // CVE-2026-145693 > CVE-2026-64849 (문자열 비교 방지)
  // CVE 목록 정렬: 우선순위 → 처음 수집일 최신 → CVE 번호 큰 순
  const byPrioDateId = (a, b) => PRANK[a.priority] - PRANK[b.priority]
    || String(b.first_seen).localeCompare(String(a.first_seen)) || idNum(b.id) - idNum(a.id);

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
    const c = state.cves;
    const today = c.reduce((m, r) => (r.first_seen > m ? r.first_seen : m), "");
    const cnt = Object.fromEntries(PRIO.map((p) => [p, c.filter((r) => r.priority === p).length]));
    // Today: 이번 수집에서 가장 많이 들어온 공개일(UTC)을 기준일로 잡고, 그날 공개된 CVE 수를 셈
    //        (아침 7시 KST 수집 = UTC 전날 공개분. 수집이 늦어져도 공개일 기준이라 숫자가 흔들리지 않음)
    const firstToday = c.filter((r) => r.first_seen === today);
    const pubCnt = firstToday.reduce((m, r) => { if (r.published) m[r.published] = (m[r.published] || 0) + 1; return m; }, {});
    const pubDay = Object.entries(pubCnt).sort((a, b) => b[1] - a[1] || b[0].localeCompare(a[0]))[0]?.[0] || "";
    const pubRows = c.filter((r) => r.published === pubDay);
    const oldFirst = firstToday.filter((r) => !r.published || r.published < addDays(pubDay, -1)).length;

    const board = c.filter((r) => r.priority === "P1")
      .sort((a, b) => b.last_updated.localeCompare(a.last_updated)).slice(0, 8);

    const countVendors = (rows) => Object.entries(rows.reduce((m, r) => { const v = r.vendor || "Unknown"; m[v] = (m[v] || 0) + 1; return m; }, {}))
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
    const vendors = countVendors(c.filter((r) => r.vendor)).slice(0, 5);
    // 오늘 신규 CVE의 벤더 전체. 벤더 정보가 없는 CVE는 Unknown으로 묶어 맨 아래에 둠
    const todayVendors = countVendors(pubRows)
      .sort((x, y) => (x[0] === "Unknown") - (y[0] === "Unknown"));
    const todayVendorCount = todayVendors.filter(([v]) => v !== "Unknown").length;

    const epss = c.filter((r) => r.epss != null).sort((a, b) => b.epss - a.epss).slice(0, 3);

    const src = Object.entries(state.meta.sources || {})
      .filter(([k]) => ["nvd", "vulnrichment", "cvelist", "kev", "ghsa", "epss"].includes(k));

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
        <span class="tile__label">Today · ${esc(mmdd(pubDay)) || "–"} 공개 (UTC)</span>
        <span class="tile__mid">+${pubRows.length.toLocaleString()}</span>
        <span class="tile__note">${esc(mmdd(today))} 수집 ${firstToday.length.toLocaleString()}건 중 예전 공개 CVE ${oldFirst.toLocaleString()}건 별도</span>
      </div>
      <div class="tile t-status">
        <span class="tile__label">Sources</span>
        <ul class="list list--sm">
          ${src.length ? src.map(([k, v]) => `<li${v.truncated ? ` title="수집 상한에 걸려 일부가 빠졌을 수 있음"` : ""}><span><i class="dot ${!v.ok ? "dot--off" : v.truncated ? "dot--warn" : ""}"></i>${esc(k)}</span><span>${v.ok ? v.count + (v.truncated ? "+" : "") : "fail"}</span></li>`).join("")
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
        <span class="tile__label">Top EPSS · 악용 예측 확률</span>
        <div style="margin-top:auto">
          ${epss.map((r) => `<div class="epss-row"><button class="mono" data-cve="${esc(r.id)}">${esc(r.id)}</button><b>${fmtEpss(r.epss)}</b></div>`).join("") || "–"}
        </div>
      </div>
      <div class="tile t-tvendor">
        <span class="tile__label">Today vendors · ${esc(mmdd(pubDay))} 공개 · ${todayVendorCount}</span>
        <ul class="list list--sm list--scroll">
          ${todayVendors.map(([v, k]) => `<li><span>${esc(v)}</span><span>${k}</span></li>`).join("") || "<li><span>–</span></li>"}
        </ul>
      </div>`;
  }

  /* ── daily brief ───────────────────────── */
  // data/daily/index.json(최신순) + data/daily/<date>.json. 날짜는 공개일(UTC)
  async function showDaily(i) {
    const D = state.daily, d = D.index[i];
    if (!d) { $("dailyBody").innerHTML = `<p class="empty--box">아직 생성된 일일 브리프가 없습니다. 다음 수집 후 만들어집니다.</p>`; return; }
    if (D.i !== i) D.more = D.lateOpen = false;  // 날짜를 바꾸면 접힌 상태로
    D.i = i;
    $("dailyDate").textContent = mmdd(d.date);
    $("dailyPrev").disabled = i >= D.index.length - 1;
    $("dailyNext").disabled = i <= 0;
    const b = D.files[d.date] ||= await getJSON(`data/daily/${d.date}.json`).catch(() => null);
    if (D.i !== i) return;
    if (!b) { $("dailyBody").innerHTML = `<p class="empty">브리프를 불러오지 못했습니다.</p>`; return; }
    renderDaily(b);
  }

  function renderDaily(b) {
    const c = b.counts || {}, ai = b.ai;
    const why = Object.fromEntries([...(ai?.notes || []), ...(ai?.picks || [])].filter((x) => x.why).map((x) => [x.id, x.why]));
    const picked = (ai?.picks || []).map((x) => x.id);
    // 예전 브리프는 from:"new"(예전 CVE 신규 수집)가 upgrades에 섞여 있음 → late로 분리
    const lateRows = [...(b.late || []), ...(b.upgrades || []).filter((r) => r.from === "new")];
    const pool = new Map([...(b.must || []), ...(b.upgrades || []).filter((r) => r.from !== "new"), ...(b.p2 || [])].map((r) => [r.id, r]));
    const order = [...(b.must || []), ...(b.upgrades || []), ...(b.p2 || [])].map((r) => r.id);
    // 정렬: 우선순위(P1 → P2)가 먼저, 같은 우선순위 안에서는 AI가 고른 것 → 원래 순서
    const rank = (r) => PRANK[r.priority] * 2 + (picked.includes(r.id) ? 0 : 1);
    const all = [...new Set(order)].filter((id) => pool.has(id)).map((id) => pool.get(id))
      .map((r, i) => [r, i]).sort((x, y) => rank(x[0]) - rank(y[0]) || x[1] - y[1]).map(([r]) => r);
    const rows = state.daily.more ? all : all.slice(0, 10);
    const tile = (k, v, acc) => `<div class="atile ${acc ? "atile--accent" : ""}"><small>${k}</small><b>${(v ?? 0).toLocaleString()}</b></div>`;
    const cveLi = (r) => {
      const sub = why[r.id] ? `<b>${esc(why[r.id])}</b>` : esc(r.title || "");
      const old = r.from === "new" || r.late ? (r.published ? `${r.published} 공개` : "") : r.from ? `${r.from} → ${r.priority}` : "";
      const meta = [r.vendor, r.product, old, r.kev && "KEV"].filter(Boolean).join(" · ");
      return `<li><span class="prio prio--${esc(r.priority)}">${esc(r.priority)}</span>
        <span><button class="mono" data-cve="${esc(r.id)}">${esc(r.id)}</button><small>${esc(meta)}</small>${sub ? `<span class="dlist__why">${sub}</span>` : ""}</span></li>`;
    };
    const newsLi = (n) => {
      const u = safeUrl(n.url), t = esc(n.title_ko || n.title);
      return `<li><span>${u ? `<a href="${esc(u)}" target="_blank" rel="noopener noreferrer">${t}</a>` : t}
        <small>${esc(n.source || "")}</small>
        ${n.summary_ko ? `<small>${esc(n.summary_ko)}</small>` : ""}
        ${(n.related_cve || []).length ? `<small>${n.related_cve.map((x) => `<button class="mono" data-cve="${esc(x)}">${esc(x)}</button>`).join(" ")}</small>` : ""}</span></li>`;
    };
    $("dailyBody").innerHTML = `
      <p class="daily__range" title="KST ${esc(mmdd(b.date))} 09:00 ~ ${esc(mmdd(addDays(b.date, 1)))} 09:00">${esc(b.date)} (UTC)</p>
      ${ai?.headline ? `<blockquote class="daily__ai"><small>AI 총평</small><h3>${esc(ai.headline)}</h3>${ai.summary_ko ? `<p>${esc(ai.summary_ko)}</p>` : ""}</blockquote>` : ""}
      <div class="atiles">${tile(`${mmdd(b.date)} 공개 (UTC)`, c.n)}${tile("P1", c.imp_P1 ?? c.P1, true)}${tile("P2", c.imp_P2 ?? c.P2)}${tile("KEV 등재", c.kev)}${tile("예전 CVE 격상", c.up)}</div>
      <div class="daily__cols">
        <div><h3 class="sub">주요 CVE <span>· ${all.length}</span></h3>
          <ul class="dlist">${rows.map(cveLi).join("") || `<li><span></span><span class="d-muted">P1·P2 해당 없음</span></li>`}</ul>
          ${all.length > 10 ? `<div class="pager"><button class="more" data-dmore>${state.daily.more ? "접기" : `더 보기 (+${all.length - 10})`}</button></div>` : ""}
          ${lateRows.length ? `<h3 class="sub daily__late">예전 CVE 신규 수집 <span>· ${(c.late ?? lateRows.length).toLocaleString()} · 공개는 예전이지만 이번에 처음 수집된 P1·P2 (CISA 재분석 등)</span></h3>
            ${state.daily.lateOpen ? `<ul class="dlist">${lateRows.map((r) => cveLi({ ...r, late: true })).join("")}</ul>` : ""}
            <div class="pager"><button class="more" data-dlate>${state.daily.lateOpen ? "접기" : "펼치기"}</button></div>` : ""}</div>
        <div>${ai?.news_trend?.length ? `<h3 class="sub">뉴스 동향 <span>· 기사 ${(b.news_total ?? 0).toLocaleString()}건 기준</span></h3>${Array.isArray(ai.news_trend)
            ? `<ul class="daily__trend">${ai.news_trend.map((t) => { const [h, ...r] = t.split(":"); return `<li>${r.length ? `<b>${esc(h)}</b>:${esc(r.join(":"))}` : esc(t)}</li>`; }).join("")}</ul>`
            : `<p class="daily__trend">${esc(ai.news_trend)}</p>`}` : ""}
          <h3 class="sub">CVE 관련 주요 뉴스 <span>· ${(b.news || []).length}</span></h3>
          <ul class="dlist dlist--news">${(b.news || []).map(newsLi).join("") || `<li><span class="d-muted">이 날 CVE 관련 주요 뉴스가 없습니다.</span></li>`}</ul></div>
      </div>`;
  }

  /* ── CVE grid ───────────────────────── */
  const cardHTML = (r) => `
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
      </button>`;
  // 일별 파일의 전체 레코드 → 카드용 요약 형태
  const toRow = (r) => ({
    id: r.id, title: r.title, vendor: r.vendor, product: r.product,
    cvss: (r.scores || {}).cvss, epss: (r.scores || {}).epss, kev: !!(r.scores || {}).kev,
    priority: (r.computed || {}).priority || "P4", first_seen: r.first_seen, last_updated: r.last_updated,
  });

  function filtered() {
    const q = state.q.toLowerCase();
    return state.cves.filter((r) => {
      if (state.filter === "kev" ? !r.kev : state.filter !== "all" && r.priority !== state.filter) return false;
      if (!q) return true;
      return [r.id, r.vendor, r.product, r.title].some((v) => (v || "").toLowerCase().includes(q));
    }).sort(byPrioDateId);
  }

  function renderCves() {
    const rows = filtered();
    $("cveCount").textContent = rows.length;
    $("cveGrid").innerHTML = rows.slice(0, state.shown).map(cardHTML).join("") || `<p class="empty">조건에 맞는 CVE가 없습니다.</p>`;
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

  function newsRowHTML(x) {
    const url = safeUrl(x.url);
    const title = esc(x.title_ko || x.title);
    return `<li class="row">
        <span class="row__date">${esc(kst(x.published || x.collected, { month: "2-digit", day: "2-digit" }))}</span>
        <span class="row__src">${esc(x.source)}</span>
        <span>${url ? `<a class="row__title" href="${esc(url)}" target="_blank" rel="noopener noreferrer">${title}</a>` : `<span class="row__title">${title}</span>`}
          ${x.title_ko && x.title_ko !== x.title ? `<span class="row__sum">${esc(x.title)}</span>` : ""}</span>
        <span class="row__cves">${(x.related_cve || []).map((c) => `<button data-cve="${esc(c)}">${esc(c)}</button>`).join("")}</span>
      </li>`;
  }

  function renderNews() {
    const rows = filteredNews();
    $("newsCount").textContent = rows.length;
    $("newsMore").hidden = rows.length <= state.newsShown;
    $("newsLess").hidden = state.newsShown <= NEWS_PAGE;
    $("newsList").innerHTML = rows.slice(0, state.newsShown).map(newsRowHTML).join("") || `<li class="empty">${state.newsQ ? "검색 결과가 없습니다." : "수집된 뉴스가 없습니다."}</li>`;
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

  /* ── notes ───────────────────────── */
  // content/notes/index.json: [{ id, title, date, status, tags }]
  let notesP = null;
  const getNotes = () => (notesP ||= getJSON("content/notes/index.json").catch(() => []));
  const NOTE_ID = /^CVE-\d{4}-\d{4,}$/;

  // 최소 마크다운 렌더러: 먼저 전부 이스케이프한 뒤 제한된 문법만 태그로 바꿈 (raw HTML 미지원)
  function inlineMd(t) {
    const codes = [];
    t = esc(t).replace(/`([^`]+)`/g, (_, c) => `\u0000${codes.push(c) - 1}\u0000`);
    t = t.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
      .replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (m, label, url) => {
        const u = safeUrl(url.replace(/&amp;/g, "&"));
        return u ? `<a href="${esc(u)}" target="_blank" rel="noopener noreferrer">${label}</a>` : label;
      });
    return t.replace(/\u0000(\d+)\u0000/g, (_, i) => `<code>${codes[i]}</code>`);
  }
  function renderMd(src) {
    const lines = src.replace(/<!--[\s\S]*?-->/g, "").replace(/\r/g, "").split("\n");
    const out = [];
    let i = 0;
    const cells = (l) => l.trim().replace(/^\||\|$/g, "").split("|").map((c) => c.trim());
    while (i < lines.length) {
      const l = lines[i];
      if (!l.trim()) { i++; continue; }
      if (l.startsWith("```")) {
        const buf = []; i++;
        while (i < lines.length && !lines[i].startsWith("```")) buf.push(lines[i++]);
        i++; out.push(`<pre><code>${esc(buf.join("\n"))}</code></pre>`); continue;
      }
      const h = l.match(/^(#{2,4})\s+(.*)/);
      if (h) { out.push(`<h${h[1].length}>${inlineMd(h[2])}</h${h[1].length}>`); i++; continue; }
      if (/^-{3,}\s*$/.test(l)) { out.push("<hr>"); i++; continue; }
      if (l.startsWith(">")) {
        const buf = [];
        while (i < lines.length && lines[i].startsWith(">")) buf.push(lines[i++].replace(/^>\s?/, ""));
        out.push(`<blockquote>${inlineMd(buf.join(" "))}</blockquote>`); continue;
      }
      if (l.trim().startsWith("|") && /^\s*\|?[\s:|-]+\|?\s*$/.test(lines[i + 1] || "")) {
        const head = cells(l); i += 2; const body = [];
        while (i < lines.length && lines[i].trim().startsWith("|")) body.push(cells(lines[i++]));
        out.push(`<div class="note__table"><table><thead><tr>${head.map((c) => `<th>${inlineMd(c)}</th>`).join("")}</tr></thead><tbody>`
          + body.map((r) => `<tr>${r.map((c) => `<td>${inlineMd(c)}</td>`).join("")}</tr>`).join("") + "</tbody></table></div>");
        continue;
      }
      const li = l.match(/^\s*([-*]|\d+\.)\s+/);
      if (li) {
        const tag = /\d/.test(li[1]) ? "ol" : "ul", buf = [];
        while (i < lines.length && /^\s*([-*]|\d+\.)\s+/.test(lines[i])) buf.push(lines[i++].replace(/^\s*([-*]|\d+\.)\s+/, ""));
        out.push(`<${tag}>${buf.map((x) => `<li>${inlineMd(x)}</li>`).join("")}</${tag}>`); continue;
      }
      const buf = [];
      while (i < lines.length && lines[i].trim() && !/^(#{2,4}\s|```|>|\s*([-*]|\d+\.)\s|\s*\|)/.test(lines[i])) buf.push(lines[i++]);
      if (!buf.length) buf.push(lines[i++]);
      out.push(`<p>${inlineMd(buf.join(" "))}</p>`);
    }
    return out.join("\n");
  }

  // 노트 목록은 항상 표시하고, 노트 본문은 가운데 팝업으로 연다. ?id= 로 들어오면 팝업을 바로 연다.
  async function renderNotesPage() {
    const notes = (await getNotes()).filter((n) => NOTE_ID.test(n.id || ""))
      .sort((a, b) => String(b.date).localeCompare(String(a.date)));
    const idx = await getJSON("data/cve/index.json").catch(() => []);
    state.cves = idx;
    state.notes = notes;
    $("noteCount").textContent = notes.length;
    $("noteRows").innerHTML = notes.map((n) => {
      const r = idx.find((x) => x.id === n.id);
      return `<li class="row note-row ${n.status === "Draft" ? "is-draft" : ""}">
        <span class="row__date">${esc(n.date || "")}</span>
        <span class="row__src mono">${esc(n.id)}</span>
        <a class="row__title" href="notes.html?id=${encodeURIComponent(n.id)}" data-note="${esc(n.id)}">${esc(n.title || n.id)}${n.status === "Draft" ? " <small>Draft</small>" : ""}</a>
        <span class="row__cves">${r ? `<span class="prio prio--${esc(r.priority)}">${esc(r.priority)}</span>` : ""}${(n.tags || []).map((t) => `<span class="tag">${esc(t)}</span>`).join("")}</span>
      </li>`;
    }).join("") || `<li class="empty">아직 작성된 노트가 없습니다.</li>`;
    const id = (new URLSearchParams(location.search).get("id") || "").toUpperCase();
    if (id) openNote(id, false);
  }

  async function openNote(id, push = true) {
    const n = (state.notes || []).find((x) => x.id === id);
    const r = state.cves.find((x) => x.id === id);
    if (push) history.pushState(null, "", `notes.html?id=${encodeURIComponent(id)}`);
    $("noteModalId").textContent = id;
    $("noteModal").hidden = $("scrim").hidden = false;
    $("noteModalBody").scrollTop = 0;
    if (!NOTE_ID.test(id) || !n) { $("noteModalBody").innerHTML = `<p class="empty">노트가 없습니다.</p>`; return; }
    document.title = `${id} · Notes · sec-archive`;
    const cell = (k, v, hl) => `<div class="d-cell ${hl ? "d-cell--hl" : ""}"><small>${k}</small><b>${esc(v ?? "–")}</b></div>`;
    $("noteModalBody").innerHTML = `
      <h3 class="d-title">${esc(n.title || id)}</h3>
      <p class="d-sub">작성 ${esc(n.date || "–")}${n.status === "Draft" ? " · Draft" : ""}${(n.tags || []).length ? " · " + n.tags.map(esc).join(" · ") : ""}</p>
      ${r ? `<div class="d-grid note__live">${cell("현재 우선순위", r.priority, r.priority === "P1")}${cell("CVSS", r.cvss)}${cell("EPSS (최신)", fmtEpss(r.epss))}${cell("KEV", r.kev ? "Yes" : "No", r.kev)}</div>` : ""}
      <p class="note__links">${r ? `<button type="button" data-cve="${esc(id)}">CVE 상세 →</button>` : ""}<a href="archive.html?cve=${encodeURIComponent(id)}#history">수집 이력 →</a></p>
      <article class="note"><p class="empty">Loading…</p></article>`;
    try {
      const res = await fetch(`content/notes/${id}.md`, { cache: "no-cache" });
      if (!res.ok) throw new Error(res.status);
      const html = renderMd(await res.text());
      if ($("noteModalId").textContent === id) $("noteModalBody").querySelector(".note").innerHTML = html;
    } catch { $("noteModalBody").querySelector(".note").innerHTML = `<p class="empty">노트 본문을 불러오지 못했습니다.</p>`; }
  }

  function closeNote() {
    if (!$("noteModal") || $("noteModal").hidden) return;
    $("noteModal").hidden = true;
    document.title = "Notes · sec-archive";
    if (location.search) history.replaceState(null, "", "notes.html");
  }

  // CVE 상세 드로어 하단에 노트 링크 (노트가 있을 때만)
  async function attachNoteLink(id) {
    const n = (await getNotes()).find((x) => x.id === id);
    const slot = $("noteSlot");
    if (n && slot) slot.innerHTML = `<div class="d-block"><h4>분석 노트</h4><a class="d-note" href="notes.html?id=${encodeURIComponent(id)}">${esc(n.title || id)} →</a></div>`;
  }

  /* ── detail drawer ───────────────────────── */
  async function loadDetail(id) {
    if (state.arch.recs[id]) return state.arch.recs[id];
    const row = state.cves.find((r) => r.id === id);
    if (!row) return null;
    const path = dailyPath("cve", row.last_updated);
    if (!state.detail[path]) {
      try { state.detail[path] = Object.fromEntries((await getJSON(path)).map((r) => [r.id, r])); }
      catch { state.detail[path] = {}; }
    }
    const rec = state.detail[path][id];
    if (!rec) return { ...row, scores: { cvss: row.cvss, epss: row.epss, kev: row.kev }, computed: { priority: row.priority } };
    // EPSS는 주간 갱신으로 index 쪽이 더 최신일 수 있음
    return row.epss != null ? { ...rec, scores: { ...rec.scores, epss: row.epss } } : rec;
  }

  async function openDetail(id) {
    $("drawerId").textContent = id;
    $("drawerBody").innerHTML = `<p class="empty">Loading…</p>`;
    $("drawer").hidden = $("scrim").hidden = false;
    const r = await loadDetail(id);
    if (!r) { $("drawerBody").innerHTML = `<p class="empty">30일 목록에 없는 CVE입니다. <a href="archive.html?cve=${encodeURIComponent(id)}#history" style="text-decoration:underline">Archive에서 이력 보기 ↗</a></p>`; return; }
    renderDetail(r);
  }

  function renderDetail(r, label) {
    $("drawerId").textContent = label || r.id;
    $("drawer").hidden = $("scrim").hidden = false;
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
      <div id="noteSlot"></div>
      <div class="d-block"><h4>조치 방안</h4>
        ${s.kev_action ? `<div class="d-ai"><b>CISA 요구 조치</b>${s.kev_due_date ? ` · 기한 ${esc(s.kev_due_date)}` : ""}<br>${esc(s.kev_action)}</div>` : ""}
        ${(r.advisories || []).length ? `<div class="d-refs d-refs--adv">${r.advisories.map(safeUrl).filter(Boolean)
          .map((u) => `<a href="${esc(u)}" target="_blank" rel="noopener noreferrer">벤더 권고·패치 ↗ ${esc(u)}</a>`).join("")}</div>` : ""}
        <div id="fixSlot"><p class="d-muted">CVE 원문에서 해결책을 확인하는 중…</p></div>
      </div>
      <div class="d-block"><h4>영향 대상</h4><div id="affSlot"><p class="d-muted">불러오는 중…</p></div></div>
      ${c.priority_reason ? `<div class="d-block"><h4>우선순위 근거</h4><p>${esc(c.priority_reason)}</p></div>` : ""}
      ${r.ai?.summary_ko ? `<div class="d-block"><h4>AI 요약 · ${esc(r.ai.model || "")}</h4><div class="d-ai">${esc(r.ai.summary_ko)}</div></div>` : ""}
      ${r.description ? `<div class="d-block"><h4>Description</h4><p>${esc(r.description)}</p></div>` : ""}
      <div class="d-block"><h4>Meta</h4><p class="mono" style="font-size:13px">
        published ${esc(r.published || "–")} · first_seen ${esc(r.first_seen)} · updated ${esc(r.last_updated)}<br>
        ${esc((r.cwe || []).join(", "))} ${r.sources ? "· src " + esc(r.sources.join(", ")) : ""}</p></div>
      ${(r.refs || []).length ? `<div class="d-block d-refs"><h4>References</h4>${r.refs.map(safeUrl).filter(Boolean)
        .map((u) => `<a href="${esc(u)}" target="_blank" rel="noopener noreferrer">${esc(u)}</a>`).join("")}</div>` : ""}`;
    if (r.id) { attachNoteLink(r.id); attachCveRecord(r.id, !!(s.kev_action || (r.advisories || []).length)); }
  }

  // CVE 공식 레코드(CVE List)를 브라우저에서 바로 읽어 영향 제품·버전과 해결책/우회책을 표시 (저장하지 않음)
  const cveRecP = {};
  const getCveRecord = (id) => (cveRecP[id] ||= (async () => {
    const [, y, n] = id.split("-");
    const res = await fetch(`https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/${y}/${Math.floor(+n / 1000)}xxx/${id}.json`);
    if (!res.ok) throw new Error(res.status);
    return res.json();
  })());
  const verText = (v) => {
    const base = !v.version || v.version === "-" || v.version === "0" || v.version === "*" ? "" : v.version;
    if (v.lessThan) return `${base || "처음"} ~ ${v.lessThan} 미만`;
    if (v.lessThanOrEqual) return `${base || "처음"} ~ ${v.lessThanOrEqual} 이하`;
    return base || "버전 정보 없음";
  };
  async function attachCveRecord(id, hasFix) {
    let cna;
    try { cna = (await getCveRecord(id)).containers?.cna || {}; }
    catch { cna = null; }
    if ($("drawerBody").querySelector("#affSlot") === null || !$("drawerId").textContent.startsWith(id)) return; // 다른 CVE로 바뀐 경우
    const aff = $("affSlot"), fix = $("fixSlot");
    if (!cna) {
      aff.innerHTML = `<p class="d-muted">CVE 원문을 불러오지 못했습니다.</p>`;
      fix.innerHTML = hasFix ? "" : `<p class="d-muted">조치 정보가 없습니다. 아래 References의 벤더 링크를 확인하세요.</p>`;
      return;
    }
    // 커밋 해시 범위(versionType git, 예: Linux 커널)는 읽기 어려워 제외하고, 버전 번호 범위가 있는 항목을 우선 표시
    const readable = (cna.affected || []).map((a) => ({ ...a, versions: (a.versions || []).filter((v) => v.versionType !== "git") }))
      .filter((a, _, all) => a.versions.length || !all.some((x) => x.versions.length) );
    const rows = readable.slice(0, 20).map((a) => {
      const all = a.versions.filter((v) => v.status !== "unaffected").map(verText);
      const vs = all.length > 6 ? [...all.slice(0, 6), `외 ${all.length - 6}개`] : all;
      const fixed = a.versions.filter((v) => v.status === "unaffected")
        .map((v) => (v.lessThan || v.lessThanOrEqual ? verText(v) : v.version)).filter(Boolean).slice(0, 8);
      const vtxt = vs.length ? vs.join(", ") : a.defaultStatus === "affected" ? "전체 (기본값: 영향 있음)" : "버전 정보 없음";
      return `<tr><td>${esc([a.vendor, a.product].filter((x) => x && x !== "n/a").join(" · ") || "–")}</td><td>${esc(vtxt)}${fixed.length ? `<br><small>수정/영향 없음: ${esc(fixed.join(", "))}</small>` : ""}</td></tr>`;
    });
    aff.innerHTML = rows.length ? `<table class="htable"><thead><tr><th>제품</th><th>영향 버전</th></tr></thead><tbody>${rows.join("")}</tbody></table>`
      : `<p class="d-muted">등록 기관이 영향 제품을 적지 않았습니다.</p>`;
    const texts = (arr) => (arr || []).map((x) => (x.value || "").replace(/\n\s*\n+/g, "\n").trim()).filter(Boolean); // 연속 빈 줄 정리
    const sol = texts(cna.solutions), wa = texts(cna.workarounds);
    fix.innerHTML = (sol.length ? `<div class="d-ai d-pre"><b>해결책 (CVE 원문)</b><br>${sol.map(esc).join("<br>")}</div>` : "")
      + (wa.length ? `<div class="d-ai d-pre"><b>우회책 (CVE 원문)</b><br>${wa.map(esc).join("<br>")}</div>` : "")
      || (hasFix ? "" : `<p class="d-muted">조치 정보가 없습니다. 아래 References의 벤더 링크를 확인하세요.</p>`);
  }

  /* ── archive ───────────────────────── */
  const PCOLOR = { P1: "#ffe500", P2: "#e8e8ea", P3: "#a2a2a6", P4: "#6a6a70" }; // 어두운 차트 배경 기준 (검증: 대비 3:1 이상)
  const addDays = (d, n) => { const x = new Date(d + "T00:00:00Z"); x.setUTCDate(x.getUTCDate() + n); return x.toISOString().slice(0, 10); };
  const weekStart = (d) => { const x = new Date(d + "T00:00:00Z"); x.setUTCDate(x.getUTCDate() - ((x.getUTCDay() + 6) % 7)); return x.toISOString().slice(0, 10); };
  const sumInto = (a, b) => { for (const [k, v] of Object.entries(b || {})) a[k] = (a[k] || 0) + v; return a; };

  // 선택 기간의 날짜별 집계 → 버킷(일 또는 주) 배열
  // 공개일(UTC) 기준 집계(stats.pub). KEV는 등재일 기준(stats.kev), 뉴스는 날짜별 집계(stats.days)에서 같은 날짜로 가져옴
  function archBuckets() {
    const A = state.arch, usePub = Object.keys(A.pub).length > 0;
    const all = Object.keys(usePub ? A.pub : A.stats).sort();
    if (!all.length) return { buckets: [], weekly: false };
    const last = all[all.length - 1];
    const from = A.range ? addDays(last, -(A.range - 1)) : all[0];
    const days = all.filter((d) => d >= from);
    const weekly = A.range === 0 ? days.length > 42 : A.range > 42;
    const map = new Map();
    for (const d of days) {
      const k = weekly ? weekStart(d) : d, st = A.stats[d] || {};
      const pv = usePub ? A.pub[d] : { n: st.cve_pub ?? st.cve_new ?? 0, prio: st.prio_pub || st.prio_new, vendors: st.vendors_pub || st.vendors, cwe: st.cwe_pub || st.cwe };
      const b = map.get(k) || { key: k, prio: {}, cve: 0, kev_new: 0, news: 0, vendors: {}, cwe: {} };
      sumInto(b.prio, pv.prio || {});
      b.cve += pv.n || 0;
      b.kev_new += usePub ? A.kev[d] || 0 : st.kev_new || 0; b.news += st.news || 0;
      sumInto(b.vendors, pv.vendors); sumInto(b.cwe, pv.cwe);
      map.set(k, b);
    }
    return { buckets: [...map.values()], weekly };
  }

  function renderTrends() {
    const A = state.arch, { buckets, weekly } = archBuckets();
    const tot = buckets.reduce((t, b) => ({ cve: t.cve + b.cve, p1: t.p1 + (b.prio.P1 || 0), p2: t.p2 + (b.prio.P2 || 0), kev: t.kev + b.kev_new, news: t.news + b.news }), { cve: 0, p1: 0, p2: 0, kev: 0, news: 0 });
    const tile = (k, v, acc) => `<div class="atile ${acc ? "atile--accent" : ""}"><small>${k}</small><b>${v.toLocaleString()}</b></div>`;
    $("archTiles").innerHTML = tile("공개 CVE", tot.cve) + tile("P1", tot.p1, true) + tile("P2", tot.p2) + tile("KEV 등재", tot.kev) + tile("뉴스", tot.news);

    const keys = A.scope === "hi" ? ["P1", "P2"] : ["P1", "P2", "P3", "P4"];
    $("chartLegend").innerHTML = keys.map((k) => `<span><i style="background:${PCOLOR[k]}"></i>${k}</span>`).join("")
      + `<span style="margin-left:auto">${weekly ? "주별" : "일별"} · 공개일(UTC) 기준 · 최근 하루는 집계 중</span>`;

    const plot = $("chartPlot");
    if (!buckets.length) { plot.innerHTML = `<div class="chart-empty">아직 집계된 날짜가 없습니다.</div>`; }
    else {
      const W = Math.max(plot.clientWidth, 300), H = 220, L = 40, B = 22, T = 8;
      const max = Math.max(1, ...buckets.map((b) => keys.reduce((t, k) => t + (b.prio[k] || 0), 0)));
      const step = Math.pow(10, Math.floor(Math.log10(max))), nice = Math.ceil(max / step) * step;
      const slot = (W - L) / buckets.length, bw = Math.max(2, Math.min(28, slot - 4));
      const y = (v) => T + (H - T - B) * (1 - v / nice);
      let svg = `<svg viewBox="0 0 ${W} ${H}" height="${H}" role="img" aria-label="${weekly ? "주별" : "일별"} 공개 CVE 우선순위별 막대 차트">`;
      for (const g of [0, nice / 2, nice]) {
        svg += `<line x1="${L}" x2="${W}" y1="${y(g)}" y2="${y(g)}" stroke="#333" stroke-width="1"/><text x="${L - 6}" y="${y(g) + 4}" text-anchor="end">${Math.round(g).toLocaleString()}</text>`;
      }
      buckets.forEach((b, i) => {
        const x = L + i * slot + (slot - bw) / 2;
        let acc = 0;
        for (const k of keys) {
          const v = b.prio[k] || 0; if (!v) continue;
          const y1 = y(acc + v), y0 = y(acc), h = Math.max(1, y0 - y1 - 2); // 세그먼트 사이 2px 간격
          svg += `<rect x="${x}" y="${y1}" width="${bw}" height="${h}" rx="2" fill="${PCOLOR[k]}"/>`;
          acc += v;
        }
        svg += `<rect x="${L + i * slot}" y="${T}" width="${slot}" height="${H - T - B}" fill="transparent" data-bi="${i}"/>`;
      });
      const lab = (i) => {
        const last = i === buckets.length - 1 && buckets.length > 1;
        return `<text x="${last ? W - 2 : L + i * slot + slot / 2}" y="${H - 6}" text-anchor="${last ? "end" : "middle"}">${mmdd(buckets[i].key)}</text>`;
      };
      svg += lab(0) + (buckets.length > 2 ? lab(Math.floor(buckets.length / 2)) : "") + (buckets.length > 1 ? lab(buckets.length - 1) : "");
      plot.innerHTML = svg + "</svg>";
      plot.onmousemove = (e) => {
        const t = e.target.closest("[data-bi]"), tip = $("chartTip");
        if (!t) { tip.hidden = true; return; }
        const b = buckets[+t.dataset.bi];
        tip.innerHTML = `<b>${weekly ? b.key + " 주" : b.key}</b><br>` + keys.map((k) => `${k} ${b.prio[k] || 0}`).join(" · ")
          + `<br>공개 ${b.cve.toLocaleString()} · KEV ${b.kev_new} · 뉴스 ${b.news}`;
        tip.hidden = false;
        const box = $("trendChart").getBoundingClientRect();
        tip.style.left = Math.min(e.clientX - box.left + 12, box.width - tip.offsetWidth - 8) + "px";
        tip.style.top = (e.clientY - box.top - tip.offsetHeight - 12) + "px";
      };
      plot.onmouseleave = () => { $("chartTip").hidden = true; };
    }

    $("chartTable").hidden = !A.table;
    $("tableBtn").classList.toggle("is-on", A.table);
    $("tableBtn").textContent = A.table ? "표 닫기" : "표로 보기";
    if (A.table) {
      $("chartTable").innerHTML = `<table><thead><tr><th>${weekly ? "주 시작일" : "날짜"}</th><th>공개</th><th>P1</th><th>P2</th><th>P3</th><th>P4</th><th>KEV</th><th>뉴스</th></tr></thead><tbody>`
        + buckets.map((b) => `<tr><td class="mono">${b.key}</td><td>${b.cve}</td><td>${b.prio.P1 || 0}</td><td>${b.prio.P2 || 0}</td><td>${b.prio.P3 || 0}</td><td>${b.prio.P4 || 0}</td><td>${b.kev_new}</td><td>${b.news}</td></tr>`).join("")
        + `</tbody></table>`;
    }

    const top = (o) => Object.entries(buckets.reduce((m, b) => sumInto(m, o(b)), {})).sort((a, b) => b[1] - a[1]).slice(0, 8);
    const li = (arr) => arr.map(([k, v]) => `<li><span>${esc(k)}</span><span>${v}</span></li>`).join("") || "<li><span>–</span></li>";
    $("archVendors").innerHTML = li(top((b) => b.vendors));
    $("archCwe").innerHTML = li(top((b) => b.cwe));
  }

  // 날짜 칩: 숫자는 그 날짜(UTC)에 공개된 CVE 수. 칩을 누르면 그날 수집한 레코드 목록
  const pubN = (date) => state.arch.pub[date]?.n;
  const dayTip = (d) => {
    const n = pubN(d.date), saved = d.cve_new == null ? `저장 ${d.cve.toLocaleString()}`
      : `처음 수집 ${d.cve_new.toLocaleString()} · 기존 갱신 ${(d.cve - d.cve_new).toLocaleString()}`;
    return `${n == null ? "공개일 집계 전" : `${d.date} 공개 ${n.toLocaleString()}`} / 이 날 수집: ${saved}`;
  };

  function renderDateList() {
    const A = state.arch, byMonth = {};
    for (const d of [...A.dates].reverse()) (byMonth[d.date.slice(0, 7)] ||= []).push(d);
    $("dateList").innerHTML = Object.entries(byMonth).map(([m, ds]) => `
      <div class="month"><span>${m.replace("-", ".")}</span><div class="chips">
        ${ds.map((d) => `<button class="chip ${d.date === A.date ? "is-on" : ""}" data-date="${d.date}" title="${dayTip(d)}">${d.date.slice(8)}<small>${pubN(d.date)?.toLocaleString() ?? "–"}</small></button>`).join("")}
      </div></div>`).join("") || `<p class="empty--box">아직 보관된 날짜가 없습니다. 매일 07:00 수집 후 자동으로 추가됩니다.</p>`;
  }

  // 1년 지난 달은 data/<kind>/YYYY/YYYY-MM.json.gz 하나로 묶여 있음 → 일별 파일이 없으면 묶음에서 꺼냄
  async function getBundle(kind, month) {
    const k = `${kind}:${month}`;
    if (!(k in state.arch.files)) {
      state.arch.files[k] = (async () => {
        const r = await fetch(`data/${kind}/${month.slice(0, 4)}/${month}.json.gz`, { cache: "no-cache" });
        if (!r.ok) return {};
        const buf = new Uint8Array(await r.arrayBuffer());
        const gz = buf[0] === 0x1f && buf[1] === 0x8b; // 서버가 이미 풀어서 보낸 경우 대비
        const text = gz ? await new Response(new Blob([buf]).stream().pipeThrough(new DecompressionStream("gzip"))).text()
                        : new TextDecoder().decode(buf);
        return JSON.parse(text);
      })().catch(() => ({}));
    }
    return state.arch.files[k];
  }

  async function dailyFile(kind, date) {
    const k = `${kind}:${date}`;
    if (!(k in state.arch.files)) {
      state.arch.files[k] = await getJSON(dailyPath(kind, date))
        .catch(async () => ((await getBundle(kind, date.slice(0, 7)))[date] || []));
    }
    return state.arch.files[k];
  }

  async function selectDate(date) {
    const A = state.arch;
    A.date = date; A.shown = PAGE;
    renderDateList();
    $("browseDate").textContent = mmdd(date);
    $("archGrid").innerHTML = `<p class="empty">Loading…</p>`;
    const [cves, news] = await Promise.all([dailyFile("cve", date), dailyFile("news", date)]);
    if (A.date !== date) return; // 그 사이 다른 날짜를 누른 경우
    A.recs = Object.fromEntries(cves.map((r) => [r.id, r]));
    A.cards = cves.map(toRow).sort((a, b) => PRANK[a.priority] - PRANK[b.priority] || idNum(b.id) - idNum(a.id));
    const day = A.dates.find((x) => x.date === date) || {};
    $("browseCveCount").textContent = `· 이 날 수집 ${A.cards.length.toLocaleString()}` + (day.cve_new != null ? ` (처음 수집 ${day.cve_new.toLocaleString()} · 기존 갱신 ${(day.cve - day.cve_new).toLocaleString()})` : "");
    $("browseNewsCount").textContent = `· ${news.length}`;
    renderArchCards();
    $("archNews").innerHTML = news.map(newsRowHTML).join("") || `<li class="empty">이 날 수집된 뉴스가 없습니다.</li>`;
  }

  function renderArchCards() {
    const A = state.arch;
    $("archGrid").innerHTML = A.cards.slice(0, A.shown).map(cardHTML).join("") || `<p class="empty">이 날 저장된 CVE가 없습니다.</p>`;
    $("archMore").hidden = A.cards.length <= A.shown;
    $("archLess").hidden = A.shown <= PAGE;
  }

  async function showHistory(raw) {
    const id = raw.trim().toUpperCase();
    const err = $("histError");
    if (!/^CVE-\d{4}-\d{4,7}$/.test(id)) { err.textContent = "CVE-2026-12345 형식으로 입력하세요."; err.hidden = false; return; }
    err.hidden = true;
    const out = $("histOut");
    out.innerHTML = `<p class="empty">Loading…</p>`;
    const shard = await getJSON(`data/archive/history/${id.split("-")[2].slice(-2).padStart(2, "0")}.json`).catch(() => ({}));
    const dates = shard[id];
    if (!dates) { out.innerHTML = `<p class="empty--box">${esc(id)}는 아직 수집된 기록이 없습니다.</p>`; return; }
    const snaps = [];
    for (const d of dates.slice(-30)) {
      const r = (await dailyFile("cve", d)).find((x) => x.id === id);
      if (r) snaps.push([d, r]);
    }
    const diff = (a, b) => {
      if (!a) return "최초 수집";
      const out = [], sa = a.scores || {}, sb = b.scores || {};
      const pa = (a.computed || {}).priority, pb = (b.computed || {}).priority;
      if (pa !== pb) out.push(`우선순위 ${pa} → ${pb}`);
      if (!sa.kev && sb.kev) out.push("KEV 등재");
      if (sa.epss !== sb.epss && sb.epss != null) out.push(`EPSS ${fmtEpss(sa.epss)} → ${fmtEpss(sb.epss)}`);
      if (sa.cvss !== sb.cvss && sb.cvss != null) out.push(`CVSS ${sa.cvss ?? "–"} → ${sb.cvss}`);
      if ((sa.ssvc || {}).exploitation !== (sb.ssvc || {}).exploitation && sb.ssvc) out.push(`SSVC ${(sa.ssvc || {}).exploitation || "–"} → ${sb.ssvc.exploitation}`);
      const ns = (b.sources || []).filter((x) => !(a.sources || []).includes(x));
      if (ns.length) out.push(`출처 추가: ${ns.join(", ")}`);
      return out.join(" · ") || "세부 정보 갱신";
    };
    state.arch.snaps = snaps;
    out.innerHTML = `<table class="htable"><thead><tr><th>날짜</th><th>우선순위</th><th>CVSS</th><th>EPSS</th><th>KEV</th><th>변화</th></tr></thead><tbody>`
      + snaps.map(([d, r], i) => `<tr data-snap="${i}"><td class="mono">${d}</td><td><span class="prio prio--${esc((r.computed || {}).priority)}">${esc((r.computed || {}).priority)}</span></td>
          <td>${(r.scores || {}).cvss ?? "–"}</td><td>${fmtEpss((r.scores || {}).epss)}</td><td>${(r.scores || {}).kev ? "Yes" : "–"}</td>
          <td>${esc(diff(i ? snaps[i - 1][1] : null, r))}</td></tr>`).join("")
      + `</tbody></table>`;
  }

  /* ── events (공통) ───────────────────────── */
  const PAGE_ID = document.body.dataset.page || "dashboard";
  const closeMenu = () => { $("menu").hidden = true; $("menuBtn").setAttribute("aria-expanded", "false"); };
  const openContact = () => { closeMenu(); $("contactModal").hidden = $("scrim").hidden = false; $("contactClose").focus(); };
  const closeOverlays = () => {
    const noteOpen = $("noteModal") && !$("noteModal").hidden;
    if (noteOpen && !$("drawer").hidden) { $("drawer").hidden = true; return; } // 노트 위에 뜬 CVE 상세만 닫기
    closeNote();
    $("drawer").hidden = $("contactModal").hidden = $("scrim").hidden = true;
  };

  document.addEventListener("click", (e) => {
    const note = e.target.closest("[data-note]");
    if (note && !e.ctrlKey && !e.metaKey && !e.shiftKey) { e.preventDefault(); openNote(note.dataset.note); return; }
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
  const SECTIONS = ["dashboard", "daily", "cve", "news"];
  function updateActive() {
    let cur = SECTIONS[0];
    for (const id of SECTIONS) if ($(id).getBoundingClientRect().top <= 80) cur = id;
    if (window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 2) cur = SECTIONS[SECTIONS.length - 1];
    document.querySelectorAll(".menu__item[data-sec]").forEach((a) =>
      a.classList.toggle("is-active", a.dataset.sec === cur));
  }

  if (PAGE_ID === "archive") {
    const A = state.arch;
    $("rangeChips").addEventListener("click", (e) => {
      const b = e.target.closest("[data-range]"); if (!b) return;
      A.range = +b.dataset.range;
      document.querySelectorAll("#rangeChips .chip").forEach((x) => x.classList.toggle("is-on", x === b));
      renderTrends();
    });
    $("scopeChips").addEventListener("click", (e) => {
      const b = e.target.closest("button"); if (!b) return;
      if (b.dataset.table) A.table = !A.table;
      else {
        A.scope = b.dataset.scope;
        document.querySelectorAll("#scopeChips [data-scope]").forEach((x) => x.classList.toggle("is-on", x === b));
      }
      renderTrends();
    });
    $("dateList").addEventListener("click", (e) => { const b = e.target.closest("[data-date]"); if (b) selectDate(b.dataset.date); });
    $("archMore").addEventListener("click", () => { A.shown += PAGE; renderArchCards(); });
    $("archLess").addEventListener("click", () => { A.shown = Math.max(PAGE, A.shown - PAGE); renderArchCards(); $("archPager").scrollIntoView({ block: "end" }); });
    $("histForm").addEventListener("submit", (e) => { e.preventDefault(); showHistory($("histInput").value); });
    $("histInput").addEventListener("input", () => { $("histError").hidden = true; });
    $("histOut").addEventListener("click", (e) => {
      const tr = e.target.closest("[data-snap]"); if (!tr) return;
      const [d, r] = A.snaps[+tr.dataset.snap];
      renderDetail(r, `${r.id} · ${d}`);
    });
    let rt; window.addEventListener("resize", () => { clearTimeout(rt); rt = setTimeout(renderTrends, 150); });
  }

  if (PAGE_ID === "dashboard") {
    $("dailyBody").addEventListener("click", (e) => {
      if (e.target.closest("[data-dlate]")) state.daily.lateOpen = !state.daily.lateOpen;
      else if (e.target.closest("[data-dmore]")) state.daily.more = !state.daily.more;
      else return;
      showDaily(state.daily.i);
    });
    $("dailyPrev").addEventListener("click", () => showDaily(state.daily.i + 1));
    $("dailyNext").addEventListener("click", () => showDaily(state.daily.i - 1));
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
      state.daily.index = await getJSON("data/daily/index.json").catch(() => []);
      await showDaily(0);
      // 다른 페이지에서 ./#cve 등으로 들어온 경우: 데이터 렌더 후 높이가 바뀌므로 다시 위치 맞춤
      const target = location.hash && document.getElementById(location.hash.slice(1));
      if (target) target.scrollIntoView({ behavior: "instant" });
      updateActive();
    } else if (PAGE_ID === "archive") {
      const [man, st] = await Promise.all([
        getJSON("data/archive/manifest.json").catch(() => ({ dates: [] })),
        getJSON("data/archive/stats.json").catch(() => ({ days: {} })),
      ]);
      state.arch.dates = man.dates || [];
      state.arch.stats = st.days || {};
      state.arch.pub = st.pub || {};
      state.arch.kev = st.kev || {};
      $("archDays").textContent = `${state.arch.dates.length}d`;
      renderTrends(); renderDateList();
      if (state.arch.dates.length) selectDate(state.arch.dates[state.arch.dates.length - 1].date);
      const q = new URLSearchParams(location.search).get("cve");
      if (q) { $("histInput").value = q; showHistory(q); }
    } else if (PAGE_ID === "projects") {
      state.projects = await getJSON("content/projects.json").catch(() => []);
      renderProjects();
    } else if (PAGE_ID === "notes") {
      await renderNotesPage();
      window.addEventListener("popstate", () => {
        const id = (new URLSearchParams(location.search).get("id") || "").toUpperCase();
        if (id) openNote(id, false); else { closeNote(); $("drawer").hidden = $("scrim").hidden = true; }
      });
      $("noteClose").addEventListener("click", closeOverlays);
    }
  })();
})();
