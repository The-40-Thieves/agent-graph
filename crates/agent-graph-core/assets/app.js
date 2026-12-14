(function () {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const state = {
    overview: null,
    authToken: sessionStorage.getItem("ag_ui_token") || "",
    currentSessionId: null,
    currentSessionData: null,
    readerTotalSteps: 0,
    readerBaseOffset: 0,
    readerLoadedSteps: 0,
    readerHasMore: false,
    readerLoadingMore: false,
    readerRequestSeq: 0,
    blameRequestSeq: 0,
    lessonsRequestSeq: 0,
    skillsRequestSeq: 0,
    focusSeq: null,
    findHits: [],
    findCursor: -1,
    liveAbort: null,
    liveConnected: false,
    liveLatestRowid: null,
    liveSeenIds: new Set(),
    liveItems: [],
  };

  function el(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function badge(text, tone) {
    return el("span", tone ? `badge ${tone}` : "badge", text);
  }

  function sigBadge(status) {
    if (status === "verified") return badge("Ed25519 verified", "ok");
    if (status === "invalid_signature") return badge("Ed25519 invalid", "err");
    if (status === "untrusted_key") return badge("Ed25519 untrusted", "warn");
    return badge("unsigned", "muted");
  }

  async function apiGet(url, retried) {
    const headers = { Accept: "application/json" };
    if (state.authToken) headers["X-Agent-Graph-Token"] = state.authToken;
    const res = await fetch(url, { headers });
    if (res.status === 401 && !retried) {
      const entered = window.prompt("Authentication required. Enter agent-graph UI token:");
      if (entered && entered.trim()) {
        state.authToken = entered.trim();
        sessionStorage.setItem("ag_ui_token", state.authToken);
        return apiGet(url, true);
      }
    }
    if (!res.ok) {
      let msg = `HTTP ${res.status}`;
      try {
        const body = await res.json();
        if (body && body.error) msg = body.error;
      } catch (_) {}
      throw new Error(msg);
    }
    return res.json();
  }

  function setStateBox(id, msg, isError) {
    const box = $(id);
    if (!msg) {
      box.hidden = true;
      box.textContent = "";
      box.classList.remove("is-error");
      return;
    }
    box.hidden = false;
    box.textContent = msg;
    box.classList.toggle("is-error", Boolean(isError));
  }

  function switchView(name) {
    document.querySelectorAll(".tab-btn").forEach((b) => {
      b.classList.toggle("is-active", b.dataset.view === name);
    });
    document.querySelectorAll(".view").forEach((v) => {
      const show = v.id === `view-${name}`;
      v.hidden = !show;
      v.classList.toggle("is-active", show);
    });
    if (name === "analytics" && !$("analytics-kpis").childElementCount) {
      loadAnalytics();
    }
    if (name === "file-graph" && !$("fg-picker").childElementCount) {
      loadFilePicker();
    }
    if (name === "blame" && !$("blame-picker").childElementCount) {
      loadBlamePicker();
    }
    if (name === "lessons" && !$("lessons-kpis").childElementCount) {
      loadLessons();
    }
    if (name === "skills" && !$("skills-kpis").childElementCount) {
      loadSkills();
    }
    if (name === "live" && !state.liveConnected && !state.liveAbort) {
      startLiveTail();
    }
  }

  function populateSelect(sel, items, allLabel) {
    const prev = sel.value;
    clear(sel);
    sel.appendChild(el("option", "", allLabel)).value = "";
    items.forEach((v) => {
      const opt = el("option", "", v);
      opt.value = v;
      sel.appendChild(opt);
    });
    if (items.includes(prev)) sel.value = prev;
  }

  async function loadOverview() {
    try {
      const ov = await apiGet("/api/overview");
      state.overview = ov;
      $("overview-pill").textContent =
        `${ov.sessions} sessions · ${ov.steps} steps · ${ov.commit_links} commits (${ov.redaction_mode})`;
      populateSelect($("f-agent"), ov.agents || [], "All agents");
      populateSelect($("f-source"), ov.sources || [], "All sources");
      populateSelect($("f-project"), ov.projects || [], "All projects");
      populateSelect($("f-tag"), ov.tags || [], "All tags");
      populateSelect($("a-agent"), ov.agents || [], "All agents");
      populateSelect($("a-source"), ov.sources || [], "All sources");
      populateSelect($("l-project"), ov.projects || [], "All projects");
      populateSelect($("sk-agent"), ov.agents || [], "All agents");
      populateSelect($("live-agent"), ov.agents || [], "All agents");
    } catch (err) {
      $("overview-pill").textContent = `Error: ${err.message}`;
    }
  }

  // ---------------- 1. Project & Session Browser ----------------

  async function loadSessions() {
    const list = $("session-list");
    clear(list);
    setStateBox("browser-state", "Loading sessions…", false);
    const params = new URLSearchParams();
    if ($("f-q").value.trim()) params.set("q", $("f-q").value.trim());
    if ($("f-agent").value) params.set("agent", $("f-agent").value);
    if ($("f-source").value) params.set("source_id", $("f-source").value);
    if ($("f-project").value) params.set("project", $("f-project").value);
    if ($("f-tag").value) params.set("tag", $("f-tag").value);
    params.set("limit", "60");

    try {
      const data = await apiGet(`/api/sessions?${params.toString()}`);
      const rows = data.sessions || [];
      if (!rows.length) {
        setStateBox("browser-state", "No sessions matched those filters. Clear filters to view all sessions.", false);
        return;
      }
      setStateBox("browser-state", null, false);
      rows.forEach((s) => {
        const card = el("article", "card");
        const titleBtn = el("button", "card-title", s.title || s.session_id);
        titleBtn.type = "button";
        titleBtn.addEventListener("click", () => openSession(s.session_id));
        card.appendChild(titleBtn);

        const badges = el("div", "badges");
        badges.appendChild(badge(s.agent, "ok"));
        if (s.source_id) badges.appendChild(badge(`${s.source_kind || "local"}:${s.source_id}`));
        if (s.model) badges.appendChild(badge(s.model));
        if (s.commit_badge) {
          const cb = s.commit_badge;
          const tone = cb.status === "reverted" ? "err" : "ok";
          badges.appendChild(badge(`commit ${cb.commit_sha.slice(0, 8)} (${cb.status})`, tone));
        }
        if (s.is_subagent) badges.appendChild(badge("subagent", "warn"));
        if (s.source_pruned) badges.appendChild(badge("archived", "warn"));
        (s.tags || []).forEach((t) => badges.appendChild(badge(`#${t}`)));
        card.appendChild(badges);

        const meta = el("div", "muted",
          `${s.project || "(no project)"} · ${s.n_steps} steps · ${s.n_tool_calls} tools · ${s.ended_at || s.started_at || "-"}`
        );
        card.appendChild(meta);
        list.appendChild(card);
      });
    } catch (err) {
      setStateBox("browser-state", `Failed to load sessions: ${err.message}`, true);
    }
  }

  // ---------------- 2. Session Reader + Find-in-session ----------------

  function renderDiffLines(container, lines) {
    const box = el("div", "diff-box");
    lines.forEach((raw) => {
      let cls = "diff-line";
      if (raw.startsWith("@@")) cls += " diff-hunk";
      else if (raw.startsWith("+") && !raw.startsWith("+++")) cls += " diff-add";
      else if (raw.startsWith("-") && !raw.startsWith("---")) cls += " diff-del";
      box.appendChild(el("div", cls, raw));
    });
    container.appendChild(box);
  }

  function updateReaderMoreControls() {
    const box = $("reader-more");
    if (!state.readerHasMore && state.readerBaseOffset === 0) {
      box.hidden = true;
      return;
    }
    box.hidden = false;
    const startStep = state.readerBaseOffset + 1;
    const endStep = state.readerBaseOffset + state.readerLoadedSteps;
    $("reader-more-info").textContent = state.readerBaseOffset > 0
      ? `Showing ${startStep}–${endStep} of ${state.readerTotalSteps} steps.`
      : `Showing ${state.readerLoadedSteps} of ${state.readerTotalSteps} steps.`;
    $("btn-load-start").hidden = state.readerBaseOffset === 0;
    $("btn-load-more").hidden = !state.readerHasMore;
    $("btn-load-all").hidden = !state.readerHasMore;
    $("btn-load-more").disabled = state.readerLoadingMore;
    $("btn-load-all").disabled = state.readerLoadingMore;
  }

  function appendStepCards(stepsEl, steps, focusSeq) {
    steps.forEach((st) => {
      const roleCls = st.role === "user" ? "role-user" : st.role === "assistant" ? "role-assistant" : "";
      const isFocused = focusSeq !== null && focusSeq !== undefined && Number(st.seq) === Number(focusSeq);
      const card = el("article", `step-card ${roleCls}${isFocused ? " is-focused" : ""}`);
      card.dataset.seq = String(st.seq);
      const head = el("div", "chips");
      head.appendChild(badge(`#${st.seq} ${st.role}`));
      head.appendChild(badge(st.kind));
      if (st.ts) head.appendChild(badge(st.ts));
      if (st.input_tokens !== null && st.input_tokens !== undefined) {
        head.appendChild(badge(`in:${st.input_tokens}`));
      }
      if (st.output_tokens !== null && st.output_tokens !== undefined) {
        head.appendChild(badge(`out:${st.output_tokens}`));
      }
      if (st.cache_read_tokens) head.appendChild(badge(`cache:${st.cache_read_tokens}`));
      if (st.cost_usd !== null && st.cost_usd !== undefined) {
        head.appendChild(badge(`$${Number(st.cost_usd).toFixed(4)}`, "ok"));
      }
      card.appendChild(head);

      if (st.text && st.text.trim()) {
        if (st.is_thinking) {
          const det = el("details", "searchable-details");
          det.appendChild(el("summary", "", `Thinking (${st.text.length} chars)`));
          const pre = el("pre", "searchable-text", st.text);
          pre.dataset.raw = st.text;
          det.appendChild(pre);
          card.appendChild(det);
        } else {
          const pre = el("pre", "searchable-text", st.text);
          pre.dataset.raw = st.text;
          card.appendChild(pre);
        }
      }

      if ((st.tool_calls || []).length || (st.file_touches || []).length) {
        const det = el("details", "searchable-details");
        det.appendChild(
          el("summary", "", `Tools (${(st.tool_calls || []).length}) & File Touches (${(st.file_touches || []).length})`)
        );
        (st.tool_calls || []).forEach((tc) => {
          const tcWrap = el("div", "tool-block");
          const tcHead = el("div", "chips");
          const statusTone = tc.ok === false ? "err" : tc.ok === true ? "ok" : "";
          tcHead.appendChild(badge(`${tc.raw_tool} (${tc.tool_class})`, statusTone));
          tcWrap.appendChild(tcHead);
          if (tc.arg_preview) {
            const pre = el("pre", "searchable-text", tc.arg_preview);
            pre.dataset.raw = tc.arg_preview;
            tcWrap.appendChild(pre);
          }
          if ((tc.diff_lines || []).length) {
            renderDiffLines(tcWrap, tc.diff_lines);
          }
          det.appendChild(tcWrap);
        });
        (st.file_touches || []).forEach((ft) => {
          const ftText = el("div", "searchable-text muted", `[${ft.op}] ${ft.path} (${ft.fidelity})`);
          ftText.dataset.raw = `[${ft.op}] ${ft.path} (${ft.fidelity})`;
          det.appendChild(ftText);
        });
        card.appendChild(det);
      }
      if (card.classList.contains("is-focused")) {
        card.querySelectorAll("details").forEach((d) => { d.open = true; });
      }
      stepsEl.appendChild(card);
    });
  }

  async function loadMoreSteps(loadAll) {
    const sid = state.currentSessionId;
    const reqSeq = state.readerRequestSeq;
    if (!sid || !state.readerHasMore || state.readerLoadingMore) return;
    state.readerLoadingMore = true;
    updateReaderMoreControls();
    const stepsEl = $("reader-steps");
    try {
      while (state.currentSessionId === sid && state.readerRequestSeq === reqSeq && state.readerHasMore) {
        const offset = state.readerBaseOffset + state.readerLoadedSteps;
        const page = await apiGet(
          `/api/sessions/${encodeURIComponent(sid)}?limit=400&offset=${offset}`
        );
        if (state.currentSessionId !== sid || state.readerRequestSeq !== reqSeq) return;
        const nextSteps = page.steps || [];
        appendStepCards(stepsEl, nextSteps, state.focusSeq);
        if (state.currentSessionData && Array.isArray(state.currentSessionData.steps)) {
          state.currentSessionData.steps.push(...nextSteps);
        }
        state.readerTotalSteps = Number(page.total_steps ?? state.readerTotalSteps);
        state.readerLoadedSteps += nextSteps.length;
        state.readerHasMore = Boolean(page.has_more) && nextSteps.length > 0;
        if (!loadAll) break;
      }
      if (state.currentSessionId === sid && state.readerRequestSeq === reqSeq) {
        runFindInSession();
      }
    } catch (err) {
      if (state.currentSessionId === sid && state.readerRequestSeq === reqSeq) {
        setStateBox("reader-state", `Failed loading additional steps: ${err.message}`, true);
      }
    } finally {
      if (state.currentSessionId === sid && state.readerRequestSeq === reqSeq) {
        state.readerLoadingMore = false;
        updateReaderMoreControls();
      }
    }
  }

  async function openSession(sessionId, focusSeq = null) {
    const reqSeq = ++state.readerRequestSeq;
    const normalizedSeq = focusSeq !== null && focusSeq !== undefined && !Number.isNaN(Number(focusSeq))
      ? Number(focusSeq)
      : null;
    state.currentSessionId = sessionId;
    state.focusSeq = normalizedSeq;
    state.readerTotalSteps = 0;
    state.readerBaseOffset = 0;
    state.readerLoadedSteps = 0;
    state.readerHasMore = false;
    state.readerLoadingMore = false;
    const nextHash = normalizedSeq !== null
      ? `#session=${encodeURIComponent(sessionId)}&seq=${encodeURIComponent(normalizedSeq)}`
      : `#session=${encodeURIComponent(sessionId)}`;
    if (window.location.hash !== nextHash) {
      history.replaceState(null, "", nextHash);
    }
    switchView("reader");
    const stepsEl = $("reader-steps");
    const ctxEl = $("reader-context");
    clear(stepsEl);
    clear(ctxEl);
    clear($("reader-badges"));
    $("reader-more").hidden = true;
    $("reader-heading").textContent = `Loading ${sessionId}…`;
    setStateBox("reader-state", "Loading transcript, subagents & linked commits…", false);

    try {
      const aroundParam = normalizedSeq !== null ? `&around_seq=${encodeURIComponent(normalizedSeq)}` : "";
      const data = await apiGet(`/api/sessions/${encodeURIComponent(sessionId)}?limit=400${aroundParam}`);
      if (state.currentSessionId !== sessionId || state.readerRequestSeq !== reqSeq) return;
      state.currentSessionData = data;
      setStateBox("reader-state", null, false);

      $("reader-heading").textContent = data.title || data.session_id;
      const rb = $("reader-badges");
      rb.appendChild(badge(data.agent, "ok"));
      if (data.source_id) rb.appendChild(badge(`${data.source_kind || "local"}:${data.source_id}`));
      if (data.model) rb.appendChild(badge(data.model));
      if (data.project) rb.appendChild(badge(data.project));
      if (data.git_branch) rb.appendChild(badge(`branch:${data.git_branch}`));
      (data.tags || []).forEach((t) => rb.appendChild(badge(`#${t}`)));

      if (data.parent_session_id) {
        const pPanel = el("section", "panel");
        pPanel.appendChild(el("h3", "", "Parent Session"));
        const pBtn = el("button", "btn-ghost", data.parent_session_id);
        pBtn.type = "button";
        pBtn.addEventListener("click", () => openSession(data.parent_session_id));
        pPanel.appendChild(pBtn);
        ctxEl.appendChild(pPanel);
      }

      if ((data.subagents || []).length) {
        const subPanel = el("section", "panel");
        subPanel.appendChild(el("h3", "", `Nested Subagent Runs (${data.subagents.length})`));
        const wrap = el("div", "badges");
        data.subagents.forEach((sub) => {
          const btn = el("button", "btn-ghost", `${sub.agent}: ${sub.title || sub.session_id.slice(0, 12)} (${sub.n_steps} steps)`);
          btn.type = "button";
          btn.addEventListener("click", () => openSession(sub.session_id));
          wrap.appendChild(btn);
        });
        subPanel.appendChild(wrap);
        ctxEl.appendChild(subPanel);
      }

      if ((data.commits || []).length) {
        const cPanel = el("section", "panel");
        cPanel.appendChild(el("h3", "", `Anchored Commits (${data.commits.length})`));
        data.commits.forEach((c) => {
          const row = el("div", "chips");
          row.appendChild(badge(`${c.commit_sha.slice(0, 8)} (${c.status})`, c.status === "reverted" ? "err" : "ok"));
          row.appendChild(sigBadge(c.signature_status));
          row.appendChild(el("span", "", `${c.subject} · agent:${c.agent_lines} human:${c.human_lines}`));
          cPanel.appendChild(row);
        });
        ctxEl.appendChild(cPanel);
      }

      if ((data.bookmarks || []).length) {
        const bPanel = el("section", "panel");
        bPanel.appendChild(el("h3", "", `Bookmarks (${data.bookmarks.length})`));
        data.bookmarks.forEach((bm) => {
          bPanel.appendChild(el("div", "muted", `[seq=${bm.seq ?? "-"}] ${bm.note}`));
        });
        ctxEl.appendChild(bPanel);
      }

      const steps = data.steps || [];
      state.readerTotalSteps = Number(data.total_steps ?? steps.length);
      state.readerBaseOffset = Number(data.offset ?? 0);
      state.readerLoadedSteps = steps.length;
      state.readerHasMore = Boolean(data.has_more);
      if (!steps.length) {
        setStateBox("reader-state", "No steps stored for this session.", false);
        updateReaderMoreControls();
        return;
      }

      appendStepCards(stepsEl, steps, normalizedSeq);
      updateReaderMoreControls();
      runFindInSession();
      if (normalizedSeq !== null) {
        const focusEl = Array.from(stepsEl.children).find((node) => node.dataset.seq === String(normalizedSeq));
        if (focusEl) {
          focusEl.scrollIntoView({ block: "center" });
        }
      }
    } catch (err) {
      if (state.currentSessionId === sessionId) {
        setStateBox("reader-state", `Failed to load session: ${err.message}`, true);
      }
    }
  }

  function highlightElementText(node, queryLower) {
    const raw = node.dataset.raw || node.textContent || "";
    clear(node);
    if (!queryLower) {
      node.textContent = raw;
      return 0;
    }
    const low = raw.toLowerCase();
    let idx = 0;
    let count = 0;
    while (true) {
      const pos = low.indexOf(queryLower, idx);
      if (pos === -1) break;
      if (pos > idx) node.appendChild(document.createTextNode(raw.slice(idx, pos)));
      const mark = el("mark", "hit", raw.slice(pos, pos + queryLower.length));
      node.appendChild(mark);
      state.findHits.push(mark);
      count += 1;
      idx = pos + queryLower.length;
    }
    if (idx < raw.length) node.appendChild(document.createTextNode(raw.slice(idx)));
    return count;
  }

  function formatFindLabel(base) {
    if (!state.readerHasMore) return base;
    return `${base} (searched ${state.readerLoadedSteps}/${state.readerTotalSteps} steps)`;
  }

  function runFindInSession() {
    const q = $("find-input").value.trim().toLowerCase();
    state.findHits = [];
    state.findCursor = -1;
    document.querySelectorAll("#reader-steps .step-card").forEach((c) => c.classList.remove("has-hit"));
    document.querySelectorAll("#reader-steps .searchable-text").forEach((node) => {
      const hits = highlightElementText(node, q);
      if (hits > 0) {
        const det = node.closest("details");
        if (det) det.open = true;
        const card = node.closest(".step-card");
        if (card) card.classList.add("has-hit");
      }
    });
    $("find-count").textContent = formatFindLabel(`${state.findHits.length} matches`);
    if (state.findHits.length) jumpFind(1);
  }

  function jumpFind(delta) {
    if (!state.findHits.length) return;
    if (state.findCursor >= 0 && state.findHits[state.findCursor]) {
      state.findHits[state.findCursor].classList.remove("current");
    }
    state.findCursor = (state.findCursor + delta + state.findHits.length) % state.findHits.length;
    const target = state.findHits[state.findCursor];
    target.classList.add("current");
    target.scrollIntoView({ block: "center" });
    $("find-count").textContent = formatFindLabel(`${state.findCursor + 1} / ${state.findHits.length}`);
  }

  // ---------------- 3. Analytics View ----------------

  function formatMetric(m, kind) {
    if (!m) return "-";
    if (m.status === "na") return `n/a (${m.reason})`;
    const v = Number(m.value);
    if (kind === "usd") return `$${v.toFixed(2)}`;
    if (kind === "pct") return `${(v * 100).toFixed(1)}%`;
    if (kind === "int") return String(Math.round(v));
    if (kind === "f1") return v.toFixed(1);
    return String(v);
  }

  function renderTimelineSvg(days) {
    const card = el("section", "panel svg-panel");
    card.appendChild(el("h3", "", "Daily Tokens & List-Price Cost (recent days)"));
    if (!days.length) {
      card.appendChild(el("p", "muted", "No timeline data for selected window."));
      return card;
    }
    const grouped = new Map();
    days.forEach((d) => {
      const prev = grouped.get(d.day_utc) || { day: d.day_utc, tokens: 0, cost: 0 };
      prev.tokens += Number(d.tokens || 0);
      prev.cost += Number(d.estimated_cost_usd || 0);
      grouped.set(d.day_utc, prev);
    });
    const list = Array.from(grouped.values()).sort((a, b) => a.day.localeCompare(b.day)).slice(-20);
    const maxTok = Math.max(1, ...list.map((d) => d.tokens));
    const svgNS = "http://www.w3.org/2000/svg";
    const w = 640;
    const h = 180;
    const svg = document.createElementNS(svgNS, "svg");
    svg.setAttribute("viewBox", `0 0 ${w} ${h}`);
    const bw = Math.max(10, Math.floor((w - 20) / list.length) - 4);

    list.forEach((d, idx) => {
      const bh = Math.max(4, Math.round((d.tokens / maxTok) * (h - 38)));
      const x = 12 + idx * (bw + 4);
      const y = h - 22 - bh;
      const rect = document.createElementNS(svgNS, "rect");
      rect.setAttribute("x", String(x));
      rect.setAttribute("y", String(y));
      rect.setAttribute("width", String(bw));
      rect.setAttribute("height", String(bh));
      rect.setAttribute("rx", "3");
      rect.setAttribute("fill", "currentColor");
      rect.setAttribute("opacity", "0.75");
      const title = document.createElementNS(svgNS, "title");
      title.textContent = `${d.day}: ${d.tokens.toLocaleString()} tok ($${d.cost.toFixed(2)})`;
      rect.appendChild(title);
      svg.appendChild(rect);
    });
    card.appendChild(svg);
    return card;
  }

  function renderHeatmap(cells) {
    const card = el("section", "panel");
    card.appendChild(el("h3", "", "Weekly Activity Heatmap (UTC Weekday x Hour)"));
    const dayNames = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    const grid = new Map();
    let maxSteps = 1;
    cells.forEach((c) => {
      const key = `${c.weekday_mon0}:${c.hour_utc}`;
      const tot = (grid.get(key) || 0) + Number(c.steps || 0);
      grid.set(key, tot);
      if (tot > maxSteps) maxSteps = tot;
    });

    const wrap = el("div", "heatmap");
    wrap.appendChild(el("div", "muted", ""));
    for (let hr = 0; hr < 24; hr += 1) wrap.appendChild(el("div", "muted", String(hr)));
    for (let dow = 0; dow < 7; dow += 1) {
      wrap.appendChild(el("div", "muted", dayNames[dow]));
      for (let hr = 0; hr < 24; hr += 1) {
        const v = grid.get(`${dow}:${hr}`) || 0;
        const cell = el("div", "heat-cell");
        if (v > 0) {
          const alpha = (0.18 + 0.82 * (v / maxSteps)).toFixed(2);
          cell.style.background = `oklch(0.62 0.16 235 / ${alpha})`;
        }
        cell.title = `${dayNames[dow]} ${String(hr).padStart(2, "0")}:00 UTC — ${v} steps`;
        wrap.appendChild(cell);
      }
    }
    card.appendChild(wrap);
    return card;
  }

  async function loadAnalytics() {
    setStateBox("analytics-state", "Computing analytics…", false);
    const kpis = $("analytics-kpis");
    const charts = $("analytics-charts");
    const tables = $("analytics-tables");
    clear(kpis);
    clear(charts);
    clear(tables);

    const params = new URLSearchParams();
    params.set("days", $("a-days").value);
    if ($("a-agent").value) params.set("agent", $("a-agent").value);
    if ($("a-source").value) params.set("source_id", $("a-source").value);

    try {
      const r = await apiGet(`/api/analytics?${params.toString()}`);
      setStateBox("analytics-state", null, false);
      $("pricing-disclaimer").textContent = r.pricing_note;

      [
        ["Sessions", String(r.total_sessions)],
        ["List-Price Est.", `$${Number(r.cost_summary.estimated_cost_usd || 0).toFixed(2)}`],
        ["Overall Cache Hit", formatMetric(r.cache_hit.overall, "pct")],
        ["Priced / Unpriced Steps", `${r.cost_summary.priced_steps} / ${r.cost_summary.unpriced_steps}`],
      ].forEach(([label, val]) => {
        const box = el("div", "kpi");
        box.appendChild(el("div", "muted", label));
        box.appendChild(el("div", "val", val));
        kpis.appendChild(box);
      });

      charts.appendChild(renderTimelineSvg(r.daily_timeline || []));
      charts.appendChild(renderHeatmap(r.hourly_heatmap || []));

      const scCard = el("section", "panel table-wrap");
      scCard.appendChild(el("h3", "", "Per-Agent Efficiency Scorecard"));
      const tbl = el("table");
      const thead = tbl.createTHead().insertRow();
      ["Agent", "Sessions", "Turns", "Total Tokens", "List-Price Cost", "Tok/Resp", "Cache Hit", "Tool Err", "Interrupts", "Subagent"].forEach((h) => {
        thead.appendChild(el("th", "", h));
      });
      const tbody = tbl.createTBody();
      (r.scorecard || []).forEach((row) => {
        const tr = tbody.insertRow();
        [
          row.agent,
          row.sessions,
          row.assistant_turns,
          formatMetric(row.total_tokens, "int"),
          formatMetric(row.list_price_cost_usd, "usd"),
          formatMetric(row.tokens_per_response, "f1"),
          formatMetric(row.cache_hit_ratio, "pct"),
          formatMetric(row.tool_error_rate, "pct"),
          formatMetric(row.interrupts, "int"),
          formatMetric(row.subagent_usage_rate, "pct"),
        ].forEach((val) => tr.insertCell().textContent = String(val));
      });
      scCard.appendChild(tbl);
      tables.appendChild(scCard);

      if ((r.mcp_usage || []).length || (r.incidents || []).length) {
        const rowWrap = el("div", "two-col");
        const mcpCard = el("section", "panel table-wrap");
        mcpCard.appendChild(el("h3", "", "Top MCP Usage"));
        const mt = el("table");
        const mh = mt.createTHead().insertRow();
        ["Agent", "Server", "Tool", "Calls", "Errors"].forEach((h) => mh.appendChild(el("th", "", h)));
        const mb = mt.createTBody();
        (r.mcp_usage || []).slice(0, 15).forEach((m) => {
          const tr = mb.insertRow();
          [m.agent, m.server, m.tool, m.calls, m.errors].forEach((v) => tr.insertCell().textContent = String(v));
        });
        mcpCard.appendChild(mt);
        rowWrap.appendChild(mcpCard);

        const incCard = el("section", "panel table-wrap");
        incCard.appendChild(el("h3", "", "Bounded Incidents (No Raw Text)"));
        const it = el("table");
        const ih = it.createTHead().insertRow();
        ["Category", "Tool", "Occurrences", "Sessions"].forEach((h) => ih.appendChild(el("th", "", h)));
        const ib = it.createTBody();
        (r.incidents || []).slice(0, 15).forEach((inc) => {
          const tr = ib.insertRow();
          [inc.category, inc.raw_tool, inc.occurrences, inc.affected_sessions].forEach((v) => tr.insertCell().textContent = String(v));
        });
        incCard.appendChild(it);
        rowWrap.appendChild(incCard);
        tables.appendChild(rowWrap);
      }
    } catch (err) {
      setStateBox("analytics-state", `Failed to compute analytics: ${err.message}`, true);
    }
  }

  // ---------------- 4. File-History Graph View ----------------

  async function loadFilePicker() {
    const picker = $("fg-picker");
    clear(picker);
    try {
      const q = $("fg-path").value.trim();
      const data = await apiGet(`/api/files?q=${encodeURIComponent(q)}&limit=18`);
      const files = data.files || [];
      if (!files.length) return;
      files.forEach((f) => {
        const btn = el("button", "btn-ghost", `${f.path} (${f.touches} touches · ${f.commits} commits)`);
        btn.type = "button";
        btn.addEventListener("click", () => {
          $("fg-path").value = f.path;
          loadFileHistoryGraph(f.path);
        });
        picker.appendChild(btn);
      });
      if (!$("fg-path").value.trim() && files[0]) {
        $("fg-path").value = files[0].path;
        loadFileHistoryGraph(files[0].path);
      }
    } catch (err) {
      setStateBox("fg-state", `Failed loading file list: ${err.message}`, true);
    }
  }

  async function loadFileHistoryGraph(path) {
    const targetPath = (path || $("fg-path").value).trim();
    const svgWrap = $("fg-svg-wrap");
    const details = $("fg-details");
    clear(svgWrap);
    clear(details);
    svgWrap.hidden = true;
    if (!targetPath) {
      setStateBox("fg-state", "Choose or enter a file path above to inspect its cross-agent history graph.", false);
      return;
    }
    setStateBox("fg-state", `Loading file-history graph for ${targetPath}…`, false);

    try {
      const data = await apiGet(`/api/file-history?path=${encodeURIComponent(targetPath)}&limit=60`);
      const touches = data.touches || [];
      if (!touches.length) {
        setStateBox("fg-state", `No touches recorded for '${targetPath}'.`, false);
        return;
      }
      setStateBox("fg-state", null, false);

      // Build interactive SVG: Agents -> Sessions -> Anchored Commits
      const agents = Array.from(new Set(touches.map((t) => t.agent)));
      const sessions = [];
      const sessMap = new Map();
      touches.forEach((t) => {
        const existing = sessMap.get(t.session_id);
        if (!existing) {
          const entry = {
            id: t.session_id,
            agent: t.agent,
            label: `${t.agent}: ${t.session_id.slice(0, 12)}`,
            step_seq: t.step_seq ?? null,
          };
          sessMap.set(t.session_id, entry);
          sessions.push(entry);
        } else if (existing.step_seq === null && t.step_seq !== null && t.step_seq !== undefined) {
          existing.step_seq = t.step_seq;
        }
      });
      const commits = [];
      const comSeen = new Set();
      touches.forEach((t) => {
        if (t.commit_sha && !comSeen.has(t.commit_sha)) {
          comSeen.add(t.commit_sha);
          commits.push({
            sha: t.commit_sha,
            status: t.commit_status || "landed",
            signature_status: t.commit_signature_status || "unsigned",
            subject: t.commit_subject || "",
            session_id: t.session_id,
          });
        }
      });

      const rows = Math.max(agents.length, sessions.length, commits.length, 1);
      const h = Math.max(180, rows * 52 + 44);
      const w = 980;
      const svgNS = "http://www.w3.org/2000/svg";
      const svg = document.createElementNS(svgNS, "svg");
      svg.setAttribute("viewBox", `0 0 ${w} ${h}`);

      const addLabel = (x, y, txt) => {
        const t = document.createElementNS(svgNS, "text");
        t.setAttribute("x", String(x));
        t.setAttribute("y", String(y));
        t.setAttribute("fill", "currentColor");
        t.setAttribute("font-size", "12");
        t.setAttribute("font-weight", "700");
        t.textContent = txt;
        svg.appendChild(t);
      };
      addLabel(20, 20, "Agents");
      addLabel(290, 20, "Sessions (click to inspect)");
      addLabel(660, 20, "Anchored Commits");

      const agentPos = new Map();
      agents.forEach((a, i) => {
        const y = 40 + i * 48;
        agentPos.set(a, { x: 200, y: y + 15 });
        const g = document.createElementNS(svgNS, "g");
        const r = document.createElementNS(svgNS, "rect");
        r.setAttribute("x", "20");
        r.setAttribute("y", String(y));
        r.setAttribute("width", "180");
        r.setAttribute("height", "30");
        r.setAttribute("rx", "6");
        r.setAttribute("fill", "oklch(0.55 0.14 240 / 0.18)");
        r.setAttribute("stroke", "oklch(0.58 0.15 240)");
        const tx = document.createElementNS(svgNS, "text");
        tx.setAttribute("x", "32");
        tx.setAttribute("y", String(y + 19));
        tx.setAttribute("fill", "currentColor");
        tx.setAttribute("font-size", "12");
        tx.textContent = a;
        g.append(r, tx);
        svg.appendChild(g);
      });

      const sessPos = new Map();
      sessions.slice(0, 18).forEach((s, i) => {
        const y = 40 + i * 48;
        sessPos.set(s.id, { inX: 290, outX: 570, y: y + 15 });
        const aP = agentPos.get(s.agent);
        if (aP) {
          const line = document.createElementNS(svgNS, "path");
          line.setAttribute("d", `M ${aP.x} ${aP.y} C 245 ${aP.y}, 245 ${y + 15}, 290 ${y + 15}`);
          line.setAttribute("fill", "none");
          line.setAttribute("stroke", "currentColor");
          line.setAttribute("opacity", "0.35");
          svg.appendChild(line);
        }
        const g = document.createElementNS(svgNS, "g");
        g.style.cursor = "pointer";
        g.addEventListener("click", () => openSession(s.id, s.step_seq));
        const r = document.createElementNS(svgNS, "rect");
        r.setAttribute("x", "290");
        r.setAttribute("y", String(y));
        r.setAttribute("width", "280");
        r.setAttribute("height", "30");
        r.setAttribute("rx", "6");
        r.setAttribute("fill", "oklch(0.6 0.12 160 / 0.16)");
        r.setAttribute("stroke", "oklch(0.62 0.14 160)");
        const tx = document.createElementNS(svgNS, "text");
        tx.setAttribute("x", "302");
        tx.setAttribute("y", String(y + 19));
        tx.setAttribute("fill", "currentColor");
        tx.setAttribute("font-size", "12");
        tx.textContent = s.label;
        g.append(r, tx);
        svg.appendChild(g);
      });

      commits.slice(0, 18).forEach((c, i) => {
        const y = 40 + i * 48;
        const sP = sessPos.get(c.session_id);
        if (sP) {
          const line = document.createElementNS(svgNS, "path");
          line.setAttribute("d", `M ${sP.outX} ${sP.y} C 615 ${sP.y}, 615 ${y + 15}, 660 ${y + 15}`);
          line.setAttribute("fill", "none");
          line.setAttribute("stroke", c.status === "reverted" ? "oklch(0.62 0.18 25)" : "oklch(0.62 0.15 150)");
          line.setAttribute("stroke-width", "1.8");
          svg.appendChild(line);
        }
        const r = document.createElementNS(svgNS, "rect");
        r.setAttribute("x", "660");
        r.setAttribute("y", String(y));
        r.setAttribute("width", "300");
        r.setAttribute("height", "30");
        r.setAttribute("rx", "6");
        r.setAttribute("fill", c.status === "reverted" ? "oklch(0.62 0.18 25 / 0.16)" : "oklch(0.62 0.15 150 / 0.16)");
        r.setAttribute("stroke", c.status === "reverted" ? "oklch(0.62 0.18 25)" : "oklch(0.62 0.15 150)");
        const tx = document.createElementNS(svgNS, "text");
        tx.setAttribute("x", "670");
        tx.setAttribute("y", String(y + 19));
        tx.setAttribute("fill", "currentColor");
        tx.setAttribute("font-size", "12");
        const sigTag = c.signature_status === "verified"
          ? "✓"
          : c.signature_status === "invalid_signature"
            ? "!"
            : c.signature_status === "untrusted_key"
              ? "?"
              : "";
        tx.textContent = `${c.sha.slice(0, 8)} [${c.status}${sigTag ? ` ${sigTag}` : ""}] ${c.subject.slice(0, 24)}`;
        svg.append(r, tx);
      });

      svgWrap.appendChild(svg);
      svgWrap.hidden = false;

      const tPanel = el("section", "panel table-wrap");
      const headRow = el("div", "live-item-head");
      headRow.appendChild(el("h3", "", `Touches & Linked Commits (${touches.length})`));
      const blameJump = el("button", "btn-ghost", "Blame →");
      blameJump.type = "button";
      blameJump.addEventListener("click", () => openBlame(targetPath));
      headRow.appendChild(blameJump);
      tPanel.appendChild(headRow);
      const tbl = el("table");
      const th = tbl.createTHead().insertRow();
      ["When", "Agent", "Op / Fidelity", "Session", "Commit & Attribution"].forEach((col) => th.appendChild(el("th", "", col)));
      const tb = tbl.createTBody();
      touches.forEach((t) => {
        const tr = tb.insertRow();
        tr.insertCell().textContent = t.ts || "-";
        tr.insertCell().appendChild(badge(t.agent));
        tr.insertCell().textContent = `${t.op} (${t.fidelity})`;
        const btnText = t.step_seq !== null && t.step_seq !== undefined
          ? `${t.session_id.slice(0, 14)} #${t.step_seq}`
          : t.session_id.slice(0, 16);
        const sBtn = el("button", "btn-ghost", btnText);
        sBtn.type = "button";
        sBtn.addEventListener("click", () => openSession(t.session_id, t.step_seq ?? null));
        tr.insertCell().appendChild(sBtn);

        const cCell = tr.insertCell();
        if (t.commit_sha) {
          cCell.appendChild(badge(`${t.commit_sha.slice(0, 8)} (${t.commit_status})`, t.commit_status === "reverted" ? "err" : "ok"));
          cCell.appendChild(document.createTextNode(" "));
          cCell.appendChild(sigBadge(t.commit_signature_status));
          cCell.appendChild(document.createTextNode(` ${t.commit_subject || ""} [agent:${t.agent_lines ?? 0} human:${t.human_lines ?? 0}]`));
          if (t.diff_preview) {
            const det = el("details");
            det.appendChild(el("summary", "", "Diff preview"));
            det.appendChild(el("pre", "", t.diff_preview));
            cCell.appendChild(det);
          }
        } else {
          cCell.textContent = "-";
        }
      });
      tPanel.appendChild(tbl);
      details.appendChild(tPanel);
    } catch (err) {
      setStateBox("fg-state", `Failed loading file history: ${err.message}`, true);
    }
  }

  // ---------------- 4b. AI + Human Git Blame View ----------------

  async function loadBlamePicker() {
    const picker = $("blame-picker");
    clear(picker);
    try {
      const data = await apiGet("/api/files?limit=12");
      (data.files || []).forEach((f) => {
        const btn = el("button", "btn-ghost", f.path);
        btn.type = "button";
        btn.addEventListener("click", () => {
          $("blame-path").value = f.path;
          loadBlame();
        });
        picker.appendChild(btn);
      });
    } catch (_) {}
  }

  function openBlame(path) {
    $("blame-path").value = path;
    switchView("blame");
    loadBlame();
  }

  async function loadBlame() {
    const reqSeq = ++state.blameRequestSeq;
    const targetPath = $("blame-path").value.trim();
    const kpis = $("blame-kpis");
    const tableWrap = $("blame-table");
    clear(kpis);
    clear(tableWrap);
    if (!targetPath) {
      setStateBox("blame-state", "Enter a file path inside an indexed repository to run AI + human git blame.", false);
      return;
    }
    setStateBox("blame-state", `Running git blame on ${targetPath}…`, false);

    const params = new URLSearchParams();
    params.set("path", targetPath);
    if ($("blame-start").value.trim()) params.set("start_line", $("blame-start").value.trim());
    if ($("blame-end").value.trim()) params.set("end_line", $("blame-end").value.trim());
    if ($("blame-pubkey").value.trim()) params.set("pubkey", $("blame-pubkey").value.trim());

    try {
      const r = await apiGet(`/api/blame?${params.toString()}`);
      if (reqSeq !== state.blameRequestSeq) return;
      clear(kpis);
      clear(tableWrap);
      setStateBox("blame-state", r.truncated ? `Showing first ${r.shown_lines} of ${r.total_lines} lines (narrow Start/End line to inspect more).` : null, false);

      [
        ["Total Lines", String(r.total_lines)],
        ["Agent Lines", String(r.agent_lines)],
        ["Human Lines", String(r.human_lines)],
        ["Ed25519 Verified", String(r.verified_lines)],
        ["Unsigned Lines", String(r.unsigned_lines)],
      ].forEach(([label, val]) => {
        const box = el("div", "kpi");
        box.appendChild(el("div", "muted", label));
        box.appendChild(el("div", "val", val));
        kpis.appendChild(box);
      });

      const lines = r.lines || [];
      if (!lines.length) {
        setStateBox("blame-state", "No blame lines returned for that file/range.", false);
        return;
      }

      const panel = el("section", "panel table-wrap");
      panel.appendChild(el("h3", "", `${r.file} (${r.repo_root})`));
      const tbl = el("table", "blame-table");
      const th = tbl.createTHead().insertRow();
      ["#", "Author", "Attribution", "Signature", "Session", "Code"].forEach((col) => th.appendChild(el("th", "", col)));
      const tb = tbl.createTBody();
      lines.forEach((ln) => {
        const tr = tb.insertRow();
        tr.className = ln.author_kind === "agent"
          ? "blame-agent"
          : ln.author_kind === "unknown"
            ? "blame-unknown"
            : "blame-human";
        tr.insertCell().className = "blame-line-num";
        tr.cells[0].textContent = String(ln.line_number);
        tr.insertCell().textContent = `${ln.commit_sha.slice(0, 7)} · ${ln.git_author}`;
        const attrCell = tr.insertCell();
        const kindLabel = ln.author_kind === "agent" && ln.agent
          ? `${ln.agent}${ln.model ? ` (${ln.model})` : ""}`
          : ln.author_kind;
        attrCell.appendChild(badge(kindLabel, ln.author_kind === "agent" ? "ok" : ln.author_kind === "unknown" ? "warn" : "muted"));
        tr.insertCell().appendChild(sigBadge(ln.signature_status));
        const sessCell = tr.insertCell();
        if (ln.session_id) {
          const sBtn = el("button", "btn-ghost", ln.session_id.slice(0, 12));
          sBtn.type = "button";
          sBtn.addEventListener("click", () => openSession(ln.session_id));
          sessCell.appendChild(sBtn);
          if (ln.prompt_preview) sessCell.title = ln.prompt_preview;
        } else {
          sessCell.textContent = "-";
        }
        const codeCell = tr.insertCell();
        codeCell.appendChild(el("pre", "blame-code", ln.text));
      });
      panel.appendChild(tbl);
      tableWrap.appendChild(panel);
    } catch (err) {
      if (reqSeq !== state.blameRequestSeq) return;
      setStateBox("blame-state", `Failed loading blame: ${err.message}`, true);
    }
  }

  // ---------------- 4c. Lessons Lifecycle View ----------------

  async function loadLessons() {
    const reqSeq = ++state.lessonsRequestSeq;
    const kpis = $("lessons-kpis");
    const list = $("lessons-list");
    clear(kpis);
    clear(list);
    setStateBox("lessons-state", "Loading experiential lessons…", false);

    const params = new URLSearchParams();
    if ($("l-q").value.trim()) params.set("q", $("l-q").value.trim());
    const stVal = $("l-state").value;
    if (stVal === "all") {
      params.set("include_deprecated", "true");
    } else if (stVal) {
      params.set("state", stVal);
    }
    if ($("l-project").value) params.set("project", $("l-project").value);
    params.set("limit", "100");

    try {
      const data = await apiGet(`/api/lessons?${params.toString()}`);
      if (reqSeq !== state.lessonsRequestSeq) return;
      clear(kpis);
      clear(list);
      [
        ["Total Shown", String(data.total)],
        ["Verified", String(data.verified)],
        ["Candidates", String(data.candidate)],
        ["Deprecated", String(data.deprecated)],
      ].forEach(([label, val]) => {
        const box = el("div", "kpi");
        box.appendChild(el("div", "muted", label));
        box.appendChild(el("div", "val", val));
        kpis.appendChild(box);
      });

      const items = data.candidates || [];
      if (!items.length) {
        setStateBox("lessons-state", "No experiential lessons matched those filters.", false);
        return;
      }
      setStateBox("lessons-state", null, false);

      items.forEach((c) => {
        const card = el("article", "card");
        card.appendChild(el("div", "card-title", c.title));
        const badges = el("div", "badges");
        const stTone = c.lifecycle_state === "verified" ? "ok" : c.lifecycle_state === "deprecated" ? "err" : "warn";
        badges.appendChild(badge(c.lifecycle_state, stTone));
        badges.appendChild(badge(c.source_kind));
        if (c.agent) badges.appendChild(badge(c.agent));
        if (c.project) badges.appendChild(badge(c.project));
        card.appendChild(badges);
        card.appendChild(el("p", "lesson-body", c.lesson));
        if (c.state_note) card.appendChild(el("div", "muted", `Note: ${c.state_note}`));
        if ((c.files || []).length) {
          card.appendChild(el("div", "muted", `Files: ${c.files.slice(0, 6).join(", ")}`));
        }
        if (c.session_id) {
          const sBtn = el("button", "btn-ghost", `Open session ${c.session_id.slice(0, 12)} →`);
          sBtn.type = "button";
          sBtn.addEventListener("click", () => openSession(c.session_id));
          card.appendChild(sBtn);
        }
        list.appendChild(card);
      });
    } catch (err) {
      if (reqSeq !== state.lessonsRequestSeq) return;
      setStateBox("lessons-state", `Failed loading lessons: ${err.message}`, true);
    }
  }

  // ---------------- 4d. Skills Inventory View ----------------

  async function loadSkills() {
    const reqSeq = ++state.skillsRequestSeq;
    const kpis = $("skills-kpis");
    const tables = $("skills-tables");
    clear(kpis);
    clear(tables);
    setStateBox("skills-state", "Scanning installed skills & usage…", false);

    const params = new URLSearchParams();
    if ($("sk-q").value.trim()) params.set("q", $("sk-q").value.trim());
    if ($("sk-filter").value) params.set("filter", $("sk-filter").value);
    if ($("sk-agent").value) params.set("agent", $("sk-agent").value);

    try {
      const data = await apiGet(`/api/skills?${params.toString()}`);
      if (reqSeq !== state.skillsRequestSeq) return;
      clear(kpis);
      clear(tables);
      const sm = data.summary || {};
      [
        ["Installed", String(sm.total_installed ?? 0)],
        ["Unused", String(sm.total_unused ?? 0)],
        ["Missing Invoked", String(sm.total_missing ?? 0)],
        ["Model-Pinned", String(sm.total_model_pinned ?? 0)],
        ["Symlinks Collapsed", String(sm.total_symlinks_collapsed ?? 0)],
      ].forEach(([label, val]) => {
        const box = el("div", "kpi");
        box.appendChild(el("div", "muted", label));
        box.appendChild(el("div", "val", val));
        kpis.appendChild(box);
      });

      const installed = data.installed_skills || [];
      const missing = data.missing_skills || [];
      if (!installed.length && !missing.length) {
        setStateBox("skills-state", "No skills matched those filters.", false);
        return;
      }
      setStateBox("skills-state", null, false);

      if (installed.length) {
        const panel = el("section", "panel table-wrap");
        panel.appendChild(el("h3", "", `Installed Skills (${installed.length})`));
        const tbl = el("table");
        const th = tbl.createTHead().insertRow();
        ["Skill", "Plugin", "Model Pin", "Calls", "Sessions", "Agents", "Last Used"].forEach((col) => th.appendChild(el("th", "", col)));
        const tb = tbl.createTBody();
        installed.forEach((sk) => {
          const tr = tb.insertRow();
          tr.insertCell().textContent = sk.name;
          tr.insertCell().textContent = sk.plugin || "-";
          const pinCell = tr.insertCell();
          if (sk.pinned_model) pinCell.appendChild(badge(sk.pinned_model, "warn"));
          else pinCell.textContent = "-";
          tr.insertCell().textContent = String(sk.invocation_count);
          tr.insertCell().textContent = String(sk.session_count);
          tr.insertCell().textContent = (sk.agents_used.length ? sk.agents_used : sk.shared_agents).join(", ") || "-";
          tr.insertCell().textContent = sk.last_used_at || "-";
        });
        panel.appendChild(tbl);
        tables.appendChild(panel);
      }

      if (missing.length) {
        const mPanel = el("section", "panel table-wrap");
        mPanel.appendChild(el("h3", "", `Missing Skills (Invoked in transcripts, not found on disk: ${missing.length})`));
        const tbl = el("table");
        const th = tbl.createTHead().insertRow();
        ["Skill", "Calls", "Sessions", "Agents", "Last Used"].forEach((col) => th.appendChild(el("th", "", col)));
        const tb = tbl.createTBody();
        missing.forEach((sk) => {
          const tr = tb.insertRow();
          tr.insertCell().appendChild(badge(sk.name, "err"));
          tr.insertCell().textContent = String(sk.invocation_count);
          tr.insertCell().textContent = String(sk.session_count);
          tr.insertCell().textContent = (sk.agents_used || []).join(", ") || "-";
          tr.insertCell().textContent = sk.last_used_at || "-";
        });
        mPanel.appendChild(tbl);
        tables.appendChild(mPanel);
      }
    } catch (err) {
      if (reqSeq !== state.skillsRequestSeq) return;
      setStateBox("skills-state", `Failed loading skills inventory: ${err.message}`, true);
    }
  }

  // ---------------- 5. Live Session Tail (SSE) ----------------

  function setLiveStatus(text, isLive) {
    const pill = $("live-status");
    pill.textContent = text;
    pill.classList.toggle("is-live", Boolean(isLive));
    $("btn-live-toggle").textContent = isLive ? "Disconnect" : "Connect";
  }

  function renderLiveFeed() {
    const feed = $("live-feed");
    clear(feed);
    if (!state.liveItems.length) {
      if (state.liveConnected) {
        setStateBox("live-state", "Connected. Waiting for new matching session steps…", false);
      }
      return;
    }
    setStateBox("live-state", null, false);
    state.liveItems
      .slice()
      .reverse()
      .forEach((item) => {
        const card = el("article", `step-card ${item.role === "user" ? "role-user" : item.role === "assistant" ? "role-assistant" : ""}`);
        const top = el("div", "live-item-head");
        const chips = el("div", "chips");
        chips.appendChild(badge(item.agent, "ok"));
        chips.appendChild(badge(`#${item.seq} ${item.role}`));
        chips.appendChild(badge(item.kind));
        if (item.ts) chips.appendChild(badge(item.ts));
        if (item.input_tokens !== null && item.input_tokens !== undefined) {
          chips.appendChild(badge(`in:${item.input_tokens}`));
        }
        if (item.output_tokens !== null && item.output_tokens !== undefined) {
          chips.appendChild(badge(`out:${item.output_tokens}`));
        }
        top.appendChild(chips);
        const jumpBtn = el("button", "btn-ghost", "Jump to step →");
        jumpBtn.type = "button";
        jumpBtn.addEventListener("click", () => openSession(item.session_id, item.seq));
        top.appendChild(jumpBtn);
        card.appendChild(top);
        const titleLine = item.session_title
          ? `${item.session_title} (${item.session_id.slice(0, 12)})`
          : item.session_id;
        card.appendChild(el("div", "muted", titleLine));
        if (item.preview) {
          card.appendChild(el("pre", "", item.preview));
        }
        feed.appendChild(card);
      });
  }

  function handleLiveSseEvent(eventName, dataText) {
    if (!dataText) return;
    let payload = null;
    try {
      payload = JSON.parse(dataText);
    } catch (_) {
      return;
    }
    if (eventName === "error") {
      setStateBox("live-state", payload.error || "Live stream error", true);
      return;
    }
    if (eventName === "snapshot") {
      state.liveLatestRowid = payload.latest_rowid ?? null;
      state.liveItems = (payload.items || []).slice(-200);
      state.liveSeenIds = new Set(state.liveItems.map((it) => it.step_id));
      renderLiveFeed();
      return;
    }
    if (eventName === "steps") {
      state.liveLatestRowid = payload.latest_rowid ?? state.liveLatestRowid;
      const incoming = (payload.items || []).filter((it) => {
        if (!it || !it.step_id || state.liveSeenIds.has(it.step_id)) return false;
        state.liveSeenIds.add(it.step_id);
        return true;
      });
      if (incoming.length) {
        state.liveItems = state.liveItems.concat(incoming).slice(-200);
        if (state.liveSeenIds.size > 4000) {
          state.liveSeenIds = new Set(state.liveItems.map((it) => it.step_id));
        }
        renderLiveFeed();
      }
    }
  }

  function stopLiveTail() {
    if (state.liveAbort) {
      state.liveAbort.abort();
      state.liveAbort = null;
    }
    state.liveConnected = false;
    setLiveStatus("Disconnected", false);
  }

  async function startLiveTail(retried) {
    stopLiveTail();
    const ctrl = new AbortController();
    state.liveAbort = ctrl;
    setLiveStatus("Connecting…", true);
    setStateBox("live-state", "Connecting to read-only SSE live stream…", false);

    const params = new URLSearchParams();
    if ($("live-agent").value) params.set("agent", $("live-agent").value);
    if ($("live-session").value.trim()) params.set("session_id", $("live-session").value.trim());
    params.set("limit", "40");
    params.set("poll_ms", "1500");

    const headers = { Accept: "text/event-stream" };
    if (state.authToken) headers["X-Agent-Graph-Token"] = state.authToken;

    try {
      const res = await fetch(`/api/live?${params.toString()}`, {
        headers,
        signal: ctrl.signal,
      });
      if (res.status === 401 && !retried) {
        const entered = window.prompt("Authentication required. Enter agent-graph UI token:");
        if (entered && entered.trim()) {
          state.authToken = entered.trim();
          sessionStorage.setItem("ag_ui_token", state.authToken);
          return startLiveTail(true);
        }
      }
      if (!res.ok || !res.body) {
        throw new Error(`HTTP ${res.status}`);
      }
      state.liveConnected = true;
      setLiveStatus("Live", true);

      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buf = "";
      while (state.liveAbort === ctrl) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        buf = buf.replace(/\r\n/g, "\n");
        let sep;
        while ((sep = buf.indexOf("\n\n")) !== -1) {
          const rawEvent = buf.slice(0, sep);
          buf = buf.slice(sep + 2);
          let evtName = "message";
          const dataLines = [];
          rawEvent.split("\n").forEach((line) => {
            if (!line || line.startsWith(":")) return;
            if (line.startsWith("event:")) {
              evtName = line.slice(6).trim();
            } else if (line.startsWith("data:")) {
              dataLines.push(line.slice(5).trimStart());
            }
          });
          if (dataLines.length) {
            handleLiveSseEvent(evtName, dataLines.join("\n"));
          }
        }
      }
      if (state.liveAbort === ctrl) {
        state.liveAbort = null;
        state.liveConnected = false;
        setLiveStatus("Disconnected", false);
      }
    } catch (err) {
      if (err && err.name === "AbortError") return;
      if (state.liveAbort === ctrl) {
        state.liveAbort = null;
        state.liveConnected = false;
        setLiveStatus("Disconnected", false);
        setStateBox("live-state", `Live stream disconnected: ${err.message}`, true);
      }
    }
  }

  function parseHashTarget() {
    const raw = (window.location.hash || "").replace(/^#/, "");
    if (!raw) return null;
    const params = new URLSearchParams(raw);
    const sid = params.get("session");
    if (!sid) return null;
    const seqRaw = params.get("seq");
    const seq = seqRaw !== null && seqRaw !== "" && !Number.isNaN(Number(seqRaw)) ? Number(seqRaw) : null;
    return { sessionId: sid, seq };
  }

  // ---------------- Event Wiring ----------------

  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });
  $("btn-apply-filters").addEventListener("click", loadSessions);
  $("f-q").addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") loadSessions();
  });
  $("btn-back-browser").addEventListener("click", () => switchView("browser"));
  $("find-input").addEventListener("input", runFindInSession);
  $("btn-find-prev").addEventListener("click", () => jumpFind(-1));
  $("btn-find-next").addEventListener("click", () => jumpFind(1));
  $("btn-expand-all").addEventListener("click", () => {
    document.querySelectorAll("#reader-steps details").forEach((d) => { d.open = true; });
  });
  $("btn-collapse-all").addEventListener("click", () => {
    document.querySelectorAll("#reader-steps details").forEach((d) => { d.open = false; });
  });
  $("btn-load-start").addEventListener("click", () => {
    if (state.currentSessionId) openSession(state.currentSessionId, null);
  });
  $("btn-load-more").addEventListener("click", () => loadMoreSteps(false));
  $("btn-load-all").addEventListener("click", () => loadMoreSteps(true));
  $("btn-load-analytics").addEventListener("click", loadAnalytics);
  $("btn-fg-search").addEventListener("click", () => loadFileHistoryGraph());
  $("fg-path").addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") loadFileHistoryGraph();
  });
  $("btn-blame-run").addEventListener("click", loadBlame);
  $("blame-path").addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") loadBlame();
  });
  $("btn-load-lessons").addEventListener("click", loadLessons);
  $("l-q").addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") loadLessons();
  });
  $("btn-load-skills").addEventListener("click", loadSkills);
  $("sk-q").addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") loadSkills();
  });
  $("btn-live-toggle").addEventListener("click", () => {
    if (state.liveConnected || state.liveAbort) stopLiveTail();
    else startLiveTail();
  });
  $("btn-live-clear").addEventListener("click", () => {
    state.liveItems = [];
    renderLiveFeed();
  });
  $("live-agent").addEventListener("change", () => {
    if (state.liveConnected || state.liveAbort) startLiveTail();
  });
  $("live-session").addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") startLiveTail();
  });
  window.addEventListener("hashchange", () => {
    const target = parseHashTarget();
    if (target) openSession(target.sessionId, target.seq);
  });

  loadOverview().then(() => {
    loadSessions();
    const target = parseHashTarget();
    if (target) openSession(target.sessionId, target.seq);
  });
})();
