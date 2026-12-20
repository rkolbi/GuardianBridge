/*
 * GuardianBridge: weather alert details popup, shared by MAP and MOP.
 *
 * Any element with data-wx-alert="<key>" opens the popup on click (or Enter / Space). The details
 * come from api_weather_alert.php: NWS alerts with their full text (what, where, when, impacts,
 * instructions), NOAA Weather Radio (SAME) alerts with what the radio sends (event, area, times).
 * Alert text is always inserted as text, never as HTML.
 */
(function () {
    'use strict';
    if (window.gbWxAlertPopup) return;

    const CSS = `
.gbwx-overlay { position: fixed; inset: 0; z-index: 1650; background: rgba(0,0,0,.62); display: flex; align-items: flex-start; justify-content: center; padding: calc(6vh + var(--gb-banner-h, 0px)) 12px 12px; box-sizing: border-box; overflow-y: auto; }
.gbwx-overlay[hidden] { display: none; }
.gbwx-card { width: min(760px, 100%); background: #1E1F20; color: #E3E3E3; border: 1px solid #3C4043; border-left: 5px solid #FDD663; border-radius: 12px; box-shadow: 0 18px 50px rgba(0,0,0,.6); font: 15px/1.5 Inter, system-ui, sans-serif; }
.gbwx-card.gbwx-bad { border-left-color: #F28B82; } .gbwx-card.gbwx-warn { border-left-color: #FCAD70; }
.gbwx-head { display: flex; gap: 12px; align-items: flex-start; justify-content: space-between; padding: 16px 18px 10px; border-bottom: 1px solid #3C4043; }
.gbwx-title { margin: 0; font-size: 20px; font-weight: 700; line-height: 1.3; }
.gbwx-sub { margin-top: 4px; font-size: 13px; color: #9AA0A6; }
.gbwx-close { flex: none; background: #3C4043; color: #E3E3E3; border: 0; border-radius: 8px; padding: 6px 12px; font-size: 14px; cursor: pointer; }
.gbwx-close:hover, .gbwx-close:focus-visible { background: #5F6368; outline: none; }
.gbwx-body { padding: 12px 18px 18px; }
.gbwx-chips { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 12px; }
.gbwx-chip { font-size: 12px; padding: 2px 9px; border-radius: 999px; background: #3C4043; color: #E3E3E3; }
.gbwx-chip b { font-weight: 600; color: #9AA0A6; margin-right: 4px; }
.gbwx-grid { display: grid; grid-template-columns: max-content 1fr; gap: 4px 14px; font-size: 14px; margin-bottom: 12px; }
.gbwx-grid dt { color: #9AA0A6; } .gbwx-grid dd { margin: 0; }
.gbwx-h { margin: 14px 0 6px; font-size: 13px; font-weight: 700; letter-spacing: .04em; text-transform: uppercase; color: #FDD663; }
.gbwx-text p { margin: 0 0 8px; white-space: pre-wrap; overflow-wrap: anywhere; }
.gbwx-lead { font-weight: 600; }
.gbwx-note { margin-top: 12px; padding: 8px 10px; border-radius: 8px; background: rgba(138,180,248,.10); color: #C4C7C5; font-size: 13px; }
.gbwx-error { color: #F28B82; }
[data-wx-alert] { cursor: pointer; }
[data-wx-alert]:hover { filter: brightness(1.15); }
[data-wx-alert]:focus-visible { outline: 2px solid #8AB4F8; outline-offset: 2px; }
@media (max-width: 560px) { .gbwx-overlay { padding: calc(8px + var(--gb-banner-h, 0px)) 8px 8px; } .gbwx-grid { grid-template-columns: 1fr; } .gbwx-grid dt { margin-top: 4px; } }
`;

    let overlay = null;
    let card = null;
    let lastFocus = null;
    let requestNo = 0;

    function el(tag, cls, text) {
        const n = document.createElement(tag);
        if (cls) n.className = cls;
        if (text !== undefined && text !== null) n.textContent = String(text);
        return n;
    }

    function when(ts) {
        if (!ts) return '';
        const d = new Date(Number(ts) * 1000);
        if (isNaN(d)) return '';
        return d.toLocaleString([], { weekday: 'short', month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit', timeZoneName: 'short' });
    }

    // NWS text is wrapped at about 70 characters. Join the wrapped lines back into paragraphs;
    // blank lines and "* WHAT...", "* WHERE..." bullets start a new paragraph.
    function paragraphs(text) {
        const out = [];
        let cur = '';
        String(text || '').replace(/\r\n?/g, '\n').split('\n').forEach((raw) => {
            const line = raw.trim();
            if (!line) { if (cur) out.push(cur); cur = ''; return; }
            if (/^(\*|-|•)\s/.test(line) && cur) { out.push(cur); cur = ''; }
            cur = cur ? cur + ' ' + line : line;
        });
        if (cur) out.push(cur);
        return out;
    }

    function textBlock(title, text) {
        const parts = paragraphs(text);
        if (!parts.length) return null;
        const wrap = el('section', 'gbwx-text');
        wrap.append(el('h3', 'gbwx-h', title));
        parts.forEach((p) => wrap.append(el('p', '', p)));
        return wrap;
    }

    function ensureDom() {
        if (overlay) return;
        const style = el('style');
        style.textContent = CSS;
        document.head.append(style);
        overlay = el('div', 'gbwx-overlay');
        overlay.hidden = true;
        card = el('div', 'gbwx-card');
        card.setAttribute('role', 'dialog');
        card.setAttribute('aria-modal', 'true');
        card.setAttribute('aria-labelledby', 'gbwx-title');
        overlay.append(card);
        document.body.append(overlay);
        overlay.addEventListener('click', (e) => { if (e.target === overlay) close(); });
        document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !overlay.hidden) { e.preventDefault(); close(); } });
    }

    function frame(title, sub, level) {
        card.className = 'gbwx-card' + (level ? ' gbwx-' + level : '');
        const head = el('div', 'gbwx-head');
        const left = el('div');
        const h = el('h2', 'gbwx-title', title);
        h.id = 'gbwx-title';
        left.append(h);
        if (sub) left.append(el('div', 'gbwx-sub', sub));
        const btn = el('button', 'gbwx-close', 'Close');
        btn.type = 'button';
        btn.addEventListener('click', close);
        head.append(left, btn);
        const body = el('div', 'gbwx-body');
        card.replaceChildren(head, body);
        return { body, btn };
    }

    function render(a) {
        const sev = String(a.severity || '').toLowerCase();
        const level = (sev === 'extreme' || sev === 'severe') ? 'bad' : (sev === 'moderate' ? 'warn' : '');
        const origin = { NWS: 'National Weather Service', FEMA: 'Local emergency officials (FEMA IPAWS)' }[a.source] || 'NOAA Weather Radio';
        const sub = [origin, a.sender].filter(Boolean).join(' · ');
        const { body, btn } = frame(a.event || 'Weather alert', sub, level);

        const chips = el('div', 'gbwx-chips');
        [['Severity', a.severity], ['Urgency', a.urgency], ['Certainty', a.certainty], ['Action', a.response],
         ['Type', a.message_type && a.message_type !== 'Alert' ? a.message_type : ''],
         ['Status', a.status && a.status !== 'Actual' ? a.status : '']].forEach(([k, v]) => {
            if (!v) return;
            const c = el('span', 'gbwx-chip');
            c.append(el('b', '', k), document.createTextNode(v));
            chips.append(c);
        });
        if (chips.childNodes.length) body.append(chips);

        if (a.nws_headline) body.append(el('p', 'gbwx-lead', a.nws_headline));
        else if (a.headline) body.append(el('p', 'gbwx-lead', a.headline));

        const grid = el('dl', 'gbwx-grid');
        const row = (k, v) => { if (v) grid.append(el('dt', '', k), el('dd', '', v)); };
        row('Issued', when(a.sent));
        row('In effect', a.effective && a.effective !== a.sent ? when(a.effective) : '');
        row('Begins', a.onset && a.onset !== a.effective ? when(a.onset) : '');
        row('Ends', when(a.ends));
        row(a.ends ? 'Message expires' : 'Expires', a.expires && a.expires !== a.ends ? when(a.expires) : '');
        row('Area', a.area);
        row('Station', a.station);
        row('County codes', Array.isArray(a.county_codes) && a.county_codes.length ? a.county_codes.join(', ') : '');
        if (grid.childNodes.length) body.append(grid);

        const what = textBlock('Details', a.description);
        if (what) body.append(what);
        const todo = textBlock('What to do', a.instruction);
        if (todo) body.append(todo);

        if (!a.full_text) {
            body.append(el('div', 'gbwx-note',
                'Received by the NOAA Weather Radio receiver. Radio (SAME) alerts carry only the event, area and times; ' +
                'the full text appears here when the gateway has internet and the National Weather Service lists the alert. ' +
                'Press Weather radio to hear the broadcast.'));
        } else if (!what && !todo && a.source === 'NWS') {
            body.append(el('div', 'gbwx-note',
                'The National Weather Service sent no further text for this alert, or it was fetched before the gateway kept the full text (it appears at the next weather update, within 5 minutes).'));
        }
        btn.focus();
    }

    async function open(key) {
        if (!/^[0-9a-f]{16}$/.test(String(key || ''))) return;
        ensureDom();
        lastFocus = document.activeElement;
        const mine = ++requestNo;
        const { btn } = frame('Weather alert', 'Loading...', '');
        overlay.hidden = false;
        btn.focus();
        try {
            const r = await fetch('/map-items/api_weather_alert.php?key=' + encodeURIComponent(key), { cache: 'no-store', credentials: 'same-origin' });
            const data = await r.json().catch(() => null);
            if (mine !== requestNo || overlay.hidden) return;
            if (!r.ok || !data || !data.ok) {
                const { body } = frame('Weather alert', '', '');
                body.append(el('p', 'gbwx-error', (data && data.error) || (r.status === 403 ? 'Please sign in again.' : 'Could not load this alert.')));
                card.querySelector('.gbwx-close').focus();
                return;
            }
            render(data.alert);
        } catch (e) {
            if (mine !== requestNo) return;
            const { body } = frame('Weather alert', '', '');
            body.append(el('p', 'gbwx-error', 'Could not load this alert (no connection to the gateway).'));
            card.querySelector('.gbwx-close').focus();
        }
    }

    function close() {
        if (!overlay || overlay.hidden) return;
        requestNo++;
        overlay.hidden = true;
        if (lastFocus && document.contains(lastFocus) && typeof lastFocus.focus === 'function') lastFocus.focus();
    }

    function trigger(e) {
        const t = e.target.closest && e.target.closest('[data-wx-alert]');
        if (!t) return;
        if (e.type === 'keydown' && e.key !== 'Enter' && e.key !== ' ') return;
        e.preventDefault();
        open(t.getAttribute('data-wx-alert'));
    }
    document.addEventListener('click', trigger);
    document.addEventListener('keydown', trigger);

    window.gbWxAlertPopup = { open, close };
})();
