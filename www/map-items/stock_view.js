/* Community stock view, shared by MAP (Stock tab) and MOP (Stock panel and status summary).
 * Data: /map-items/api_get_stock.php. Operator actions: /map-items/api_stock_action.php
 * (queued for the dispatcher, which tells the people involved by mesh).
 * Everything is built with text nodes: member-written text is never parsed as HTML. */
(function () {
    'use strict';

    const API = '/map-items/api_get_stock.php';
    const ACTION_API = '/map-items/api_stock_action.php';
    const REFRESH_MS = 30000;
    const ACTIONS = {
        claim: { label: 'Mark picked up', ask: (i) => `Record #${i.id} "${i.description}" as picked up by ${i.holder}?` },
        release: { label: 'Cancel reservation', ask: (i) => `Cancel ${i.holder}'s reservation of #${i.id} "${i.description}"? It becomes available again and both are told.` },
        remove: { label: 'Remove', ask: (i) => `Remove #${i.id} "${i.description}"? The member (and anyone holding it) is told.` },
        return: { label: 'Mark returned', ask: (i) => `Record #${i.id} "${i.description}" as returned to ${i.owner}?` },
        lost: { label: 'Not returned', ask: (i) => `Close #${i.id} "${i.description}" as NOT returned? Owner and borrower are told.` },
    };

    let stylesAdded = false;
    function addStyles() {
        if (stylesAdded) return;
        stylesAdded = true;
        const css = `
.gbs { color: #e2e8f0; font-size: 14px; }
.gbs-chips { display: flex; flex-wrap: wrap; gap: 8px; margin: 4px 0 12px; }
.gbs-chip { background: rgba(148,163,184,.12); border: 1px solid rgba(148,163,184,.25); border-radius: 999px; padding: 2px 10px; }
.gbs-chip b { font-weight: 700; }
.gbs-chip.warn { border-color: #f59e0b; color: #fcd34d; }
.gbs-chip.bad { border-color: #ef4444; color: #fca5a5; }
.gbs-bar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 12px; }
.gbs-bar input[type=search], .gbs-bar select { background: rgba(15,23,42,.6); color: #e2e8f0; border: 1px solid rgba(148,163,184,.35); border-radius: 6px; padding: 4px 8px; }
.gbs-bar input[type=search] { min-width: 220px; }
.gbs .gbs-bar select, .gbs .gbs-bar input[type=search] { width: auto; max-width: 100%; margin: 0; }
.gbs .gbs-bar input[type=checkbox] { width: auto; margin: 0; }
.gbs-bar label { display: flex; align-items: center; gap: 4px; color: #cbd5e1; }
.gbs-meta { color: #94a3b8; font-size: 12px; margin-left: auto; }
.gbs-meta.err { color: #fca5a5; }
.gbs h4 { font-size: 15px; font-weight: 600; margin: 14px 0 6px; color: #e2e8f0; }
.gbs-scroll { overflow-x: auto; }
@media (max-width: 760px) {
  .gbs table, .gbs thead, .gbs tbody, .gbs tr, .gbs td { display: block; width: 100%; }
  .gbs thead { display: none; }
  .gbs tr { border: 1px solid #3C4043; border-radius: 10px; margin: 0 0 10px; padding: 6px 10px; }
  .gbs td { position: relative; padding: 3px 0 !important; border: 0 !important; }
  .gbs td[data-label] { padding-left: 34% !important; min-height: 1.5em; }
  .gbs td[data-label]::before { content: attr(data-label); position: absolute; left: 0; top: 4px; width: 32%; color: #9AA0A6; font-size: 12px; }
  .gbs td:empty { display: none; }
}
.gbs table { width: 100%; border-collapse: collapse; font-size: 13px; }
.gbs th { text-align: left; color: #94a3b8; font-weight: 500; padding: 4px 8px 4px 0; white-space: nowrap; }
.gbs td { border-top: 1px solid rgba(148,163,184,.2); padding: 5px 8px 5px 0; vertical-align: top; }
.gbs tr.attn td { background: rgba(245,158,11,.08); }
.gbs tr.bad td { background: rgba(239,68,68,.10); }
.gbs .muted { color: #94a3b8; font-size: 12px; }
.gbs .red { color: #fca5a5; font-weight: 600; }
.gbs .amber { color: #fcd34d; }
.gbs-act { background: #3C4043; border: 1px solid transparent; color: #E3E3E3; border-radius: 6px; cursor: pointer; padding: 3px 10px; margin: 0 6px 4px 0; font-size: 13px; font-weight: 600; line-height: 1.4; }
.gbs-act:hover { background: #525355; }
.gbs-act:disabled { color: #8E918F; background: #2D2E30; cursor: default; }
.gbs-empty { color: #64748b; padding: 6px 0; }
.gbs-msg { margin: 6px 0; padding: 6px 10px; border-radius: 6px; background: rgba(34,197,94,.12); color: #86efac; }
.gbs-msg.err { background: rgba(239,68,68,.12); color: #fca5a5; }
.gbs details summary { cursor: pointer; color: #cbd5e1; margin-top: 14px; }
.gbs-summary-line { line-height: 1.6; }
.gbs-sum .muted { color: #94a3b8; }
.gbs-sum .red { color: #fca5a5; font-weight: 600; }
.gbs-sum .amber { color: #fcd34d; }`;
        const style = document.createElement('style');
        style.textContent = css;
        document.head.appendChild(style);
    }

    function el(tag, attrs, ...children) {
        const node = document.createElement(tag);
        Object.entries(attrs || {}).forEach(([k, v]) => {
            if (v === null || v === undefined || v === false) return;
            if (k === 'class') node.className = v;
            else if (k === 'text') node.textContent = v;
            else if (k.startsWith('on')) node.addEventListener(k.slice(2), v);
            else node.setAttribute(k, v === true ? '' : String(v));
        });
        children.flat().forEach((c) => {
            if (c === null || c === undefined || c === false) return;
            node.appendChild(typeof c === 'string' ? document.createTextNode(c) : c);
        });
        return node;
    }

    function when(ts) {
        if (!ts) return '—';
        const d = new Date(ts * 1000);
        const now = new Date();
        const hm = d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
        if (d.toDateString() === now.toDateString()) return hm;
        return d.toLocaleDateString([], { weekday: 'short', month: 'short', day: 'numeric' }) + ' ' + hm;
    }

    async function fetchStock() {
        const response = await fetch(API, { headers: { Accept: 'application/json' }, credentials: 'same-origin', cache: 'no-store' });
        if (response.status === 403) throw new Error('Login expired: reload the page and sign in.');
        if (!response.ok) throw new Error(`Server answered ${response.status}`);
        return response.json();
    }

    function counts(data) {
        const c = data.counts || {};
        return c;
    }

    /** Compact summary (MOP status panel). */
    function renderSummary(target, data) {
        target.replaceChildren();
        if (!data || !data.ready) {
            target.appendChild(el('div', { class: 'muted', text: 'Not set up yet (restart the dispatcher).' }));
            return;
        }
        const c = counts(data);
        const line = el('div', { class: 'gbs-summary-line' },
            `${c.available} available · ${c.reserved} reserved · ${c.needs} open need${c.needs === 1 ? '' : 's'}`);
        target.appendChild(line);
        const ending = (data.offers || []).filter((o) => o.hold_ending).length;
        if (c.overdue) target.appendChild(el('div', { class: 'red', text: `${c.overdue} borrowed item${c.overdue === 1 ? '' : 's'} overdue` }));
        if (ending) target.appendChild(el('div', { class: 'amber', text: `${ending} reservation${ending === 1 ? '' : 's'} ending within 30 min` }));
    }

    function mount(container, options) {
        addStyles();
        const opts = Object.assign({ panel: 'map', csrfToken: '', canAct: true }, options || {});
        const state = { data: null, error: '', fetchedAt: null, search: '', show: 'all', attention: false, message: null, busy: false };
        container.classList.add('gbs');

        const search = el('input', { type: 'search', placeholder: 'Search item, place or person', 'aria-label': 'Search stock' });
        search.addEventListener('input', () => { state.search = search.value.trim().toLowerCase(); draw(); });
        const show = el('select', { 'aria-label': 'Show' },
            el('option', { value: 'all', text: 'Everything' }),
            el('option', { value: 'offers', text: 'Offers' }),
            el('option', { value: 'borrowed', text: 'Borrowed out' }),
            el('option', { value: 'needs', text: 'Open needs' }));
        show.addEventListener('change', () => { state.show = show.value; draw(); });
        const attention = el('input', { type: 'checkbox' });
        attention.addEventListener('change', () => { state.attention = attention.checked; draw(); });
        const refreshBtn = el('button', { type: 'button', class: 'gbs-act', text: 'Refresh', onclick: () => refresh() });
        const meta = el('span', { class: 'gbs-meta' });
        const bar = el('div', { class: 'gbs-bar' }, search, show, el('label', {}, attention, 'Needs attention only'), refreshBtn, meta);
        const chips = el('div', { class: 'gbs-chips' });
        const msg = el('div');
        const body = el('div');
        container.replaceChildren(chips, bar, msg, body);

        function matches(...fields) {
            if (!state.search) return true;
            return fields.some((f) => String(f || '').toLowerCase().includes(state.search));
        }

        function actionButtons(item, ops) {
            if (!opts.canAct) return [];
            return ops.map((op) => el('button', {
                type: 'button', class: 'gbs-act', text: ACTIONS[op].label, disabled: state.busy,
                onclick: () => act(op, item),
            }));
        }

        async function act(op, item) {
            if (!window.confirm(ACTIONS[op].ask(item))) return;
            state.busy = true;
            draw();
            try {
                const form = new FormData();
                form.append('csrf_token', opts.csrfToken);
                form.append('op', op);
                form.append('item_id', String(item.id));
                form.append('panel', opts.panel);
                const response = await fetch(ACTION_API, { method: 'POST', body: form, credentials: 'same-origin' });
                const result = await response.json().catch(() => ({ success: false, message: `Server answered ${response.status}` }));
                state.message = { ok: !!result.success, text: result.message || (result.success ? 'Done.' : 'Failed.') };
            } catch (error) {
                state.message = { ok: false, text: 'Could not reach the server: ' + error.message };
            }
            state.busy = false;
            draw();
            // The dispatcher picks the action up within a few seconds.
            setTimeout(refresh, 2500);
            setTimeout(refresh, 8000);
        }

        function table(headers, rows, empty) {
            if (!rows.length) return el('div', { class: 'gbs-empty', text: empty });
            // On a phone each row is shown as a card: every cell is labelled with its column heading.
            rows.forEach((tr) => Array.from(tr.children).forEach((td, i) => {
                if (headers[i] && headers[i] !== '#') td.setAttribute('data-label', headers[i]);
            }));
            return el('div', { class: 'gbs-scroll' }, el('table', {},
                el('thead', {}, el('tr', {}, headers.map((h) => el('th', { text: h })))),
                el('tbody', {}, rows)));
        }

        function draw() {
            meta.className = 'gbs-meta' + (state.error ? ' err' : '');
            meta.textContent = state.error
                ? `${state.error}${state.fetchedAt ? ' · showing data from ' + when(state.fetchedAt) : ''}`
                : (state.fetchedAt ? `Updated ${when(state.fetchedAt)} · refreshes every 30 s` : 'Loading…');
            msg.replaceChildren(state.message ? el('div', { class: 'gbs-msg' + (state.message.ok ? '' : ' err'), text: state.message.text }) : '');
            const data = state.data;
            chips.replaceChildren();
            body.replaceChildren();
            if (!data) return;
            if (!data.ready) {
                body.appendChild(el('div', { class: 'gbs-empty', text: 'Community stock is not set up in the database yet. Restart the dispatcher once after the update.' }));
                return;
            }
            const c = counts(data);
            chips.append(
                el('span', { class: 'gbs-chip' }, el('b', { text: String(c.available) }), ' available'),
                el('span', { class: 'gbs-chip' + (c.reserved ? ' warn' : '') }, el('b', { text: String(c.reserved) }), ' reserved'),
                el('span', { class: 'gbs-chip' + (c.overdue ? ' bad' : '') }, el('b', { text: String(c.borrowed) }), ' borrowed out', c.overdue ? ` (${c.overdue} overdue)` : ''),
                el('span', { class: 'gbs-chip' }, el('b', { text: String(c.needs) }), ' open needs'),
                el('span', { class: 'gbs-chip' }, el('b', { text: String(c.handed_over) }), ' handed over'),
            );

            if (state.show === 'all' || state.show === 'offers') {
                const offers = data.offers.filter((o) =>
                    matches(o.description, o.location, o.owner, o.holder, o.type, '#' + o.id) && (!state.attention || o.hold_ending));
                body.appendChild(el('h4', { text: 'Offers' }));
                body.appendChild(table(['#', 'Item', 'Type', 'Where', 'Owner', 'Status', 'Listed until', ''],
                    offers.map((o) => el('tr', { class: o.hold_ending ? 'attn' : '' },
                        el('td', { text: String(o.id) }),
                        el('td', {}, o.description, o.notes ? el('div', { class: 'muted', text: 'Pickup: ' + o.notes }) : ''),
                        el('td', { text: o.type }),
                        el('td', { text: o.location || '—' }),
                        el('td', { text: o.owner }),
                        el('td', {}, o.status === 'reserved'
                            ? el('span', { class: o.hold_ending ? 'amber' : '' }, `reserved by ${o.holder} until ${when(o.hold_until)}`)
                            : 'available'),
                        el('td', { text: when(o.listed_until) }),
                        el('td', {}, actionButtons(o, o.status === 'reserved' ? ['claim', 'release', 'remove'] : ['remove'])),
                    )), state.search || state.attention ? 'No offers match.' : 'Nothing on offer.'));
            }
            if (state.show === 'all' || state.show === 'borrowed') {
                const borrowed = data.borrowed.filter((b) =>
                    matches(b.description, b.location, b.owner, b.holder, '#' + b.id) && (!state.attention || b.overdue));
                body.appendChild(el('h4', { text: 'Borrowed out' }));
                body.appendChild(table(['#', 'Item', 'Owner', 'Borrower', 'Picked up', 'Due back', ''],
                    borrowed.map((b) => el('tr', { class: b.overdue ? 'bad' : '' },
                        el('td', { text: String(b.id) }),
                        el('td', { text: b.description }),
                        el('td', { text: b.owner }),
                        el('td', { text: b.holder }),
                        el('td', { text: when(b.picked_up) }),
                        el('td', {}, el('span', { class: b.overdue ? 'red' : '', text: when(b.due) + (b.overdue ? ' (overdue)' : '') })),
                        el('td', {}, actionButtons(b, ['return', 'lost'])),
                    )), state.search || state.attention ? 'No borrowed items match.' : 'Nothing borrowed out.'));
            }
            if ((state.show === 'all' || state.show === 'needs') && !state.attention) {
                const needs = data.needs.filter((n) => matches(n.description, n.location, n.requester, '#' + n.id));
                body.appendChild(el('h4', { text: 'Open needs' }));
                body.appendChild(table(['#', 'Needed', 'Where', 'Requested by', 'Open until', ''],
                    needs.map((n) => el('tr', {},
                        el('td', { text: String(n.id) }),
                        el('td', { text: n.description }),
                        el('td', { text: n.location || '—' }),
                        el('td', { text: n.requester }),
                        el('td', { text: when(n.open_until) }),
                        el('td', {}, actionButtons(n, ['remove'])),
                    )), state.search ? 'No needs match.' : 'No open needs.'));
            }
            if (state.show === 'all' && !state.attention) {
                const history = data.history.filter((h) => matches(h.description, h.by, h.action, '#' + h.id));
                const details = el('details', {}, el('summary', { text: `Recent activity (${history.length})` }),
                    table(['When', '#', 'Item', 'What', 'By'], history.map((h) => el('tr', {},
                        el('td', { text: when(h.at) }),
                        el('td', { text: String(h.id) }),
                        el('td', { text: (h.kind === 'need' ? 'Need: ' : '') + h.description }),
                        el('td', { text: h.action }),
                        el('td', { text: h.by }),
                    )), 'No activity yet.'));
                body.appendChild(details);
            }
        }

        async function refresh() {
            try {
                state.data = await fetchStock();
                state.fetchedAt = state.data.generated_at || Math.floor(Date.now() / 1000);
                state.error = '';
            } catch (error) {
                state.error = 'Could not refresh: ' + error.message;
            }
            draw();
            if (typeof opts.onData === 'function' && state.data) opts.onData(state.data);
        }

        const visible = () => container.offsetParent !== null && document.visibilityState !== 'hidden';
        setInterval(() => { if (visible() && !state.busy) refresh(); }, REFRESH_MS);
        draw();
        return { refresh };
    }

    /** Poll for the compact summary only (MOP status panel), every 60 s. */
    function watchSummary(target, intervalMs) {
        addStyles();
        target.classList.add('gbs-sum');
        const tick = async () => {
            try { renderSummary(target, await fetchStock()); } catch (error) {
                target.replaceChildren(el('div', { class: 'muted', text: 'Stock: ' + error.message }));
            }
        };
        tick();
        setInterval(() => { if (document.visibilityState !== 'hidden') tick(); }, intervalMs || 60000);
        return { refresh: tick };
    }

    window.GBStockView = { mount, watchSummary, renderSummary };
})();
