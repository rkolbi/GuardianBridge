/*
 * GuardianBridge - gb_live.js
 * Live cards for MAP and MOP: while a tab (MAP) or the Actions panel (MOP) is open, ask the
 * server for that tab's current HTML every few seconds and replace the cards marked
 * data-gb-live whose content changed. The server renders them with the same templates as the
 * full page (map.php / mop.php ?gb_live=<tab>), so a live card always matches a reloaded page.
 *
 * Safety rules: read-only GET requests; a card is never replaced while it holds the keyboard
 * focus, a changed form field, selected text or a mouse press, or while a confirmation dialog is
 * open; unchanged tabs cost a 304 answer; nothing is fetched while the page is hidden; a lost
 * sign-in stops the updates (the page's own banner says so).
 *
 * Usage: GBLive.start({ url: '/map.php', scope: () => 'status' or null, root: (scope) => element,
 *                       blocked: () => true while a dialog is open });
 */
(function () {
    'use strict';
    const INTERVAL_MS = 15000;     // how often an open tab is checked
    const BUSY_RETRY_MS = 3000;    // a card was busy: try again soon
    const ERROR_RETRY_MS = 30000;  // server unreachable: back off
    const TIMEOUT_MS = 10000;

    function isDirty(root) {
        for (const el of root.querySelectorAll('input, textarea, select')) {
            if (el.type === 'hidden' || el.type === 'submit' || el.type === 'button') continue;
            if (el.tagName === 'SELECT') {
                for (const opt of el.options) { if (opt.selected !== opt.defaultSelected) return true; }
            } else if (el.type === 'checkbox' || el.type === 'radio') {
                if (el.checked !== el.defaultChecked) return true;
            } else if (el.type === 'file') {
                if (el.files && el.files.length) return true;
            } else if (el.value !== el.defaultValue) {
                return true;
            }
        }
        return false;
    }

    function localTimes(root) {
        root.querySelectorAll('.gb-local-time[data-ts]').forEach((el) => {
            const ts = Number(el.dataset.ts);
            if (ts) el.textContent = new Date(ts * 1000).toLocaleString([], { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' });
        });
    }

    function start(cfg) {
        const etags = {};
        const last = {};             // last server HTML applied (or seen) per scope/card
        let lastPress = { el: null, at: 0 };
        let stopped = false;
        let inFlight = false;
        let dueAt = 0;
        let lastScope = null;

        document.addEventListener('pointerdown', (e) => { lastPress = { el: e.target, at: Date.now() }; }, true);

        function busy(card) {
            const active = document.activeElement;
            if (active && active !== document.body && card.contains(active)) return true;
            if (lastPress.el && card.contains(lastPress.el) && Date.now() - lastPress.at < 2000) return true;
            const sel = window.getSelection && window.getSelection();
            if (sel && !sel.isCollapsed && sel.anchorNode && card.contains(sel.anchorNode)) return true;
            return isDirty(card);
        }

        function replace(card, fresh) {
            const openDetails = [...card.querySelectorAll('details')].map((d) => d.open);
            const all = [...card.querySelectorAll('*')];
            const scrolls = [];
            all.forEach((el, i) => { if (el.scrollTop || el.scrollLeft) scrolls.push([i, el.scrollTop, el.scrollLeft]); });
            const node = document.importNode(fresh, true);
            card.replaceWith(node);
            node.querySelectorAll('details').forEach((d, i) => { if (openDetails[i]) d.open = true; });
            const after = [...node.querySelectorAll('*')];
            scrolls.forEach(([i, top, left]) => { if (after[i]) { after[i].scrollTop = top; after[i].scrollLeft = left; } });
            localTimes(node);
            node.dispatchEvent(new CustomEvent('gb:live-updated', { bubbles: true }));
        }

        // Returns true if every changed card was applied, false if one was busy.
        function apply(scope, html) {
            const root = cfg.root(scope);
            if (!root) return true;
            const doc = new DOMParser().parseFromString(html, 'text/html');
            let allDone = true;
            doc.querySelectorAll('[data-gb-live]').forEach((fresh) => {
                const key = fresh.getAttribute('data-gb-live');
                const id = scope + '/' + key;
                const freshHtml = fresh.innerHTML;
                if (last[id] === freshHtml) return;
                const card = [...root.querySelectorAll('[data-gb-live]')].find((el) => el.getAttribute('data-gb-live') === key);
                if (!card) return;
                if (cfg.blocked && cfg.blocked()) { allDone = false; return; }
                if (busy(card)) { allDone = false; return; }
                replace(card, fresh);
                last[id] = freshHtml;
            });
            return allDone;
        }

        async function check(scope) {
            inFlight = true;
            const ctrl = new AbortController();
            const timer = setTimeout(() => ctrl.abort(), TIMEOUT_MS);
            let next = INTERVAL_MS;
            try {
                const headers = {};
                if (etags[scope]) headers['If-None-Match'] = etags[scope];
                const resp = await fetch(cfg.url + '?gb_live=' + encodeURIComponent(scope), {
                    headers, cache: 'no-store', credentials: 'same-origin', signal: ctrl.signal,
                });
                if (resp.status === 401 || resp.status === 403) { stopped = true; return; }
                if (resp.status === 200) {
                    const html = await resp.text();
                    const etag = resp.headers.get('ETag');
                    if (apply(scope, html)) {
                        if (etag) etags[scope] = etag;
                    } else {
                        delete etags[scope];  // fetch it in full again, and apply what was busy
                        next = BUSY_RETRY_MS;
                    }
                } else if (resp.status !== 304) {
                    next = ERROR_RETRY_MS;
                }
            } catch (e) {
                next = ERROR_RETRY_MS;  // server busy, restarting or unreachable: try again later
            } finally {
                clearTimeout(timer);
                inFlight = false;
                dueAt = Date.now() + next;
            }
        }

        function tick() {
            if (stopped || inFlight || document.hidden) return;
            const scope = cfg.scope();
            if (!scope) { lastScope = null; return; }
            if (scope !== lastScope || Date.now() >= dueAt) {
                lastScope = scope;
                check(scope);
            }
        }

        setInterval(tick, 1000);
        document.addEventListener('visibilitychange', () => { if (!document.hidden) { dueAt = 0; tick(); } });
    }

    window.GBLive = { start, isDirty };
})();
