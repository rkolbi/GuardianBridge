        // ===== panel_src/map_app/06-tabs-and-startup.js =====
        // --- "JUST IN TIME" INITIALIZATION & TAB LOGIC ---
        function initStatusTab() {
            updateNodeScopeUi();
            if (!isStatusTabInitialized) {
                isStatusTabInitialized = true;
                setInterval(refreshLastHeardAges, 30000);
            }
            isPollingActive = true;
            startStatusPolling();
        }

        // The mesh map lives on the Nodes tab: create it the first time that tab is visible.
        function gbEnsureMap() {
            const nodesTab = document.getElementById('nodes-content');
            if (!nodesTab || nodesTab.style.display === 'none') return;
            if (document.getElementById('map') && !map) {
                const tileBounds = getTileBounds(GATEWAY_LAT, GATEWAY_LON, TILE_RADIUS_MILES);
                const mapOptions = { minZoom: 10 };
                if (tileBounds) {
                    mapOptions.maxBounds = tileBounds;
                    mapOptions.maxBoundsViscosity = 1.0;
                }
                map = L.map('map', mapOptions).setView([GATEWAY_LAT, GATEWAY_LON], 13);
                const tileUrl = '/map-items/map-tiles/{z}/{x}/{y}.png';
                const errorTileUrl = '/map-items/missing_tile.png';
                const tileLayerOptions = {
                    maxZoom: 18,
                    maxNativeZoom: 16,
                    minZoom: 10,
                    attribution: '&copy; OpenStreetMap',
                    errorTileUrl: errorTileUrl
                };
                if (tileBounds) {
                    tileLayerOptions.bounds = tileBounds;
                }
                const tileLayer = L.tileLayer(tileUrl, tileLayerOptions);
                const applyBoundsMinZoom = () => {
                    if (!tileBounds) return;
                    const minBoundsZoom = map.getBoundsZoom(tileBounds, false);
                    const effectiveMinZoom = Math.max(10, minBoundsZoom);
                    map.setMinZoom(effectiveMinZoom);
                    if (map.getZoom() < effectiveMinZoom) {
                        map.setZoom(effectiveMinZoom);
                    }
                };
                applyBoundsMinZoom();
                tileLayer.on('tileerror', (e) => {
                    const src = e && e.tile ? e.tile.src : 'unknown';
                    console.warn('Map tile failed to load:', src);
                });
                tileLayer.addTo(map);
                setTimeout(() => {
                    map.invalidateSize();
                    applyBoundsMinZoom();
                    if (gbMapFocus) {
                        map.setView(gbMapFocus, 15);
                        gbMapFocus = null;
                    } else {
                        map.setView([GATEWAY_LAT, GATEWAY_LON], map.getZoom());
                    }
                }, 150);
                updatePageData(true).catch(() => {});  // place the markers now, not at the next change
            }
            if (map) setTimeout(() => map.invalidateSize(), 10);
        }

        function initChatTab() {
            if (!isChatTabInitialized) {
                isChatTabInitialized = true;
            }
            isPollingActive = true;
            renderChatGroupTabs();
            renderFilteredChat();
            void updateChat();
            startChatPolling();
        }

        // Every form says which tab it was sent from, so the page comes back to that tab.
        function gbEnsureReturnTab(form) {
            if (!form || String(form.method || '').toLowerCase() !== 'post') return;
            let input = form.querySelector('input[name="return_tab"]');
            if (!input) {
                input = document.createElement('input');
                input.type = 'hidden';
                input.name = 'return_tab';
                form.appendChild(input);
            }
            input.value = document.querySelector('.tab-button.active')?.dataset?.tab || 'status';
        }
        function gbSetReturnTab() {
            document.querySelectorAll('form').forEach(gbEnsureReturnTab);
        }
        document.addEventListener('submit', (e) => gbEnsureReturnTab(e.target), true);

        const tabs = document.querySelectorAll('.tab-button');
        const tabContents = document.querySelectorAll('.tab-content');
        tabs.forEach(tab => {
            tab.addEventListener('click', (e) => {
                e.preventDefault();
                tabs.forEach(t => t.classList.remove('active'));
                tabContents.forEach(c => c.style.display = 'none');
                
                tab.classList.add('active');
                // phones: bring the chosen tab into view inside the sideways-scrolling tab row (row only, not the page)
                const row = tab.parentElement;
                if (row && row.scrollWidth > row.clientWidth) {
                    row.scrollTo({ left: Math.max(0, tab.offsetLeft - row.offsetLeft - (row.clientWidth - tab.offsetWidth) / 2), behavior: 'smooth' });
                }
                const contentId = tab.dataset.tab + '-content';
                document.getElementById(contentId).style.display = 'block';
                gbSetReturnTab(tab.dataset.tab);
                if (window.location.hash !== '#' + tab.dataset.tab) {
                    history.replaceState(null, '', '#' + tab.dataset.tab);
                }
                if (tab.dataset.tab === 'stock' && window.GBStockView) {
                    const stockEl = document.getElementById('gb-stock-view');
                    if (!stockEl.gbStock) {
                        stockEl.gbStock = window.GBStockView.mount(stockEl, { panel: 'map', csrfToken: stockEl.dataset.csrf });
                    }
                    stockEl.gbStock.refresh();
                }

                isPollingActive = false;
                stopStatusPolling();
                stopChatPolling();
                if (tab.dataset.tab === 'status' || tab.dataset.tab === 'nodes') {
                    initStatusTab();
                    if (tab.dataset.tab === 'nodes') gbEnsureMap();
                } else if (tab.dataset.tab === 'sos') {
                    // Live incident list, history and badge come from the status poll.
                    isPollingActive = true;
                    startStatusPolling();
                } else if (tab.dataset.tab === 'chat') {
                    initChatTab();
                } else if (tab.dataset.tab === 'actions') {
                    // Fetch blocklist when the actions tab is viewed
                    fetchBlocklist();
                } else if (tab.dataset.tab === 'users') {
                    void ensureMapUsersTableLoaded(false);
                }
            });
        });

        // Settings Save bar: how many fields differ from what was loaded.
        (function gbSettingsSavebar() {
            const form = document.getElementById('save-settings-form');
            const bar = document.getElementById('settings-savebar');
            const note = document.getElementById('settings-dirty-note');
            if (!form || !bar || !note) return;
            const val = (el) => (el.type === 'checkbox' || el.type === 'radio') ? String(el.checked) : String(el.value);
            const fields = Array.from(form.elements).filter(el => el.name && el.type !== 'hidden' && el.type !== 'submit');
            const start = new Map(fields.map(el => [el, val(el)]));
            const update = () => {
                const n = fields.filter(el => start.get(el) !== val(el)).length;
                bar.classList.toggle('gb-dirty', n > 0);
                note.textContent = n === 0 ? 'No unsaved changes.' : (n === 1 ? '1 unsaved change.' : n + ' unsaved changes.');
            };
            form.addEventListener('input', update);
            form.addEventListener('change', update);
        })();

        // Settings (Settings tab) and NOAA settings (Radio tab): warn before leaving with unsaved
        // changes (another tab, reload, or closing).
        [['save-settings-form', 'settings', 'gbSettingsMarkSaved'], ['noaa-settings-form', 'radio', 'gbNoaaSettingsMarkSaved']].forEach(([formId, tab, savedHook]) => {
            const form = document.getElementById(formId);
            if (!form) return;
            let dirty = false;
            const mark = () => { dirty = true; };
            form.addEventListener('input', mark);
            form.addEventListener('change', mark);
            form.addEventListener('submit', () => { dirty = false; });
            // In case a save is ever routed through the confirm dialog (form.submit() fires no submit event).
            window[savedHook] = () => { dirty = false; };
            window.addEventListener('beforeunload', (e) => {
                if (dirty) { e.preventDefault(); e.returnValue = ''; }
            });
            document.querySelectorAll('.tab-button').forEach((btn) => {
                btn.addEventListener('click', (e) => {
                    if (!dirty || btn.dataset.tab === tab) return;
                    if (!window.confirm('You have unsaved settings changes. Leave them unsaved?')) {
                        e.preventDefault();
                        e.stopImmediatePropagation();
                    } else {
                        dirty = false;
                    }
                }, true);
            });
        });

        (function () {
            const hashTab = (window.location.hash || '').replace('#', '');
            if (window.GB_MAP_CFG.tabs.includes(hashTab)) {
                // After the rest of this start-up code has run: opening a tab (Chat above all) uses
                // elements and functions set up further down; opened too early, chat never loaded.
                setTimeout(() => {
                    const hashTabButton = document.querySelector('.tab-button[data-tab="' + hashTab + '"]');
                    if (hashTabButton && !hashTabButton.classList.contains('active')) hashTabButton.click();
                }, 0);
            }
        })();

        document.addEventListener('visibilitychange', () => {
            if (document.hidden) {
                isPollingActive = false;
                stopStatusPolling();
                stopChatPolling();
                return;
            }
            const activeTab = document.querySelector('.tab-button.active')?.dataset?.tab || '';
            if (activeTab === 'status' || activeTab === 'nodes' || activeTab === 'sos') {
                isPollingActive = true;
                startStatusPolling();
            } else if (activeTab === 'chat') {
                isPollingActive = true;
                startChatPolling();
            }
        });

