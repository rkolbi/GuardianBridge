            // ===== panel_src/mop_app/11-polling-and-startup.js =====
            function startStatusPolling() {
                if (isStatusPolling) return;
                isStatusPolling = true;
                statusBackoffMs = POLLING_INTERVAL;
                runStatusPoll();
            }

            function startChatPolling() {
                if (isChatPolling) return;
                isChatPolling = true;
                chatBackoffMs = CHAT_POLLING_INTERVAL;
                if (CHAT_STREAM_ENABLED && !isPollingPaused) {
                    startChatStream();
                }
                runChatPoll();
            }

            function scheduleStatusPoll(delay) {
                if (statusPollTimer) clearTimeout(statusPollTimer);
                statusPollTimer = setTimeout(runStatusPoll, delay);
            }

            function scheduleChatPoll(delay) {
                if (chatPollTimer) clearTimeout(chatPollTimer);
                chatPollTimer = setTimeout(runChatPoll, delay);
            }

            async function runStatusPoll() {
                if (!isStatusPolling) return;
                if (isPollingPaused) {
                    scheduleStatusPoll(POLLING_INTERVAL);
                    return;
                }
                if (statusPollInFlight) {
                    scheduleStatusPoll(statusBackoffMs || POLLING_INTERVAL);
                    return;
                }
                statusPollInFlight = true;
                let okNodes = false;
                let okDash = false;
                try {
                    okNodes = await updatePageData();
                    okDash = await updateDashboardData();
                } finally {
                    statusPollInFlight = false;
                }
                if (okNodes && okDash) {
                    gbNotePollOk();
                    statusBackoffMs = POLLING_INTERVAL;
                } else {
                    statusBackoffMs = Math.min(MAX_BACKOFF_MS, Math.max(POLLING_INTERVAL, statusBackoffMs * 2));
                }
                if (!isStatusPolling) {
                    return;
                }
                scheduleStatusPoll(statusBackoffMs);
            }

            async function runChatPoll() {
                if (!isChatPolling) return;
                if (isPollingPaused) {
                    stopChatStream();
                    scheduleChatPoll(CHAT_POLLING_INTERVAL);
                    return;
                }
                if (chatPollInFlight) {
                    scheduleChatPoll(chatBackoffMs || CHAT_POLLING_INTERVAL);
                    return;
                }
                chatPollInFlight = true;
                let okChat = true;
                try {
                    if (CHAT_STREAM_ENABLED) {
                        if (!chatStreamSource && !chatStreamRetryTimer) {
                            startChatStream();
                        }
                        okChat = true;
                    } else {
                        okChat = await updateChat();
                    }
                } finally {
                    chatPollInFlight = false;
                }
                if (okChat) {
                    chatBackoffMs = CHAT_POLLING_INTERVAL;
                } else {
                    chatBackoffMs = Math.min(MAX_BACKOFF_MS, Math.max(CHAT_POLLING_INTERVAL, chatBackoffMs * 2));
                }
                if (!isChatPolling) {
                    return;
                }
                scheduleChatPoll(chatBackoffMs);
            }

            document.getElementById('node-list').addEventListener('click', function(event) {
                const item = event.target.closest('.node-item');
                if (!item) return;
                const nodeId = item.dataset.nodeId;
                const nodeName = item.dataset.nodeName || nodeId;
                openDmChat(nodeId, nodeName);
            });
            document.getElementById('node-scope-toggle')?.addEventListener('click', () => {
                nodeListScope = isAllNodeScope() ? NODE_SCOPE_LIVE : NODE_SCOPE_ALL;
                nodesEtag = '';
                lastNodesSignature = '';
                lastPositionsSignature = '';
                updateNodeScopeUi();
                if (updatePageInFlight) {
                    updatePageInFlight.finally(() => {
                        void updatePageData();
                    });
                    return;
                }
                void updatePageData();
            });

            document.body.addEventListener('click', function(event) {
                const button = event.target.closest('.open-dm-chat');
                if (!button) return;
                const nodeId = button.dataset.nodeId;
                const nodeName = button.dataset.nodeName || nodeId;
                closeAllModals();
                closeUserEditModal();
                closeBroadcastEditModal();
                hideConfirmModal();
                openDmChat(nodeId, nodeName);
            });

            document.body.addEventListener('click', function(event) {
                const usernameButton = event.target.closest('.chat-username');
                if (!usernameButton) return;
                const nodeId = usernameButton.dataset.nodeId;
                if (!nodeId) return;
                openUserInfoPopup(nodeId);
            });

            document.body.addEventListener('click', function(event) {
                if (event.target.matches('.location-btn')) {
                    const { lat, lon } = event.target.dataset;
                    if (map && lat && lon) {
                        map.setView([lat, lon], Math.max(map.getZoom(), 15));
                        autoFitEnabled = false;
                    }
                }
            });

            indexUserEditButtonsByNodeId();
            document.body.addEventListener('click', async (event) => {
                const button = event.target.closest('.open-user-edit-modal');
                if (!button) return;
                const nodeId = String(button.dataset.nodeId || '').trim();
                if (!nodeId) return;
                let userData = getLocalUserRecord(nodeId);
                if (!userData) {
                    userData = await fetchUserRecord(nodeId);
                }
                if (!userData) {
                    alert(`Unable to load user profile for ${nodeId}.`);
                    return;
                }
                openUserEditModal(userData);
            });
            addressLatInput?.addEventListener('input', updateAddressCoordToggle);
            addressLonInput?.addEventListener('input', updateAddressCoordToggle);
            closeUserModalBtnHeader?.addEventListener('click', closeUserEditModal);
            closeUserModalBtnFooter?.addEventListener('click', closeUserEditModal);

            document.body.addEventListener('click', (event) => {
                const button = event.target.closest('.open-broadcast-edit-modal');
                if (!button) return;
                try {
                    const jobData = JSON.parse(String(button.dataset.jobData || '{}'));
                    openBroadcastEditModal(jobData);
                } catch (error) {
                    console.error('Invalid broadcast job payload:', error);
                }
            });
            closeBroadcastModalBtnHeader?.addEventListener('click', closeBroadcastEditModal);
            closeBroadcastModalBtnFooter?.addEventListener('click', closeBroadcastEditModal);

            document.getElementById('show-dms-checkbox')?.addEventListener('change', renderFilteredChat);
            document.getElementById('show-sms-checkbox')?.addEventListener('change', renderFilteredChat);

            if (userInfoMinimizeBtn) {
                userInfoMinimizeBtn.textContent = '-';
                userInfoMinimizeBtn.setAttribute('aria-label', 'Minimize Info panel');
                userInfoMinimizeBtn.title = 'Minimize';
            }
            userInfoMinimizeBtn?.addEventListener('click', () => {
                setUserInfoPopupMinimized(!userInfoPopupMinimized);
            });
            userInfoCloseBtn?.addEventListener('click', closeUserInfoPopup);
            dmChatInfoBtn?.addEventListener('click', () => {
                const nodeId = dmChatInfoBtn.dataset.nodeId || dmTargetNodeIdInput?.value || '';
                if (!nodeId) return;
                openUserInfoPopup(nodeId);
            });
            dmChatUserBtn?.addEventListener('click', async () => {
                const nodeId = dmChatUserBtn.dataset.nodeId || dmTargetNodeIdInput?.value || '';
                const userRecord = await ensureUserRecord(nodeId);
                closeDmChat();
                if (userRecord) {
                    openUserEditModal(userRecord);
                    return;
                }
                openCreateUserFromDmTarget(nodeId);
            });

            // Counts for confirmation texts: the form's own data-gb-n (kept current by live
            // updates), else the count when the page loaded.
            const gbCnt = window.GB_MOP_CFG.counts;
            const gbN = (k, form) => {
                const own = form && form.dataset ? form.dataset.gbN : undefined;
                if (own !== undefined && own !== '') return String(own);
                return (gbCnt[k] === null || gbCnt[k] === undefined) ? 'all' : String(gbCnt[k]);
            };
            const gbFormNode = (form) => String(form?.querySelector('input[name="node_id"]')?.value || 'this node');
            // Actions panel confirmations. One listener on the document (not one per form at page
            // load), so forms in cards that live updates replace (gb_live.js) ask too.
            const gbConfirmById = {
                'clear-email-queue-form': (f) => `Delete ${gbN('email_queue', f)} email(s) that have not been sent yet? They may include SOS emails and admin notices, and will never be delivered. A backup copy of the database is saved first.`,
                'clear-email-quarantine-form': (f) => `Delete ${gbN('email_quarantine', f)} quarantined (undeliverable) email(s)? A backup copy of the database is saved first.`,
                'clear-dead-letter-queue-form': (f) => `Delete all ${gbN('dead_letters', f)} failed command(s)? Each one is an action that did not happen: review them first. A backup copy of the database is saved first.`,
            };
            document.addEventListener('submit', function(e) {
                const form = e.target;
                if (!(form instanceof HTMLFormElement) || e.defaultPrevented) return;
                let message = gbConfirmById[form.id] ? gbConfirmById[form.id](form) : '';
                if (!message && form.querySelector('input[name="action"][value="delete_dead_letter_command"]')) {
                    message = 'Delete this dead-letter row?';
                } else if (!message && form.querySelector('input[name="action"][value="requeue_dead_letter_command"]')) {
                    message = 'Requeue this dead-letter command for processing now?';
                }
                if (message) {
                    e.preventDefault();
                    showConfirmModal(message, form);
                }
            });

            const adminClearSosForm = document.getElementById('admin-clear-sos-form');
            if (adminClearSosForm) {
                adminClearSosForm.addEventListener('submit', function(e) {
                    e.preventDefault();
                    showConfirmModal(`Stand down SOS #${this.elements.incident_id.value} from ${gbFormNode(this)}? The sender and responders are told it is over and check-ins stop. Only do this once the person is confirmed safe.`, this);
                });
            }

            const broadcastDeleteForm = document.getElementById('broadcast-modal-delete-form');
            if (broadcastDeleteForm) {
                broadcastDeleteForm.addEventListener('submit', function(e) {
                    e.preventDefault();
                    showConfirmModal('Are you sure you want to permanently delete this broadcast job?', this);
                });
            }

            document.getElementById('close-dm-modal-btn').addEventListener('click', closeDmChat);
            document.getElementById('dm-chat-form').addEventListener('submit', function(e) {
                e.preventDefault();
                const text = dmChatTextarea.value.trim();
                const target = String(dmTargetNodeIdInput.value || '').trim();
                const fullMessage = `@${target} ${text}`;
                sendAjaxMessage(fullMessage, document.getElementById('dm-chat-send-btn'), false);
            });
            document.getElementById('dm-chat-bell-btn').addEventListener('click', function() {
                const text = dmChatTextarea.value.trim();
                const target = String(dmTargetNodeIdInput.value || '').trim();
                const fullMessage = `@${target} ${text}`;
                sendAjaxMessage(fullMessage, this, true);
            });
            document.getElementById('dm-chat-textarea').addEventListener('keydown', function(event) {
                if (event.key === 'Enter' && !event.shiftKey) {
                    event.preventDefault();
                    document.getElementById('dm-chat-send-btn').click();
                }
            });

            dmChatMapBtn?.addEventListener('click', () => {
                if (!dmChatMapBtn || dmChatMapBtn.disabled) return;
                const lat = Number(dmChatMapBtn.dataset.lat);
                const lon = Number(dmChatMapBtn.dataset.lon);
                if (map && Number.isFinite(lat) && Number.isFinite(lon)) {
                    map.setView([lat, lon], Math.max(map.getZoom(), 15));
                    autoFitEnabled = false;
                }
            });

            mainChatSendBtn?.addEventListener('click', function() {
                sendAjaxMessage(mainChatTextarea.value, this, false);
            });
            mainChatBellBtn?.addEventListener('click', function() {
                sendAjaxMessage(mainChatTextarea.value, this, true);
            });
            mainChatTextarea?.addEventListener('keydown', function(event) {
                if (event.key === 'Enter' && !event.shiftKey) {
                    event.preventDefault();
                    mainChatSendBtn.click();
                }
            });
            renderChatGroupTabs();

            document.addEventListener('visibilitychange', () => {
                isPollingPaused = document.hidden;
                if (isPollingPaused) {
                    stopChatStream();
                }
                if (!isPollingPaused) {
                    statusBackoffMs = POLLING_INTERVAL;
                    chatBackoffMs = CHAT_POLLING_INTERVAL;
                    if (CHAT_STREAM_ENABLED) {
                        startChatStream();
                    }
                    runStatusPoll();
                    runChatPoll();
                }
            });

            const acknowledgeSosBanner = () => {
                if (activeSosNodeId) {
                    acknowledgedSosNodes.add(activeSosNodeId);
                }
                activeSosNodeId = null;
                const sosBanner = document.getElementById('sos-banner');
                if (sosBanner) {
                    sosBanner.style.display = 'none';
                }
                updateSosAudioState();
            };

            const sosBannerAckBtn = document.getElementById('sos-banner-ack-btn');
            sosBannerAckBtn?.addEventListener('click', acknowledgeSosBanner);

            const sosBannerCloseBtn = document.getElementById('sos-banner-close');
            sosBannerCloseBtn?.addEventListener('click', acknowledgeSosBanner);

            document.getElementById('sos-banner-open-btn')?.addEventListener('click', () => {
                openAdminPanel('actions');
            });

            document.getElementById('sos-banner-mute-btn')?.addEventListener('click', () => {
                sosMutedUntil = Date.now() + (5 * 60 * 1000);
                scheduleMuteCountdown();
                updateSosButtons();
                updateSosAudioState();
            });

            document.getElementById('sos-banner-sound-btn')?.addEventListener('click', () => {
                sosAudioEnabled = !sosAudioEnabled;
                ensureSosAudioContext();
                updateSosButtons();
                updateSosAudioState();
                gbUpdateSoundBanner();
            });

            window.addEventListener('resize', positionSosPopup);

            const successAlerts = document.querySelectorAll('.alert.success');
            if (successAlerts.length) {
                setTimeout(() => {
                    successAlerts.forEach(alert => alert.remove());
                }, 8000);
            }

            initModals();
            // Community stock summary in the status panel (every 60 s; the Stock panel refreshes it too).
            if (window.GBStockView) {
                window.GBStockView.watchSummary(document.getElementById('gb-stock-summary'), 60000);
            }
            initMap();
            updateNodeScopeUi();
            gbInitOps();
            startStatusPolling();
            setInterval(refreshNodeAges, 30000);
            // After a form action: reopen the panel it came from, showing the result.
            const gbReopenPanel = window.GB_MOP_CFG.reopenPanel;
            if (gbReopenPanel) {
                openAdminPanel(gbReopenPanel.replace('modal-', ''));
            }
            const gbFlash = document.getElementById('mop-flash');
            if (gbFlash && !gbFlash.classList.contains('mop-flash-error')) {
                setTimeout(() => gbFlash.remove(), 15000);
            }
        });

        // Keep open panels clear of the SOS cards (top) and the warning banners (bottom).
        (function gbKeepPanelsClear() {
            function shown(el) { return !!el && getComputedStyle(el).display !== 'none' && el.offsetHeight > 0; }
            function layout() {
                const open = !!document.querySelector('.modal-overlay.active')
                    || ['user-edit-modal', 'broadcast-edit-modal', 'confirm-action-modal', 'dm-chat-modal']
                        .some(id => { const m = document.getElementById(id); return !!m && m.style.display === 'flex'; });
                document.body.classList.toggle('gb-modal-open', open);
                const sos = document.getElementById('sos-popup-container');
                const sosBannerEl = document.getElementById('sos-banner');
                const bannerH = shown(sosBannerEl) ? sosBannerEl.offsetHeight : 0;
                const top = (open && shown(sos) && sos.querySelector('.sos-popup') ? sos.offsetHeight + 24 : 16) + bannerH;
                const banners = document.getElementById('gb-ops-banners');
                const anyBanner = !!banners && Array.from(banners.children).some(b => !b.hidden && b.offsetHeight > 0);
                const bottom = anyBanner ? banners.offsetHeight + 26 : 16;
                const root = document.documentElement.style;
                if (root.getPropertyValue('--gb-banner-h') !== bannerH + 'px') root.setProperty('--gb-banner-h', bannerH + 'px');
                if (root.getPropertyValue('--gb-top-reserve') !== top + 'px') root.setProperty('--gb-top-reserve', top + 'px');
                if (root.getPropertyValue('--gb-bottom-reserve') !== bottom + 'px') root.setProperty('--gb-bottom-reserve', bottom + 'px');
            }
            document.addEventListener('click', () => setTimeout(layout, 0), true);
            window.addEventListener('resize', layout);
            setInterval(layout, 700);  // banners and SOS cards come and go with the live updates
            layout();
        })();
