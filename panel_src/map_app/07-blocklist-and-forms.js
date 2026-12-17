        // ===== panel_src/map_app/07-blocklist-and-forms.js =====
        // --- NEW: Blocklist Management Functions ---
    const blocklistContainer = document.getElementById('blocklist-container');
    const addBlocklistForm = document.getElementById('add-to-blocklist-form');
    const newBlockedEmailInput = document.getElementById('new-blocked-email');

    async function fetchBlocklist() {
        try {
            const response = await fetch('/map-items/api_manage_blocklist.php?action=get_blocklist');
            if (!response.ok) {
                renderBlocklistError('Failed to fetch blocklist from server.');
                return;
            }
            const data = await response.json();
            if (data.success) {
                renderBlocklist(data.blocklist);
            } else {
                renderBlocklistError(data.message || 'An unknown error occurred.');
            }
        } catch (error) {
            renderBlocklistError('Error connecting to the server.');
            console.error('Fetch Blocklist Error:', error);
        }
    }

    function renderBlocklist(emails) {
        blocklistContainer.innerHTML = '';
        if (!emails || emails.length === 0) {
            blocklistContainer.innerHTML = '<p class="text-slate-500">The email blocklist is empty.</p>';
            return;
        }
        emails.forEach(email => {
            const emailEl = document.createElement('div');
            emailEl.className = 'bg-black/20 p-2 rounded text-sm flex justify-between items-center';
            emailEl.innerHTML = `
                <span class="font-mono text-slate-300">${escapeHTML(email)}</span>
                <button type="button" class="btn btn-red btn-sm remove-email-btn" data-email="${escapeHTML(email)}">Remove</button>
            `;
            blocklistContainer.appendChild(emailEl);
        });
    }

    function renderBlocklistError(message) {
        blocklistContainer.innerHTML = `<p class="text-red-400">${escapeHTML(message)}</p>`;
    }

    async function addBlockedEmail(email) {
        const formData = new FormData();
        formData.append('action', 'add_to_blocklist');
        formData.append('email', email);
        formData.append('csrf_token', csrfToken);

        try {
            const response = await fetch('/map-items/api_manage_blocklist.php', { method: 'POST', body: formData });
            const data = await response.json();
            if (!data.success) {
                alert('Error: ' + data.message);
            }
            fetchBlocklist(); // Refresh the list
        } catch (error) {
            alert('An error occurred while adding the email.');
            console.error('Add Email Error:', error);
        }
    }

    async function removeBlockedEmail(email) {
        const formData = new FormData();
        formData.append('action', 'remove_from_blocklist');
        formData.append('email', email);
        formData.append('csrf_token', csrfToken);

        try {
            const response = await fetch('/map-items/api_manage_blocklist.php', { method: 'POST', body: formData });
            const data = await response.json();
            if (!data.success) {
                alert('Error: ' + data.message);
            }
            fetchBlocklist(); // Refresh the list
        } catch (error) {
            alert('An error occurred while removing the email.');
            console.error('Remove Email Error:', error);
        }
    }

    addBlocklistForm.addEventListener('submit', function(e) {
        e.preventDefault();
        const emailToAdd = newBlockedEmailInput.value.trim();
        if (emailToAdd) {
            addBlockedEmail(emailToAdd);
            newBlockedEmailInput.value = '';
        }
    });

    blocklistContainer.addEventListener('click', function(e) {
        if (e.target.classList.contains('remove-email-btn')) {
            const emailToRemove = e.target.dataset.email;
            if (emailToRemove && confirm(`Are you sure you want to unblock "${emailToRemove}"?`)) {
                removeBlockedEmail(emailToRemove);
            }
        }
    });

        initStatusTab();

        // Settings, Dispatcher service card: while a restart runs, fetch the card every 3 s and swap it.
        (function () {
            const card = document.getElementById('dispatcher-service-card');
            if (!card || card.dataset.live !== '1') return;
            const poll = async () => {
                let data = null;
                try {
                    const resp = await fetch('/map-items/api_dispatcher_service.php', { cache: 'no-store', credentials: 'same-origin' });
                    if (resp.ok) data = await resp.json();
                } catch (e) { /* the server is busy: try again */ }
                if (data && typeof data.html === 'string') {
                    card.innerHTML = data.html;
                    card.querySelectorAll('.gb-local-time[data-ts]').forEach((el) => {
                        const ts = Number(el.dataset.ts);
                        if (ts) el.textContent = new Date(ts * 1000).toLocaleString([], { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' });
                    });
                    if (!data.live) return;
                }
                setTimeout(poll, 3000);
            };
            setTimeout(poll, 3000);
        })();

        // Radio tab: fetch the tab's parts and swap in only what changed, so results, the auto-undo
        // countdown, firmware progress and settings stay current without page reloads. Every 3 s
        // while something is pending, every 20 s otherwise; only while the Radio tab is shown.
        // A part being edited (focus or typed changes) is left alone.
        (function () {
            const tab = document.getElementById('radio-content');
            if (!tab) return;
            const lastHtml = {};
            let timer = null;
            const localTimes = (root) => root.querySelectorAll('.gb-local-time[data-ts]').forEach((el) => {
                const ts = Number(el.dataset.ts);
                if (ts) el.textContent = new Date(ts * 1000).toLocaleString([], { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' });
            });
            const tick = () => tab.querySelectorAll('.gb-countdown[data-deadline]').forEach((el) => {
                const left = Math.round(Number(el.dataset.deadline) - Date.now() / 1000);
                el.textContent = left > 0 ? `(in ${Math.floor(left / 60)}:${String(left % 60).padStart(2, '0')})` : '(now)';
            });
            tick();
            setInterval(tick, 1000);
            tab.addEventListener('input', (e) => { const f = e.target.closest('form'); if (f) f.dataset.dirty = '1'; });
            tab.addEventListener('change', (e) => { const f = e.target.closest('form'); if (f) f.dataset.dirty = '1'; });
            const busy = (part) => part.contains(document.activeElement) && document.activeElement !== document.body
                || !!part.querySelector('form[data-dirty="1"]');
            const shown = () => !document.hidden && getComputedStyle(tab).display !== 'none';
            const schedule = (live) => { clearTimeout(timer); timer = setTimeout(poll, live ? 3000 : 20000); };
            const poll = async () => {
                if (!shown()) { schedule(false); return; }
                let data = null;
                try {
                    const resp = await fetch('/map-items/api_radio_tab.php', { cache: 'no-store', credentials: 'same-origin' });
                    if (resp.ok) data = await resp.json();
                } catch (e) { /* server busy or restarting: try again */ }
                const modalOpen = getComputedStyle(document.getElementById('confirm-action-modal')).display !== 'none';
                if (data && data.parts && !modalOpen) {
                    tab.querySelectorAll('[data-radio-part]').forEach((part) => {
                        const name = part.dataset.radioPart;
                        const html = data.parts[name];
                        if (typeof html !== 'string' || html === lastHtml[name] || busy(part)) return;
                        const openDetails = [...part.querySelectorAll('details')].map((d) => d.open);
                        part.innerHTML = html;
                        part.querySelectorAll('details').forEach((d, i) => { if (openDetails[i]) d.open = true; });
                        localTimes(part);
                        lastHtml[name] = html;
                    });
                    tick();
                    const fwRow = document.getElementById('radio-summary-firmware');
                    if (fwRow && data.firmware_version) fwRow.textContent = data.firmware_version;
                }
                schedule(data ? data.live : true);
            };
            const card = document.getElementById('radio-firmware-card');
            schedule(card && card.dataset.live === '1');
            document.addEventListener('visibilitychange', () => { if (!document.hidden && shown()) { clearTimeout(timer); poll(); } });
            document.querySelectorAll('.tab-button[data-tab="radio"]').forEach((b) => b.addEventListener('click', () => { clearTimeout(timer); setTimeout(poll, 300); }));
        })();

        // Server-rendered times (PHP here runs in UTC): show them in the browser's local time.
        document.querySelectorAll('.gb-local-time[data-ts]').forEach((el) => {
            const ts = Number(el.dataset.ts);
            if (ts) el.textContent = new Date(ts * 1000).toLocaleString([], { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' });
        });

        // Links that open another tab (SOS tab -> Users / Settings), and the alert banner -> SOS tab.
        document.addEventListener('click', (e) => {
            const link = e.target.closest('[data-tab-link]');
            if (!link) return;
            const btn = document.querySelector('.tab-button[data-tab="' + link.dataset.tabLink + '"]');
            if (btn) { e.preventDefault(); btn.click(); window.scrollTo(0, 0); }
        });
        if (sosBannerText) {
            sosBannerText.style.cursor = 'pointer';
            sosBannerText.setAttribute('data-tab-link', 'sos');
        }

        const sosBannerCloseBtn = document.getElementById('sos-banner-close');
        sosBannerCloseBtn?.addEventListener('click', () => {
            if (activeSosNodeId) {
                acknowledgedSosNodes.add(activeSosNodeId);
            }
            sosBanner.style.display = 'none';
            gbKeepClearOfSosBanner();
        });

        const confirmModal = document.getElementById('confirm-action-modal');
        const confirmModalText = document.getElementById('confirm-modal-text');
        const confirmBtn = document.getElementById('confirm-modal-confirm-btn');
        const cancelBtn = document.getElementById('confirm-modal-cancel-btn');
        let formToSubmit = null;
        function showConfirmModal(message, formElement) {
            formToSubmit = formElement;
            confirmModalText.innerHTML = message;
            confirmModal.style.display = 'flex';
        }
        function hideConfirmModal() {
            confirmModal.style.display = 'none';
            formToSubmit = null;
        }
        confirmBtn.addEventListener('click', () => { if (formToSubmit) { gbEnsureReturnTab(formToSubmit); if (formToSubmit.id === 'save-settings-form' && window.gbSettingsMarkSaved) { window.gbSettingsMarkSaved(); } if (formToSubmit.id === 'noaa-settings-form' && window.gbNoaaSettingsMarkSaved) { window.gbNoaaSettingsMarkSaved(); } formToSubmit.submit(); } hideConfirmModal(); });
        cancelBtn.addEventListener('click', hideConfirmModal);

        document.querySelectorAll('.collapse-toggle').forEach(btn => {
            btn.addEventListener('click', function() {
                const targetId = this.getAttribute('data-target');
                const target = document.getElementById(targetId);
                if (!target) {
                    return;
                }
                const isHidden = target.style.display === 'none';
                target.style.display = isHidden ? '' : 'none';
                this.textContent = isHidden ? 'Collapse' : 'Expand';
                this.setAttribute('aria-expanded', isHidden ? 'true' : 'false');
            });
        });
        
        // Every POST form asks for confirmation first. One listener on the document (not one per
        // form at page load), so forms in cards that live updates replace (gb_live.js) ask too.
        // Forms with their own handler below are skipped; so is a form already handled
        // (stand-down, data-confirm) or cancelled by its own inline confirm().
        const gbOwnSubmitHandler = ['broadcast-modal-delete-form', 'user-modal-delete-form', 'save-settings-form', 'export-email-quarantine-form', 'clear-sos-log-form', 'admin-clear-sos-form', 'db-maintenance-form', 'auto-backup-settings-form', 'noaa-scan-form', 'noaa-settings-form'];
        const gbConfirmById = {
            'clear-chat-history-form': (f) => `Permanently delete all ${gbN('chat', f)} chat messages? This is the message history used to review incidents. A backup copy of the database is saved first.`,
            'clear-email-queue-form': (f) => `Delete ${gbN('email_queue', f)} email(s) that have not been sent yet? They may include SOS emails and admin notices, and will never be delivered. A backup copy of the database is saved first.`,
            'clear-email-quarantine-form': (f) => `Delete ${gbN('email_quarantine', f)} quarantined (undeliverable) email(s)? A backup copy of the database is saved first.`,
            'clear-dead-letter-queue-form': (f) => `Delete all ${gbN('dead_letters', f)} failed command(s)? Each one is an action that did not happen: review them first. A backup copy of the database is saved first.`,
        };
        document.addEventListener('submit', function(e) {
            const form = e.target;
            if (!(form instanceof HTMLFormElement) || form.getAttribute('method') !== 'POST' || e.defaultPrevented) {
                return;
            }
            if (gbOwnSubmitHandler.includes(form.id)) {
                return;
            }
            {
                let confirmationMessage = 'Are you sure you want to proceed?';
                if (form.querySelector('input[name="action"][value="delete_user"]')) {
                    confirmationMessage = 'Are you sure you want to permanently delete this user?';
                } else if (form.querySelector('input[name="action"][value="delete_dead_letter_command"]')) {
                    confirmationMessage = 'Delete this dead-letter row?';
                } else if (form.dataset.confirm) {
                    confirmationMessage = form.dataset.confirm;
                } else if (form.querySelector('input[name="action"][value="requeue_dead_letter_command"]')) {
                    confirmationMessage = 'Requeue this dead-letter command for processing now?';
                }
                if (gbConfirmById[form.id]) {
                    confirmationMessage = gbConfirmById[form.id](form);
                }
                e.preventDefault();
                showConfirmModal(confirmationMessage, form);
            }
        });

        // Counts for confirmation texts: the form's own data-gb-n (kept current by live updates),
        // else the count when the page loaded.
        const gbCnt = window.GB_MAP_CFG.counts;
        const gbN = (k, form) => {
            const own = form && form.dataset ? form.dataset.gbN : undefined;
            if (own !== undefined && own !== '') return String(own);
            return (gbCnt[k] === null || gbCnt[k] === undefined) ? 'all' : String(gbCnt[k]);
        };
        const gbFormNode = (form) => escapeHTML(String(form?.querySelector('input[name="node_id"]')?.value || 'this node'));
        
        
        const clearSosForm = document.getElementById('clear-sos-log-form');
        if(clearSosForm) { clearSosForm.addEventListener('submit', function(e) { e.preventDefault(); showConfirmModal(`Delete ${gbN('sos_closed')} closed SOS record(s), the history of past emergencies? Active SOS (${gbN('sos_active')}) are kept. A backup copy of the database is saved first.`, this); }); }
        
        const adminClearSosForm = document.getElementById('admin-clear-sos-form');
        if(adminClearSosForm) { adminClearSosForm.addEventListener('submit', function(e) { e.preventDefault(); showConfirmModal(`Stand down SOS #${this.elements.incident_id.value} from ${gbFormNode(this)}? The sender and responders are told it is over and check-ins stop. Only do this once the person is confirmed safe.`, this); }); }

        const broadcastDeleteForm = document.getElementById('broadcast-modal-delete-form');
        if (broadcastDeleteForm) { broadcastDeleteForm.addEventListener('submit', function(e) { e.preventDefault(); showConfirmModal('Are you sure you want to permanently delete this broadcast job?', this); }); }

        const userDeleteForm = document.getElementById('user-modal-delete-form');
        if (userDeleteForm) { userDeleteForm.addEventListener('submit', function(e) { e.preventDefault(); showConfirmModal(`Permanently delete subscriber ${gbFormNode(this)}? Their name, phone, address and tags are lost, and their radio stops getting alerts until they subscribe again. A backup copy of the database is saved first.`, this); }); }

        const dbMaintenanceForm = document.getElementById('db-maintenance-form');
        const dbMaintenanceButtons = document.querySelectorAll('.db-maintenance-btn');
        if (dbMaintenanceForm && dbMaintenanceButtons.length) {
            const maintenanceActionInput = document.getElementById('maintenance_action_input');
            dbMaintenanceButtons.forEach((btn) => {
                btn.addEventListener('click', function(e) {
                    e.preventDefault();
                    const action = this.getAttribute('data-action') || '';
                    const message = this.getAttribute('data-confirm') || 'Are you sure you want to proceed?';
                    if (maintenanceActionInput) {
                        maintenanceActionInput.value = action;
                    }
                    showConfirmModal(message, dbMaintenanceForm);
                });
            });
        }

        // Forms that carry their own confirmation text (Radio tab).
        document.body.addEventListener('submit', function(e) {
            const form = e.target;
            if (form.matches && form.matches('form[data-confirm]')) {
                e.preventDefault();
                showConfirmModal(form.getAttribute('data-confirm'), form);
            }
        });

        document.body.addEventListener('submit', function(e) {
            if (e.target.matches('.stand-down-form')) {
                e.preventDefault();
                showConfirmModal('Are you sure you want to stand down this SOS alert? This will clear the alert and notify all responders.', e.target);
            }
        });
        function toggleJobFields(form) {
            if (!form) return;
            const selector = form.querySelector('.job-type-selector');
            if (!selector) return;
            const type = selector.value;
            const recurringFields = form.querySelector('.recurring-fields');
            const eventFields = form.querySelector('.event-fields');
            if (!recurringFields || !eventFields) return;
            if (type === 'recurring') {
                recurringFields.style.display = 'block'; eventFields.style.display = 'none';
                recurringFields.querySelectorAll('input, select').forEach(el => el.disabled = false);
                eventFields.querySelectorAll('input, select').forEach(el => el.disabled = true);
                recurringFields.querySelectorAll('input[type="time"]').forEach(el => el.required = true);
                eventFields.querySelectorAll('input[type="datetime-local"]').forEach(el => el.required = false);
            } else {
                recurringFields.style.display = 'none'; eventFields.style.display = 'block';
                recurringFields.querySelectorAll('input, select').forEach(el => el.disabled = true);
                eventFields.querySelectorAll('input, select').forEach(el => el.disabled = false);
                recurringFields.querySelectorAll('input[type="time"]').forEach(el => el.required = false);
                eventFields.querySelectorAll('input[type="datetime-local"]').forEach(el => el.required = true);
            }
        }
        const broadcastEditForm = document.getElementById('broadcast-edit-form');
        if (broadcastEditForm) {
            toggleJobFields(broadcastEditForm);
            const selector = broadcastEditForm.querySelector('.job-type-selector');
            if (selector) { selector.addEventListener('change', () => toggleJobFields(broadcastEditForm)); }
        }

        const serverMessagePrefixes = ['☀️', '🔮', '⚡️', '🗓️', '📧', '🤖', '☁️', '🆘'];
        const mainChatTextarea = document.getElementById('main-chat-textarea');
        const mainChatSendBtn = document.getElementById('main-chat-send-btn');
        const mainChatBellBtn = document.getElementById('main-chat-bell-btn');
        const dmModal = document.getElementById('dm-chat-modal');
        const dmChatTitle = document.getElementById('dm-chat-title');
        const dmChatWindow = document.getElementById('dm-chat-window');
        const dmChatContainer = document.getElementById('dm-chat-messages-container');
        const dmChatForm = document.getElementById('dm-chat-form');
        const dmChatTextarea = document.getElementById('dm-chat-textarea');
        const dmChatSendBtn = document.getElementById('dm-chat-send-btn');
        const dmChatBellBtn = document.getElementById('dm-chat-bell-btn');
        const dmChatUserBtn = document.getElementById('dm-chat-user-btn');
        const dmTargetNodeIdInput = document.getElementById('dm-target-node-id-input');
        const closeDmModalBtn = document.getElementById('close-dm-modal-btn');
        const userEditModal = document.getElementById('user-edit-modal');
        const userEditForm = document.getElementById('user-edit-form');
        const closeUserModalBtnHeader = document.getElementById('close-user-modal-btn');
        const closeUserModalBtnFooter = document.getElementById('close-user-modal-btn-footer');
        const userModalTitle = document.getElementById('user-modal-title').querySelector('span');
        const broadcastEditModal = document.getElementById('broadcast-edit-modal');
        const closeBroadcastModalBtnHeader = document.getElementById('close-broadcast-modal-btn');
        const closeBroadcastModalBtnFooter = document.getElementById('close-broadcast-modal-btn-footer');
        const clearUserPasswordForm = document.getElementById('clear-user-password-form');
        
