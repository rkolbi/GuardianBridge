            // ===== panel_src/mop_app/09-user-info-and-ops-notes.js =====
            function toggleJobFields(form) {
                if (!form) return;
                const typeSelector = form.querySelector('.job-type-selector');
                const type = typeSelector ? typeSelector.value : 'recurring';
                const recurringFields = form.querySelector('.recurring-fields');
                const eventFields = form.querySelector('.event-fields');
                if (recurringFields && eventFields) {
                    if (type === 'event') {
                        recurringFields.style.display = 'none';
                        eventFields.style.display = '';
                    } else {
                        recurringFields.style.display = '';
                        eventFields.style.display = 'none';
                    }
                }
            }

            function formatAddress(address) {
                if (!address || typeof address !== 'object') return '—';
                const parts = [address.street, address.city, address.state, address.zip].filter(Boolean);
                return parts.length > 0 ? parts.join(', ') : '—';
            }

            function formatValue(value) {
                if (value === null || value === undefined || value === '') return '—';
                if (Array.isArray(value)) return value.length ? value.join(', ') : '—';
                if (typeof value === 'boolean') return value ? 'Yes' : 'No';
                return String(value);
            }

            function normalizeOpsNotesValue(value) {
                if (value === null || value === undefined) return '';
                return String(value);
            }

            function getOpsNotesDraftValue(nodeId, fallbackValue) {
                const key = String(nodeId || '');
                if (key && opsNotesDraftByNode.has(key)) {
                    return normalizeOpsNotesValue(opsNotesDraftByNode.get(key));
                }
                return normalizeOpsNotesValue(fallbackValue);
            }

            function renderOpsNotesEditorHtml(nodeId, currentValue, contextLabel = '') {
                const safeNode = String(nodeId || '');
                const safeContext = String(contextLabel || '');
                const value = getOpsNotesDraftValue(safeNode, currentValue);
                return `
                    <div class="ops-notes-editor" data-node-id="${escapeHTML(safeNode)}" data-context="${escapeHTML(safeContext)}">
                        <textarea class="ops-notes-input" rows="4" placeholder="Add or update Ops Notes...">${escapeHTML(value)}</textarea>
                        <div class="ops-notes-actions">
                            <button type="button" class="ops-notes-save-btn">Save Ops Notes</button>
                            <span class="ops-notes-status" aria-live="polite"></span>
                        </div>
                    </div>
                `;
            }

            function selectorEscape(value) {
                const raw = String(value || '');
                if (typeof CSS !== 'undefined' && CSS && typeof CSS.escape === 'function') {
                    return CSS.escape(raw);
                }
                return raw.replace(/[^a-zA-Z0-9_-]/g, '\\$&');
            }

            function setOpsNotesStatus(nodeId, statusClass, message) {
                const key = String(nodeId || '');
                if (!key) return;
                const selectorNode = selectorEscape(key);
                document.querySelectorAll(`.ops-notes-editor[data-node-id="${selectorNode}"] .ops-notes-status`).forEach((el) => {
                    el.classList.remove('ok', 'err');
                    if (statusClass) {
                        el.classList.add(statusClass);
                    }
                    el.textContent = message || '';
                });
            }

            function updateLocalOpsNotesCache(nodeId, value) {
                const key = String(nodeId || '');
                if (!key) return;
                const normalized = normalizeOpsNotesValue(value);
                opsNotesDraftByNode.delete(key);
                if (lastFetchedSubscribers[key] && typeof lastFetchedSubscribers[key] === 'object') {
                    lastFetchedSubscribers[key].ops_notes = normalized;
                } else {
                    lastFetchedSubscribers[key] = { ops_notes: normalized };
                }
                if (lastFetchedNodesById[key] && typeof lastFetchedNodesById[key] === 'object') {
                    lastFetchedNodesById[key].ops_notes = normalized;
                }
                const selectorNode = selectorEscape(key);
                document.querySelectorAll(`.ops-notes-editor[data-node-id="${selectorNode}"] .ops-notes-input`).forEach((el) => {
                    if (document.activeElement !== el) {
                        el.value = normalized;
                    }
                });
            }

            async function saveOpsNotesForNode(nodeId, notesValue, buttonEl) {
                const key = String(nodeId || '').trim();
                if (!key) {
                    return { success: false, message: 'Node ID is required.' };
                }
                const formData = new FormData();
                formData.append('ajax', 'true');
                formData.append('action', 'update_ops_notes');
                formData.append('node_id', key);
                formData.append('ops_notes', notesValue);
                formData.append('csrf_token', csrfToken);

                const originalText = buttonEl ? buttonEl.textContent : '';
                if (buttonEl) {
                    buttonEl.disabled = true;
                    buttonEl.textContent = 'Saving...';
                }

                try {
                    const response = await fetch(window.location.href, { method: 'POST', body: formData });
                    if (!response.ok) {
                        return { success: false, message: `Save failed (${response.status})` };
                    }
                    const payload = await response.json();
                    if (!payload || !payload.success) {
                        return { success: false, message: (payload && payload.message) ? String(payload.message) : 'Save failed.' };
                    }
                    return {
                        success: true,
                        message: String(payload.message || 'Ops Notes saved.'),
                        ops_notes: normalizeOpsNotesValue(payload.ops_notes)
                    };
                } catch (error) {
                    console.error('Failed to save Ops Notes:', error);
                    return { success: false, message: 'Network error while saving Ops Notes.' };
                } finally {
                    if (buttonEl) {
                        buttonEl.disabled = false;
                        buttonEl.textContent = originalText || 'Save Ops Notes';
                    }
                }
            }

            function updateAddressCoordToggle() {
                if (!addressLatInput || !addressLonInput || !useAddressCoordsInput) return;
                const lat = parseCoord(addressLatInput.value, -90, 90);
                const lon = parseCoord(addressLonInput.value, -180, 180);
                const valid = lat !== null && lon !== null;
                useAddressCoordsInput.disabled = !valid;
                if (!valid) {
                    useAddressCoordsInput.checked = false;
                }
                if (addressCoordsWarning) {
                    addressCoordsWarning.style.display = valid ? 'none' : 'block';
                }
            }

            function setUserInfoPopupMinimized(minimized) {
                if (!userInfoPopup) return;
                userInfoPopupMinimized = !!minimized;
                userInfoPopup.classList.toggle('minimized', userInfoPopupMinimized);
                if (userInfoMinimizeBtn) {
                    userInfoMinimizeBtn.textContent = userInfoPopupMinimized ? '+' : '-';
                    userInfoMinimizeBtn.setAttribute('aria-label', userInfoPopupMinimized ? 'Expand Info panel' : 'Minimize Info panel');
                    userInfoMinimizeBtn.title = userInfoPopupMinimized ? 'Expand' : 'Minimize';
                }
            }

            function openUserInfoPopup(nodeId) {
                if (!nodeId) return;
                if (!userInfoPopup || !userInfoBody || !userInfoTitle) return;
                const user = lastFetchedSubscribers[nodeId] || {};
                const nodeData = lastFetchedNodesById[nodeId] || {};
                const merged = { ...user, ...nodeData };
                const displayName = merged.name || merged.full_name || nodeId;
                userInfoTitle.textContent = `INFO: ${nodeId}/${displayName}`;
                const meshLat = formatCoord(nodeData.latitude, -90, 90);
                const meshLon = formatCoord(nodeData.longitude, -180, 180);
                const addrLat = formatCoord(merged.address_lat, -90, 90);
                const addrLon = formatCoord(merged.address_lon, -180, 180);
                const lastHeard = formatRelativeAge(nodeData.lastHeard);

                const rows = [
                    ['Node ID', nodeId],
                    ['Username', merged.name],
                    ['Full Name', merged.full_name],
                    ['Role', merged.role],
                    ['Last Heard', lastHeard],
                    ['SOS', merged.sos],
                    ['Email', merged.email],
                    ['Phone 1', merged.phone_1],
                    ['Phone 2', merged.phone_2],
                    ['Address', formatAddress(merged.address)],
                    ['Mesh Lat', meshLat],
                    ['Mesh Lon', meshLon],
                    ['Address Lat', addrLat],
                    ['Address Lon', addrLon],
                    ['Use Address Coords', merged.use_address_coords],
                    ['Tags', merged.tags],
                    ['SOS Notify', merged.sos_notify],
                    ['Notes', merged.notes],
                    ['POC / NOK', merged.poc_info],
                    ['Alerts', merged.alerts],
                    ['Weather', merged.weather],
                    ['Daily Forecast', merged.scheduled_daily_forecast],
                    ['Email Send', merged.email_send],
                    ['Email Receive', merged.email_receive],
                    ['Email Broadcast', merged.emailbroadcast],
                    ['Node Tag Send', merged.node_tag_send],
                    ['Blocked', merged.blocked]
                ];

                userInfoBody.innerHTML = rows.map(([label, value]) => `
                    <div class="user-info-row">
                        <div class="user-info-label">${escapeHTML(label)}</div>
                        <div class="user-info-value">${escapeHTML(formatValue(value))}</div>
                    </div>
                `).join('') + `
                    <div class="sos-popup-section">Ops Notes</div>
                    ${renderOpsNotesEditorHtml(nodeId, merged.ops_notes, 'info')}
                `;

                setUserInfoPopupMinimized(false);
                userInfoPopup.style.display = 'flex';
            }

            function closeUserInfoPopup() {
                if (!userInfoPopup) return;
                userInfoPopup.style.display = 'none';
                setUserInfoPopupMinimized(false);
            }

            const dmModal = document.getElementById('dm-chat-modal');
            const dmChatTitleBtn = document.getElementById('dm-chat-title-btn');
            const dmChatWindow = document.getElementById('dm-chat-window');
            const dmChatContainer = document.getElementById('dm-chat-messages-container');
            const dmChatForm = document.getElementById('dm-chat-form');
            const dmChatTextarea = document.getElementById('dm-chat-textarea');
            const dmChatSendBtn = document.getElementById('dm-chat-send-btn');
            const dmChatBellBtn = document.getElementById('dm-chat-bell-btn');
            const dmChatMapBtn = document.getElementById('dm-chat-map-btn');
            const dmChatInfoBtn = document.getElementById('dm-chat-info-btn');
            const dmChatUserBtn = document.getElementById('dm-chat-user-btn');
            const mainChatTextarea = document.getElementById('main-chat-textarea');
            const mainChatSendBtn = document.getElementById('main-chat-send-btn');
            const mainChatBellBtn = document.getElementById('main-chat-bell-btn');
            const dmTargetNodeIdInput = document.getElementById('dm-target-node-id-input');
            const userInfoPopup = document.getElementById('user-info-popup');
            const userInfoTitle = document.getElementById('user-info-title');
            const userInfoBody = document.getElementById('user-info-body');
            const userInfoMinimizeBtn = document.getElementById('user-info-minimize');
            const userInfoCloseBtn = document.getElementById('user-info-close');
            const sosPopupContainer = document.getElementById('sos-popup-container');
            const userEditModal = document.getElementById('user-edit-modal');
            const userEditForm = document.getElementById('user-edit-form');
            const addressLatInput = userEditForm?.querySelector('input[name="address_lat"]');
            const addressLonInput = userEditForm?.querySelector('input[name="address_lon"]');
            const useAddressCoordsInput = userEditForm?.querySelector('input[name="use_address_coords"]');
            const addressCoordsWarning = document.getElementById('address-coords-warning');
            const closeUserModalBtnHeader = document.getElementById('close-user-modal-btn');
            const closeUserModalBtnFooter = document.getElementById('close-user-modal-btn-footer');
            const userModalTitle = document.getElementById('user-modal-title')?.querySelector('span');
            const broadcastEditModal = document.getElementById('broadcast-edit-modal');
            const closeBroadcastModalBtnHeader = document.getElementById('close-broadcast-modal-btn');
            const closeBroadcastModalBtnFooter = document.getElementById('close-broadcast-modal-btn-footer');

            document.body.addEventListener('input', (event) => {
                const inputEl = event.target && event.target.closest ? event.target.closest('.ops-notes-input') : null;
                if (!inputEl) return;
                const editorEl = inputEl.closest('.ops-notes-editor');
                const nodeId = String(editorEl?.dataset?.nodeId || '').trim();
                if (!nodeId) return;
                opsNotesDraftByNode.set(nodeId, inputEl.value);
                setOpsNotesStatus(nodeId, '', '');
            });

            document.body.addEventListener('click', async (event) => {
                const saveBtn = event.target && event.target.closest ? event.target.closest('.ops-notes-save-btn') : null;
                if (!saveBtn) return;
                event.preventDefault();
                const editorEl = saveBtn.closest('.ops-notes-editor');
                const nodeId = String(editorEl?.dataset?.nodeId || '').trim();
                const inputEl = editorEl ? editorEl.querySelector('.ops-notes-input') : null;
                const nextNotes = inputEl ? normalizeOpsNotesValue(inputEl.value) : '';
                if (!nodeId) {
                    alert('Unable to save Ops Notes: missing Node ID.');
                    return;
                }
                setOpsNotesStatus(nodeId, '', 'Saving...');
                const result = await saveOpsNotesForNode(nodeId, nextNotes, saveBtn);
                if (result.success) {
                    updateLocalOpsNotesCache(nodeId, result.ops_notes);
                    setOpsNotesStatus(nodeId, 'ok', result.message || 'Saved.');
                } else {
                    setOpsNotesStatus(nodeId, 'err', result.message || 'Save failed.');
                }
            });

            function openUserEditModal(userData) {
                if (!userEditModal || !userEditForm) return;
                setLocalUserRecord(userData?.node_id, userData);
                if (userModalTitle) userModalTitle.textContent = `${userData.node_id} / ${userData.name || userData.node_id}`;
                userEditForm.querySelector('input[name="node_id"]').value = userData.node_id;
                userEditForm.querySelector('input[name="name"]').value = userData.name || '';
                userEditForm.querySelector('input[name="full_name"]').value = userData.full_name || '';
                userEditForm.querySelector('select[name="role"]').value = userData.role || '';
                userEditForm.querySelector('input[name="email"]').value = userData.email || '';
                userEditForm.querySelector('input[name="phone_1"]').value = userData.phone_1 || '';
                userEditForm.querySelector('input[name="phone_2"]').value = userData.phone_2 || '';
                userEditForm.querySelector('input[name="address_street"]').value = userData.address?.street || '';
                userEditForm.querySelector('input[name="address_city"]').value = userData.address?.city || '';
                userEditForm.querySelector('input[name="address_state"]').value = userData.address?.state || '';
                userEditForm.querySelector('input[name="address_zip"]').value = userData.address?.zip || '';
                userEditForm.querySelector('input[name="address_lat"]').value = userData.address_lat ?? '';
                userEditForm.querySelector('input[name="address_lon"]').value = userData.address_lon ?? '';
                userEditForm.querySelector('input[name="use_address_coords"]').checked = !!userData.use_address_coords;
                userEditForm.querySelector('textarea[name="notes"]').value = userData.notes || '';
                userEditForm.querySelector('textarea[name="ops_notes"]').value = userData.ops_notes || '';
                userEditForm.querySelector('textarea[name="poc_info"]').value = userData.poc_info || '';
                userEditForm.querySelector('input[name="tags"]').value = (userData.tags || []).join(', ');
                userEditForm.querySelector('input[name="sos_notify"]').value = userData.sos_notify || '';
                userEditForm.querySelector('input[name="alerts"]').checked = userData.alerts || false;
                userEditForm.querySelector('input[name="weather"]').checked = userData.weather || false;
                userEditForm.querySelector('input[name="scheduled_daily_forecast"]').checked = userData.scheduled_daily_forecast || false;
                userEditForm.querySelector('input[name="email_send"]').checked = userData.email_send || false;
                userEditForm.querySelector('input[name="email_receive"]').checked = userData.email_receive || false;
                userEditForm.querySelector('input[name="emailbroadcast"]').checked = userData.emailbroadcast || false;
                userEditForm.querySelector('input[name="node_tag_send"]').checked = userData.node_tag_send || false;
                userEditForm.querySelector('input[name="blocked"]').checked = userData.blocked || false;
                updateAddressCoordToggle();
                userEditModal.style.display = 'flex';
                document.body.style.overflow = 'hidden';
            }

            function closeUserEditModal() {
                if (!userEditModal) return;
                userEditModal.style.display = 'none';
                restoreBodyOverflow();
            }

            function openBroadcastEditModal(jobData) {
                const broadcastEditForm = document.getElementById('broadcast-edit-form');
                if (!broadcastEditModal || !broadcastEditForm) return;
                broadcastEditModal.querySelector('#broadcast-modal-title span').textContent = `Edit: ${jobData.name || 'Untitled Job'}`;
                broadcastEditForm.querySelector('input[name="job_index"]').value = jobData.job_index;
                document.getElementById('broadcast-modal-delete-form').querySelector('input[name="job_index"]').value = jobData.job_index;
                broadcastEditForm.querySelector('input[name="name"]').value = jobData.name || '';
                let content = jobData.content || '';
                const bellCheckbox = broadcastEditForm.querySelector('input[name="with_bell"]');
                if (content.startsWith("\x07")) {
                    bellCheckbox.checked = true;
                    content = content.substring(1);
                } else {
                    bellCheckbox.checked = false;
                }
                broadcastEditForm.querySelector('textarea[name="content"]').value = content;
                broadcastEditForm.querySelector('input[name="enabled"]').checked = jobData.enabled || false;
                broadcastEditForm.querySelector('input[name="interval_mins"]').value = jobData.interval_mins || 60;
                const jobTypeSelector = broadcastEditForm.querySelector('.job-type-selector');
                if (jobData.days) {
                    jobTypeSelector.value = 'recurring';
                    broadcastEditForm.querySelectorAll('input[name="days[]"]').forEach(cb => {
                        cb.checked = (jobData.days || []).includes(cb.value);
                    });
                    broadcastEditForm.querySelector('input[name="start_time"]').value = jobData.start_time || '';
                    broadcastEditForm.querySelector('input[name="stop_time"]').value = jobData.stop_time || '';
                } else {
                    jobTypeSelector.value = 'event';
                    const formatForInput = (dt) => dt ? dt.replace(' ', 'T') : '';
                    broadcastEditForm.querySelector('input[name="start_datetime"]').value = formatForInput(jobData.start_datetime);
                    broadcastEditForm.querySelector('input[name="stop_datetime"]').value = formatForInput(jobData.stop_datetime);
                }
                toggleJobFields(broadcastEditForm);
                broadcastEditModal.style.display = 'flex';
                document.body.style.overflow = 'hidden';
            }

            function closeBroadcastEditModal() {
                if (!broadcastEditModal) return;
                broadcastEditModal.style.display = 'none';
                restoreBodyOverflow();
            }

            document.querySelectorAll('.job-type-selector').forEach(select => {
                select.addEventListener('change', function() {
                    toggleJobFields(this.closest('form'));
                });
            });
            toggleJobFields(document.getElementById('broadcast-edit-form'));

