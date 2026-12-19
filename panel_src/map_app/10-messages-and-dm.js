        // ===== panel_src/map_app/10-messages-and-dm.js =====
        function formatOptimisticChatTimestamp() {
            const now = new Date();
            const hh = String(now.getHours()).padStart(2, '0');
            const mm = String(now.getMinutes()).padStart(2, '0');
            const month = String(now.getMonth() + 1).padStart(2, '0');
            const day = String(now.getDate()).padStart(2, '0');
            return `${hh}:${mm} ${month}/${day}`;
        }

        function addOptimisticGatewayMessage(messageText) {
            const text = String(messageText || '');
            if (!text.trim()) return '';
            const optimisticToken = `gw-${Date.now()}-${Math.random().toString(16).slice(2)}`;
            const optimisticMessage = {
                from: 'GATEWAY',
                text,
                timestamp: formatOptimisticChatTimestamp(),
                is_dm: false,
                _optimistic: true,
                _optimistic_token: optimisticToken
            };
            const key = getChatMessageKey(optimisticMessage);
            if (key) {
                chatMessageKeys.add(key);
            }
            lastFetchedMessages = lastFetchedMessages.concat(optimisticMessage);
            if (lastFetchedMessages.length > 200) {
                lastFetchedMessages = lastFetchedMessages.slice(-200);
                chatMessageKeys = new Set(lastFetchedMessages.map(getChatMessageKey).filter(Boolean));
            }
            renderAllChats();
            return optimisticToken;
        }

        function removeOptimisticGatewayMessage(optimisticToken) {
            const token = String(optimisticToken || '').trim();
            if (!token) return;
            const beforeCount = lastFetchedMessages.length;
            lastFetchedMessages = lastFetchedMessages.filter((msg) => String(msg?._optimistic_token || '') !== token);
            if (lastFetchedMessages.length !== beforeCount) {
                chatMessageKeys = new Set(lastFetchedMessages.map(getChatMessageKey).filter(Boolean));
                renderAllChats();
            }
        }
        
        function escapeRegExp(string) { return string.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }
        
        function createMessageHTML(msg, subscribers, isDmContext = false) {
            const fromId = msg.from || 'Unknown';
            let text = (msg.text || '').trim();
            let messageType = '', fromName = 'Unknown', hasBell = false;
            let isSystemMessage = false;
            for (const prefix of serverMessagePrefixes) { if (text.replace(/^\x07/, '').startsWith(prefix)) { isSystemMessage = true; break; } }
            if (isSystemMessage) { messageType = 'system'; } 
            else if (fromId === 'GATEWAY') { messageType = 'outgoing'; fromName = 'You (Gateway)'; } 
            else { fromName = (subscribers[fromId] && subscribers[fromId].name) ? subscribers[fromId].name : fromId; messageType = 'incoming'; }
            if (messageType === 'outgoing' && isDmContext) { 
                const parts = text.split(/ (.*)/s); 
                if (parts.length > 1 && parts[0].startsWith('@')) { text = parts[1]; }
            }
            if (text.startsWith("\x07")) { hasBell = true; text = text.substring(1); }
            if (messageType === 'system') { return `<div class="message message-system"><div class="message-content">${escapeHTML(text)}</div></div>`; }
            const dmPrefix = (msg.is_dm && messageType === 'incoming' && !isDmContext) ? '<span class="font-bold text-yellow-400/80">DM: </span>' : '';
            const bellIndicator = hasBell ? '<span class="text-red-400 font-bold" title="Sent with Bell">🔔 </span>' : '';
            return `<div class="message message-${messageType}"><div class="message-username">${escapeHTML(fromName)}</div><div class="message-content">${bellIndicator}${dmPrefix}${escapeHTML(text)}</div><div class="message-meta"><span class="timestamp">${escapeHTML(msg.timestamp || '')}</span></div></div>`;
        }
        
        function sendAjaxMessage(text, button, isBell = false) {
            if (!text.trim() || button.disabled) return;
            const originalButtonText = button.textContent;
            let allButtons = [mainChatSendBtn, mainChatBellBtn, dmChatSendBtn, dmChatBellBtn].filter(b => b);
            allButtons.forEach(b => { b.disabled = true; });
            button.textContent = '...';
            const isDmContext = !!button.closest('#dm-chat-form');
            let routedText = text;
            const trimmed = text.trim();
            let forcedTargetGroup = '';
            if (!isDmContext && !trimmed.startsWith('@')) {
                if (selectedChatGroup && selectedChatGroup !== CHAT_GROUP_CHANNEL) {
                    forcedTargetGroup = normalizeTagName(selectedChatGroup);
                    routedText = `@${selectedChatGroup} ${trimmed}`;
                } else {
                    routedText = trimmed;
                }
            }
            const routedTrimmed = routedText.trim();
            if (routedTrimmed.toLowerCase().startsWith('@all ') || routedTrimmed.toLowerCase() === '@all') {
                const confirmed = confirm('Send this message to ALL subscribers? This may take time on large networks.');
                if (!confirmed) {
                    allButtons.forEach(b => { b.disabled = false; });
                    button.textContent = originalButtonText;
                    return;
                }
            }
            let messageToSend = routedText;
            if (isBell) {
                if (routedTrimmed.startsWith('@')) {
                    const parts = routedTrimmed.split(/ (.*)/s);
                    messageToSend = `${parts[0]} \x07${parts[1] || ''}`;
                } else {
                    messageToSend = `\x07${routedTrimmed}`;
                }
            }
            const optimisticToken = addOptimisticGatewayMessage(messageToSend);
            
            const csrfToken = document.querySelector('input[name="csrf_token"]').value;
            const formData = new FormData();
            formData.append('ajax', 'true');
            formData.append('action', 'send_broadcast');
            formData.append('broadcast_text', messageToSend);
            if (forcedTargetGroup) {
                formData.append('target_group', forcedTargetGroup);
            }
            formData.append('csrf_token', csrfToken);

            fetch(window.location.href, { method: 'POST', body: formData })
            .then(response => response.json())
            .then(data => {
                if (data.success) { 
                    if (button.closest('#dm-chat-form')) dmChatTextarea.value = ''; 
                    else mainChatTextarea.value = ''; 
                    void updateChat();
                } else {
                    removeOptimisticGatewayMessage(optimisticToken);
                    alert('Failed to send message: ' + data.message);
                }
            })
            .catch(error => {
                removeOptimisticGatewayMessage(optimisticToken);
                console.error('Error sending message:', error);
                alert('An error occurred while sending the message.');
            })
            .finally(() => { allButtons.forEach(b => { b.disabled = false; }); button.textContent = originalButtonText; });
        }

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
        
        mainChatSendBtn?.addEventListener('click', function() { sendAjaxMessage(mainChatTextarea.value, this, false); });
        mainChatBellBtn?.addEventListener('click', function() { sendAjaxMessage(mainChatTextarea.value, this, true); });
        mainChatTextarea?.addEventListener('keydown', function(event) { if (event.key === 'Enter' && !event.shiftKey) { event.preventDefault(); mainChatSendBtn.click(); } });
        renderChatGroupTabs();
        
        async function openDmChat(nodeId, nodeName) {
            if (!dmModal) return;
            dmChatTitle.querySelector('span').textContent = `${nodeId} / ${nodeName}`;
            dmTargetNodeIdInput.value = nodeId;
            if (dmChatUserBtn) {
                dmChatUserBtn.dataset.nodeName = String(nodeName || nodeId || '');
            }
            updateDmChatActionButtons(nodeId);
            dmChatContainer.innerHTML = `<div class="text-center text-slate-500 py-16"><p>Loading messages...</p></div>`;
            dmModal.style.display = 'flex';
            document.body.style.overflow = 'hidden';
            if (!isPollingActive) {
                isPollingActive = true;
            }
            if (!isChatPolling) {
                startChatPolling();
            }
            renderDmChat();
            setTimeout(() => {
                if (dmChatWindow) dmChatWindow.scrollTop = dmChatWindow.scrollHeight;
                if (dmChatTextarea) dmChatTextarea.focus();
            }, 100);
        }
        
        function closeDmChat() {
            if (!dmModal) return;
            dmModal.style.display = 'none';
            document.body.style.overflow = '';
            const activeTab = document.querySelector('.tab-button.active')?.dataset?.tab || '';
            if (activeTab !== 'chat') {
                stopChatPolling();
                if (activeTab === 'status' || activeTab === 'nodes') {
                    isPollingActive = true;
                    startStatusPolling();
                } else {
                    isPollingActive = false;
                    stopStatusPolling();
                }
            }
            dmTargetNodeIdInput.value = '';
            updateDmChatActionButtons('');
        }
        
        document.body.addEventListener('click', function(event) {
            if (event.target.matches('.open-dm-chat')) {
                openDmChat(event.target.dataset.nodeId, event.target.dataset.nodeName);
            }
            if (event.target.matches('.location-btn')) {
                // "Map It" (Nodes and SOS tabs): show the map on the Nodes tab, centred on this node.
                const lat = parseFloat(event.target.dataset.lat);
                const lon = parseFloat(event.target.dataset.lon);
                if (!Number.isFinite(lat) || !Number.isFinite(lon)) return;
                autoFitEnabled = false;  // keep the view on this node; closing a marker popup turns auto-fit back on
                const hadMap = !!map;  // a map made by this click centres itself on gbMapFocus when it is ready
                const nodesBtn = document.querySelector('.tab-button[data-tab="nodes"]');
                if (nodesBtn && !nodesBtn.classList.contains('active')) {
                    gbMapFocus = [lat, lon];
                    nodesBtn.click();  // creates the map the first time; it centres on gbMapFocus
                    if (!nodesBtn.classList.contains('active')) { gbMapFocus = null; return; }
                }
                if (hadMap) {
                    gbMapFocus = null;
                    setTimeout(() => { map.invalidateSize(); map.setView([lat, lon], 15); }, 30);
                }
                document.getElementById('map')?.scrollIntoView({ behavior: 'smooth', block: 'center' });
            }
        });
        
        closeDmModalBtn?.addEventListener('click', closeDmChat);
        
        dmChatForm?.addEventListener('submit', function(e) { 
            e.preventDefault(); 
            const text = dmChatTextarea.value.trim();
            const target = String(dmTargetNodeIdInput.value || '').trim();
            const fullMessage = `@${target} ${text}`;
            sendAjaxMessage(fullMessage, dmChatSendBtn, false); 
        });
        
        dmChatBellBtn?.addEventListener('click', function() { 
            const text = dmChatTextarea.value.trim(); 
            const target = String(dmTargetNodeIdInput.value || '').trim();
            const fullMessage = `@${target} ${text}`;
            sendAjaxMessage(fullMessage, this, true);
        });

        dmChatUserBtn?.addEventListener('click', async function() {
            const nodeId = dmChatUserBtn.dataset.nodeId || dmTargetNodeIdInput.value || '';
            const userRecord = await ensureUserRecord(nodeId);
            closeDmChat();
            if (userRecord) {
                openUserEditModal(userRecord);
                return;
            }
            openCreateUserFromDmTarget(nodeId);
        });
        
        dmChatTextarea?.addEventListener('keydown', function(event) { if (event.key === 'Enter' && !event.shiftKey) { event.preventDefault(); dmChatSendBtn.click(); } });
        
        function updateAddressCoordToggle() {
            const form = document.getElementById('user-edit-form');
            if (!form) return;
            const latInput = form.querySelector('input[name="address_lat"]');
            const lonInput = form.querySelector('input[name="address_lon"]');
            const toggle = form.querySelector('input[name="use_address_coords"]');
            const warning = document.getElementById('address-coords-warning');
            if (!latInput || !lonInput || !toggle) return;
            const lat = parseCoord(latInput.value, -90, 90);
            const lon = parseCoord(lonInput.value, -180, 180);
            const valid = lat !== null && lon !== null;
            toggle.disabled = !valid;
            if (!valid) {
                toggle.checked = false;
            }
            if (warning) {
                warning.style.display = valid ? 'none' : 'block';
            }
        }

        function openUserEditModal(userData) {
            const userEditForm = document.getElementById('user-edit-form');
            if (!userEditModal || !userEditForm) return;
            setLocalUserRecord(userData?.node_id, userData);
            userModalTitle.textContent = `${userData.node_id} / ${userData.name}`;
            userEditForm.querySelector('input[name="node_id"]').value = userData.node_id;
            document.getElementById('user-modal-delete-form').querySelector('input[name="node_id"]').value = userData.node_id;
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
            userEditForm.querySelector('input[name="tags"]').value = (userData.tags || []).join(', ');
            userEditForm.querySelector('textarea[name="poc_info"]').value = userData.poc_info || '';
            userEditForm.querySelector('input[name="sos_notify"]').value = userData.sos_notify || '';
            userEditForm.querySelector('input[name="alerts"]').checked = userData.alerts || false;
            userEditForm.querySelector('input[name="weather"]').checked = userData.weather || false;
            userEditForm.querySelector('input[name="scheduled_daily_forecast"]').checked = userData.scheduled_daily_forecast || false;
            userEditForm.querySelector('input[name="email_send"]').checked = userData.email_send || false;
            userEditForm.querySelector('input[name="email_receive"]').checked = userData.email_receive || false;
            userEditForm.querySelector('input[name="emailbroadcast"]').checked = userData.emailbroadcast || false;
            userEditForm.querySelector('input[name="node_tag_send"]').checked = userData.node_tag_send || false;
            userEditForm.querySelector('input[name="blocked"]').checked = userData.blocked || false;
            userEditForm.querySelector('input[name="password"]').value = '';
            userEditForm.querySelector('input[name="password_confirm"]').value = '';
            updateAddressCoordToggle();
            const clearForm = document.getElementById('clear-user-password-form');
            if (clearForm) {
                clearForm.querySelector('input[name="node_id"]').value = userData.node_id;
            }
            userEditModal.style.display = 'flex';
            document.body.style.overflow = 'hidden';
        }
        
        function closeUserEditModal() { if (!userEditModal) return; userEditModal.style.display = 'none'; document.body.style.overflow = ''; }
        
        indexUserEditButtonsByNodeId();
        document.body.addEventListener('click', async (event) => {
            const button = event.target.closest('.open-user-edit-modal');
            if (!button) return;
            const nodeId = String(button.dataset.nodeId || '').trim();
            if (!nodeId) {
                return;
            }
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
        document.getElementById('address_lat')?.addEventListener('input', updateAddressCoordToggle);
        document.getElementById('address_lon')?.addEventListener('input', updateAddressCoordToggle);
        closeUserModalBtnHeader?.addEventListener('click', closeUserEditModal);
        closeUserModalBtnFooter?.addEventListener('click', closeUserEditModal);
        clearUserPasswordForm?.addEventListener('submit', (event) => {
            event.preventDefault();
            if (!confirm('Clear the login password for this user?')) return;
            clearUserPasswordForm.submit();
        });
        
        function openBroadcastEditModal(jobData) {
            const broadcastEditForm = document.getElementById('broadcast-edit-form');
            if (!broadcastEditModal || !broadcastEditForm) return;
            broadcastEditModal.querySelector('#broadcast-modal-title span').textContent = `Edit: ${jobData.name || 'Untitled Job'}`;
            broadcastEditForm.querySelector('input[name="job_index"]').value = jobData.job_index;
            document.getElementById('broadcast-modal-delete-form').querySelector('input[name="job_index"]').value = jobData.job_index;
            broadcastEditForm.querySelector('input[name="name"]').value = jobData.name || '';
            let content = jobData.content || '';
            const bellCheckbox = broadcastEditForm.querySelector('input[name="with_bell"]');
            if (content.startsWith("\x07")) { bellCheckbox.checked = true; content = content.substring(1); } else { bellCheckbox.checked = false; }
            broadcastEditForm.querySelector('textarea[name="content"]').value = content;
            broadcastEditForm.querySelector('input[name="enabled"]').checked = jobData.enabled || false;
            broadcastEditForm.querySelector('input[name="interval_mins"]').value = jobData.interval_mins || 60;
            const jobTypeSelector = broadcastEditForm.querySelector('.job-type-selector');
            if (jobData.days) {
                jobTypeSelector.value = 'recurring';
                broadcastEditForm.querySelectorAll('input[name="days[]"]').forEach(cb => { cb.checked = (jobData.days || []).includes(cb.value); });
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
        
        function closeBroadcastEditModal() { if (!broadcastEditModal) return; broadcastEditModal.style.display = 'none'; document.body.style.overflow = ''; }
        
        // Delegated, so Edit buttons in a broadcast list replaced by live updates still work.
        document.addEventListener('click', (e) => {
            const button = e.target.closest && e.target.closest('.open-broadcast-edit-modal');
            if (button) openBroadcastEditModal(JSON.parse(button.dataset.jobData));
        });
        document.getElementById('close-broadcast-modal-btn')?.addEventListener('click', closeBroadcastEditModal);
        document.getElementById('close-broadcast-modal-btn-footer')?.addEventListener('click', closeBroadcastEditModal);
    });
