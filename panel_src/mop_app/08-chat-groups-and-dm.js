            // ===== panel_src/mop_app/08-chat-groups-and-dm.js =====
            function normalizeTagName(value) {
                return String(value || '').trim().toUpperCase();
            }

            function buildChatGroupList() {
                const channelGroup = [{ name: CHAT_GROUP_CHANNEL, type: 'channel', locked: false }];
                const regularTags = new Set();
                Object.values(lastFetchedSubscribers || {}).forEach((userData) => {
                    const tags = Array.isArray(userData?.tags) ? userData.tags : [];
                    tags.forEach((tag) => {
                        const normalized = normalizeTagName(tag);
                        if (normalized && normalized !== CHAT_GROUP_CHANNEL) {
                            regularTags.add(normalized);
                        }
                    });
                });

                const regularGroups = Array.from(regularTags)
                    .sort((a, b) => a.localeCompare(b))
                    .map((name) => ({ name, type: 'regular', locked: false }));

                const tempSeen = new Set();
                const temporaryGroups = (Array.isArray(lastFetchedTempGroups) ? lastFetchedTempGroups : [])
                    .map((group) => ({
                        name: normalizeTagName(group?.group_name),
                        type: 'temporary',
                        locked: !!group?.locked
                    }))
                    .filter((group) => {
                        if (!group.name || group.name === CHAT_GROUP_CHANNEL || regularTags.has(group.name) || tempSeen.has(group.name)) {
                            return false;
                        }
                        tempSeen.add(group.name);
                        return true;
                    })
                    .sort((a, b) => a.name.localeCompare(b.name));

                return channelGroup.concat(regularGroups, temporaryGroups);
            }

            function renderChatGroupTabs() {
                const tabsContainer = document.getElementById('chat-group-tabs');
                const caption = document.getElementById('chat-group-caption');
                if (!tabsContainer) return;

                const groups = buildChatGroupList();
                const unlocked = groups.filter(group => !group.locked);
                const hasSelectedUnlocked = unlocked.some(group => group.name === selectedChatGroup);
                if (!hasSelectedUnlocked) {
                    selectedChatGroup = unlocked.length > 0 ? unlocked[0].name : '';
                }

                if (groups.length === 0) {
                    tabsContainer.innerHTML = '<span class="status-muted">No tag groups available.</span>';
                    if (caption) {
                        caption.textContent = 'Manual @user, @tag, or @all still works when no group tabs are available.';
                    }
                    if (mainChatTextarea) {
                        mainChatTextarea.placeholder = 'Type message, @user, or @all ...';
                    }
                    return;
                }

                tabsContainer.innerHTML = groups.map((group) => {
                    const isActive = group.name === selectedChatGroup;
                    const isLocked = group.locked;
                    const activeClass = isActive ? ' active' : '';
                    const lockedClass = isLocked ? ' locked' : '';
                    const labelBase = group.type === 'channel' ? 'Channel' : `@${group.name}`;
                    const tempSuffix = group.type === 'temporary' ? ' (temp)' : '';
                    const lockSuffix = isLocked ? ' [LOCKED]' : '';
                    return `<button type="button" class="chat-group-tab${activeClass}${lockedClass}" data-chat-group="${escapeHTML(group.name)}" ${isLocked ? 'disabled' : ''}>${escapeHTML(labelBase)}${tempSuffix}${lockSuffix}</button>`;
                }).join('');

                tabsContainer.querySelectorAll('[data-chat-group]').forEach((button) => {
                    button.addEventListener('click', () => {
                        selectedChatGroup = String(button.dataset.chatGroup || '').toUpperCase();
                        renderChatGroupTabs();
                        renderFilteredChat();
                    });
                });

                if (caption) {
                    if (selectedChatGroup === CHAT_GROUP_CHANNEL) {
                        caption.textContent = 'Selected target: Channel broadcast. Manual @user, @tag, or @all overrides this selection.';
                    } else if (selectedChatGroup) {
                        caption.textContent = `Selected group: @${selectedChatGroup}. Manual @user, @tag, or @all overrides this selection.`;
                    } else {
                        caption.textContent = 'No unlocked groups are available. Use manual @user, @tag, or @all.';
                    }
                }

                if (mainChatTextarea) {
                    mainChatTextarea.placeholder = (selectedChatGroup && selectedChatGroup !== CHAT_GROUP_CHANNEL)
                        ? `Message to @${selectedChatGroup} ...`
                        : 'Type channel message, @user, @tag, or @all ...';
                }
            }

            function isOutgoingDirectMessage(text) {
                const clean = String(text || '').replace(/^\x07/, '').trim();
                if (!clean.startsWith('@')) {
                    return false;
                }
                const target = normalizeTagName(clean.split(/\s+/, 1)[0].slice(1));
                if (!target || target === 'ALL') {
                    return false;
                }
                if (/^![A-F0-9]{8}$/i.test(target)) {
                    return true;
                }
                return subscriberNameTargets.has(target);
            }

            function getMessageMentionTarget(text) {
                const clean = String(text || '').replace(/^\x07/, '').trim();
                if (!clean.startsWith('@')) {
                    return '';
                }
                return normalizeTagName(clean.split(/\s+/, 1)[0].slice(1));
            }

            function getMessageBracketGroupTargets(text) {
                const clean = String(text || '').replace(/^\x07/, '').trim();
                const match = clean.match(/^\[([^\]]+)\]/);
                if (!match) {
                    return [];
                }
                return String(match[1])
                    .split(/[,\s]+/)
                    .map((part) => normalizeTagName(part))
                    .filter((part) => !!part);
            }

            function findNodeIdByMentionTarget(target) {
                const normalizedTarget = normalizeTagName(target);
                if (!normalizedTarget) {
                    return '';
                }
                const allCandidates = Object.assign({}, localUserDirectory || {}, lastFetchedSubscribers || {});
                for (const [nodeId, userData] of Object.entries(allCandidates)) {
                    if (normalizeTagName(nodeId) === normalizedTarget) {
                        return nodeId;
                    }
                    if (normalizeTagName(userData?.name) === normalizedTarget) {
                        return nodeId;
                    }
                }
                return '';
            }

            function nodeBelongsToChatGroup(nodeId, groupName) {
                const normalizedGroup = normalizeTagName(groupName);
                const rawNodeId = String(nodeId || '').trim();
                if (!normalizedGroup || !rawNodeId) {
                    return false;
                }
                let targetNodeId = rawNodeId;
                let userData = lastFetchedSubscribers[targetNodeId] || getLocalUserRecord(targetNodeId) || null;
                if (!userData) {
                    const normalizedNodeId = normalizeTagName(rawNodeId);
                    const allCandidates = Object.assign({}, localUserDirectory || {}, lastFetchedSubscribers || {});
                    const matchedNodeId = Object.keys(allCandidates).find((candidateId) => normalizeTagName(candidateId) === normalizedNodeId);
                    if (matchedNodeId) {
                        targetNodeId = matchedNodeId;
                        userData = allCandidates[matchedNodeId] || null;
                    }
                }
                userData = userData || {};
                const userTags = Array.isArray(userData.tags) ? userData.tags : [];
                if (userTags.some((tag) => normalizeTagName(tag) === normalizedGroup)) {
                    return true;
                }
                const normalizedNode = normalizeTagName(targetNodeId);
                const normalizedName = normalizeTagName(userData?.name);
                for (const group of (Array.isArray(lastFetchedTempGroups) ? lastFetchedTempGroups : [])) {
                    if (normalizeTagName(group?.group_name) !== normalizedGroup) {
                        continue;
                    }
                    const members = Array.isArray(group?.members) ? group.members : [];
                    for (const member of members) {
                        const normalizedMember = normalizeTagName(member);
                        if (!normalizedMember) {
                            continue;
                        }
                        if (normalizedMember === normalizedNode || (normalizedName && normalizedMember === normalizedName)) {
                            return true;
                        }
                    }
                }
                return false;
            }

            function messageBelongsToSelectedGroup(msg, groupName) {
                const normalizedGroup = normalizeTagName(groupName);
                if (!normalizedGroup || normalizedGroup === CHAT_GROUP_CHANNEL) {
                    return true;
                }
                const text = String(msg?.text || '');
                const mentionTarget = getMessageMentionTarget(text);
                const bracketTargets = getMessageBracketGroupTargets(text);
                const bracketMatch = bracketTargets.includes(normalizedGroup);
                const fromId = String(msg?.from || '').trim();

                if (fromId === 'GATEWAY') {
                    if (mentionTarget === normalizedGroup || bracketMatch) {
                        return true;
                    }
                    if (bracketTargets.length > 0) {
                        return false;
                    }
                    if (!mentionTarget) {
                        return false;
                    }
                    const targetNodeId = findNodeIdByMentionTarget(mentionTarget);
                    return targetNodeId ? nodeBelongsToChatGroup(targetNodeId, normalizedGroup) : false;
                }

                if (mentionTarget === normalizedGroup || bracketMatch) {
                    return true;
                }
                if (mentionTarget || bracketTargets.length > 0) {
                    return false;
                }
                return nodeBelongsToChatGroup(fromId, normalizedGroup);
            }

            function renderFilteredChat() {
                const chatContainerElement = document.getElementById('chat-messages-container');
                const chatWindow = document.getElementById('chat-window');
                if (!chatContainerElement || !chatWindow) return;
                const showDMs = document.getElementById('show-dms-checkbox')?.checked ?? false;
                const showSMs = document.getElementById('show-sms-checkbox')?.checked ?? false;
                const activeGroup = normalizeTagName(selectedChatGroup);
                const enforceGroupFilter = !!activeGroup && activeGroup !== CHAT_GROUP_CHANNEL;
                const isScrolledToBottom = chatWindow.scrollHeight - chatWindow.clientHeight <= chatWindow.scrollTop + 10;
                const filteredMessages = lastFetchedMessages.filter(msg => {
                    const text = (msg.text || '').trim();
                    let isServerMessage = false;
                    for (const prefix of serverMessagePrefixes) {
                        if (text.replace(/^\x07/, '').startsWith(prefix)) {
                            isServerMessage = true;
                            break;
                        }
                    }
                    if (isServerMessage) return showSMs;
                    const isConsideredDM = msg.is_dm || (msg.from === 'GATEWAY' && isOutgoingDirectMessage(text));
                    if (enforceGroupFilter && !messageBelongsToSelectedGroup(msg, activeGroup)) return false;
                    if (isConsideredDM) return showDMs;
                    return true;
                });

                if (filteredMessages.length > 0) {
                    chatContainerElement.innerHTML = filteredMessages.map((msg) => createMessageHTML(msg, lastFetchedSubscribers, false)).join('');
                } else {
                    chatContainerElement.innerHTML = '<div class="placeholder">No messages to display with current filters.</div>';
                }
                if (isScrolledToBottom) {
                    chatWindow.scrollTop = chatWindow.scrollHeight;
                }
            }

            function renderDmChat() {
                const dmModal = document.getElementById('dm-chat-modal');
                const dmChatContainer = document.getElementById('dm-chat-messages-container');
                const dmChatWindow = document.getElementById('dm-chat-window');
                const dmTargetNodeIdInput = document.getElementById('dm-target-node-id-input');
                const dmChatTitleBtn = document.getElementById('dm-chat-title-btn');
                if (!dmModal || dmModal.style.display === 'none' || !dmChatContainer || !dmTargetNodeIdInput) return;
                const targetNodeId = dmTargetNodeIdInput.value;
                if (!targetNodeId) {
                    dmChatContainer.innerHTML = '';
                    if (dmChatInfoBtn) {
                        dmChatInfoBtn.dataset.nodeId = '';
                        dmChatInfoBtn.disabled = true;
                    }
                    if (dmChatUserBtn) {
                        dmChatUserBtn.dataset.nodeId = '';
                        dmChatUserBtn.disabled = true;
                    }
                    return;
                }
                if (dmChatTitleBtn) {
                    const userData = lastFetchedSubscribers[targetNodeId] || null;
                    if (hasUserInfo(userData)) {
                        dmChatTitleBtn.dataset.nodeId = targetNodeId;
                        dmChatTitleBtn.disabled = false;
                    } else {
                        dmChatTitleBtn.dataset.nodeId = '';
                        dmChatTitleBtn.disabled = true;
                    }
                }
                if (dmChatMapBtn) {
                    const pos = lastNodePositions[targetNodeId];
                    if (pos && Number.isFinite(pos.lat) && Number.isFinite(pos.lon)) {
                        dmChatMapBtn.dataset.lat = String(pos.lat);
                        dmChatMapBtn.dataset.lon = String(pos.lon);
                        dmChatMapBtn.disabled = false;
                    } else {
                        dmChatMapBtn.dataset.lat = '';
                        dmChatMapBtn.dataset.lon = '';
                        dmChatMapBtn.disabled = true;
                    }
                }
                if (dmChatInfoBtn) {
                    dmChatInfoBtn.dataset.nodeId = targetNodeId;
                    dmChatInfoBtn.disabled = false;
                }
                if (dmChatUserBtn) {
                    const fallbackName = String(
                        lastFetchedSubscribers[targetNodeId]?.name ||
                        lastFetchedNodesById[targetNodeId]?.name ||
                        targetNodeId
                    );
                    dmChatUserBtn.dataset.nodeId = targetNodeId;
                    dmChatUserBtn.dataset.nodeName = fallbackName;
                    dmChatUserBtn.disabled = false;
                }
                const targetName = lastFetchedSubscribers[targetNodeId]?.name || targetNodeId;
                const normalizedTargetNodeId = normalizeTagName(targetNodeId);
                const normalizedTargetName = normalizeTagName(targetName);
                const filteredMessages = lastFetchedMessages.filter(msg => {
                    const mentionTarget = getMessageMentionTarget(msg.text || '');
                    const fromGatewayToUser = msg.from === 'GATEWAY'
                        && mentionTarget !== ''
                        && (
                            mentionTarget === normalizedTargetNodeId
                            || (normalizedTargetName !== '' && mentionTarget === normalizedTargetName)
                        );
                    const fromUserToGateway = msg.from === targetNodeId && msg.is_dm;
                    return fromUserToGateway || fromGatewayToUser;
                });
                const isScrolledToBottom = dmChatWindow.scrollHeight - dmChatWindow.clientHeight <= dmChatWindow.scrollTop + 10;
                if (filteredMessages.length > 0) {
                    dmChatContainer.innerHTML = filteredMessages.map((msg) => createMessageHTML(msg, lastFetchedSubscribers, true)).join('');
                } else {
                    dmChatContainer.innerHTML = '<div class="placeholder">No direct messages with this user yet.</div>';
                }
                if (isScrolledToBottom) {
                    dmChatWindow.scrollTop = dmChatWindow.scrollHeight;
                }
            }

            function renderAllChats() {
                renderFilteredChat();
                renderDmChat();
            }

            function escapeRegExp(string) { return string.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }

            function openDmChat(nodeId, nodeName) {
                const dmModal = document.getElementById('dm-chat-modal');
                const dmChatTitleBtn = document.getElementById('dm-chat-title-btn');
                const dmTargetNodeIdInput = document.getElementById('dm-target-node-id-input');
                const dmChatTextarea = document.getElementById('dm-chat-textarea');
                if (!dmModal || !dmChatTitleBtn || !dmTargetNodeIdInput) return;
                dmChatTitleBtn.textContent = `${nodeId} / ${nodeName}`;
                const userData = lastFetchedSubscribers[nodeId] || null;
                if (hasUserInfo(userData)) {
                    dmChatTitleBtn.dataset.nodeId = nodeId;
                    dmChatTitleBtn.disabled = false;
                } else {
                    dmChatTitleBtn.dataset.nodeId = '';
                    dmChatTitleBtn.disabled = true;
                }
                if (dmChatMapBtn) {
                    const pos = lastNodePositions[nodeId];
                    if (pos && Number.isFinite(pos.lat) && Number.isFinite(pos.lon)) {
                        dmChatMapBtn.dataset.lat = String(pos.lat);
                        dmChatMapBtn.dataset.lon = String(pos.lon);
                        dmChatMapBtn.disabled = false;
                    } else {
                        dmChatMapBtn.dataset.lat = '';
                        dmChatMapBtn.dataset.lon = '';
                        dmChatMapBtn.disabled = true;
                    }
                }
                if (dmChatInfoBtn) {
                    dmChatInfoBtn.dataset.nodeId = nodeId;
                    dmChatInfoBtn.disabled = false;
                }
                if (dmChatUserBtn) {
                    const fallbackName = String(
                        lastFetchedSubscribers[nodeId]?.name ||
                        lastFetchedNodesById[nodeId]?.name ||
                        nodeName ||
                        nodeId
                    );
                    dmChatUserBtn.dataset.nodeId = nodeId;
                    dmChatUserBtn.dataset.nodeName = fallbackName;
                    dmChatUserBtn.disabled = false;
                }
                dmTargetNodeIdInput.value = nodeId;
                dmModal.style.display = 'flex';
                document.body.style.overflow = 'hidden';
                if (!isChatPolling) {
                    startChatPolling();
                }
                updateChat();
                renderDmChat();
                setTimeout(() => {
                    if (dmChatTextarea) dmChatTextarea.focus();
                }, 100);
            }

            function closeDmChat() {
                const dmModal = document.getElementById('dm-chat-modal');
                const dmTargetNodeIdInput = document.getElementById('dm-target-node-id-input');
                const dmChatTitleBtn = document.getElementById('dm-chat-title-btn');
                if (!dmModal) return;
                dmModal.style.display = 'none';
                restoreBodyOverflow();
                if (dmTargetNodeIdInput) dmTargetNodeIdInput.value = '';
                if (dmChatTitleBtn) {
                    dmChatTitleBtn.dataset.nodeId = '';
                    dmChatTitleBtn.disabled = true;
                }
                if (dmChatMapBtn) {
                    dmChatMapBtn.dataset.lat = '';
                    dmChatMapBtn.dataset.lon = '';
                    dmChatMapBtn.disabled = true;
                }
                if (dmChatInfoBtn) {
                    dmChatInfoBtn.dataset.nodeId = '';
                    dmChatInfoBtn.disabled = true;
                }
                if (dmChatUserBtn) {
                    dmChatUserBtn.dataset.nodeId = '';
                    dmChatUserBtn.dataset.nodeName = '';
                    dmChatUserBtn.disabled = true;
                }
            }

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

            function sendAjaxMessage(text, button, isBell = false) {
                if (!text.trim() || button.disabled) return;
                const originalButtonText = button.textContent;
                const allButtons = [mainChatSendBtn, mainChatBellBtn, dmChatSendBtn, dmChatBellBtn].filter(b => b);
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
                            if (button.closest('#dm-chat-form')) {
                                dmChatTextarea.value = '';
                            } else {
                                mainChatTextarea.value = '';
                            }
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
                    .finally(() => {
                        allButtons.forEach(b => { b.disabled = false; });
                        button.textContent = originalButtonText;
                    });
            }

