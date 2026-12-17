        // ===== panel_src/map_app/05-chat-stream.js =====
        // --- CHAT FUNCTIONS ---
        let lastFetchedMessages = [];
        let chatMessageKeys = new Set();
        let lastFetchedSubscribers = {};
        let subscriberNameTargets = new Set();
        let localUserDirectory = Object.create(null);
        let userEditButtonsByNodeId = Object.create(null);

        function getChatMessageKey(message) {
            if (!message || typeof message !== 'object') {
                return '';
            }
            if (message._optimistic_token) {
                return `optimistic:${String(message._optimistic_token)}`;
            }
            const numericId = Number(message.id);
            if (Number.isFinite(numericId) && numericId > 0) {
                return `id:${Math.trunc(numericId)}`;
            }
            const from = String(message.from || '');
            const text = String(message.text || '');
            const timestamp = String(message.timestamp || '');
            const isDm = !!message.is_dm ? '1' : '0';
            return `fallback:${from}|${timestamp}|${isDm}|${text}`;
        }

        function applyChatPayload(data, forceRender = false) {
            if (!data || typeof data !== 'object') return false;

            let messagesChanged = false;
            let subscribersChanged = false;
            let groupsChanged = false;

            const total = typeof data.total === 'number' ? data.total : chatCursor;
            if (total < chatCursor) {
                lastFetchedMessages = [];
                chatMessageKeys = new Set();
                chatCursor = 0;
                messagesChanged = true;
            }

            const messages = Array.isArray(data.messages) ? data.messages : [];
            if (messages.length > 0) {
                const incomingGatewayTexts = new Set(
                    messages
                        .filter((msg) => msg && msg.from === 'GATEWAY')
                        .map((msg) => String(msg.text || ''))
                );
                if (incomingGatewayTexts.size > 0) {
                    const beforeCount = lastFetchedMessages.length;
                    lastFetchedMessages = lastFetchedMessages.filter((msg) => {
                        if (!msg || !msg._optimistic || msg.from !== 'GATEWAY') return true;
                        return !incomingGatewayTexts.has(String(msg.text || ''));
                    });
                    if (lastFetchedMessages.length !== beforeCount) {
                        chatMessageKeys = new Set(lastFetchedMessages.map(getChatMessageKey).filter(Boolean));
                        messagesChanged = true;
                    }
                }
                const dedupedIncoming = [];
                for (const msg of messages) {
                    const key = getChatMessageKey(msg);
                    if (key && chatMessageKeys.has(key)) {
                        continue;
                    }
                    if (key) {
                        chatMessageKeys.add(key);
                    }
                    dedupedIncoming.push(msg);
                }
                if (dedupedIncoming.length > 0) {
                    lastFetchedMessages = lastFetchedMessages.concat(dedupedIncoming);
                    if (lastFetchedMessages.length > 200) {
                        lastFetchedMessages = lastFetchedMessages.slice(-200);
                        chatMessageKeys = new Set(lastFetchedMessages.map(getChatMessageKey).filter(Boolean));
                    }
                    messagesChanged = true;
                }
                chatCursor = total;
            }

            if (data.subscribers_included) {
                if (data.subscribers && typeof data.subscribers === 'object' && !Array.isArray(data.subscribers)) {
                    lastFetchedSubscribers = data.subscribers || {};
                } else {
                    lastFetchedSubscribers = {};
                }
                subscriberNameTargets = new Set(
                    Object.values(lastFetchedSubscribers || {})
                        .map((user) => normalizeTagName(user?.name))
                        .filter(Boolean)
                );
                subscribersChanged = true;
            }

            if (typeof data.subscribers_mtime === 'number') {
                chatSubscribersMtime = data.subscribers_mtime;
            }

            if (typeof data.temp_groups_token === 'string') {
                chatTempGroupsToken = data.temp_groups_token;
            }

            const groupsPayloadIncluded = data.temp_groups_included === true || (!('temp_groups_included' in data) && Array.isArray(data.temp_groups));
            if (groupsPayloadIncluded && Array.isArray(data.temp_groups)) {
                const nextSignature = JSON.stringify(data.temp_groups.map(group => [
                    String(group.group_name || '').toUpperCase(),
                    !!group.locked
                ]));
                if (nextSignature !== chatGroupSignature || forceRender) {
                    chatGroupSignature = nextSignature;
                    lastFetchedTempGroups = data.temp_groups;
                    groupsChanged = true;
                }
            }

            const shouldRender = forceRender || messagesChanged || subscribersChanged || groupsChanged;
            if (!shouldRender) {
                return false;
            }

            if (subscribersChanged || groupsChanged || forceRender) {
                renderChatGroupTabs();
            }
            renderAllChats();
            const chatWindow = document.getElementById('chat-window');
            if (chatWindow && (chatWindow.scrollHeight - chatWindow.clientHeight <= chatWindow.scrollTop + 50)) {
                chatWindow.scrollTop = chatWindow.scrollHeight;
            }
            return true;
        }

        function scheduleChatStreamRetry(delayMs = CHAT_STREAM_RETRY_MS) {
            if (!CHAT_STREAM_ENABLED) return;
            if (!isPollingActive || !isChatPolling) return;
            if (chatStreamRetryTimer) {
                clearTimeout(chatStreamRetryTimer);
            }
            chatStreamRetryTimer = setTimeout(() => {
                chatStreamRetryTimer = null;
                startChatStream();
            }, delayMs);
        }

        function stopChatStream() {
            if (chatStreamRetryTimer) {
                clearTimeout(chatStreamRetryTimer);
                chatStreamRetryTimer = null;
            }
            if (chatStreamSource) {
                chatStreamSource.close();
                chatStreamSource = null;
            }
            chatStreamConnected = false;
        }

        function startChatStream() {
            if (!CHAT_STREAM_ENABLED) return;
            if (!isPollingActive || !isChatPolling) return;
            if (chatStreamSource) return;

            const params = new URLSearchParams({
                after: String(chatCursor),
                with_subscribers: '1',
                subscribers_mtime: String(chatSubscribersMtime),
                temp_groups_token: String(chatTempGroupsToken),
                timeout_ms: String(CHAT_STREAM_TIMEOUT_MS)
            });
            const streamUrl = `/map-items/api_get_chat_stream.php?${params.toString()}`;
            const stream = new EventSource(streamUrl);
            chatStreamSource = stream;
            chatStreamConnected = false;

            const restartStream = (delayMs) => {
                if (chatStreamSource !== stream) return;
                stream.close();
                chatStreamSource = null;
                chatStreamConnected = false;
                scheduleChatStreamRetry(delayMs);
            };

            stream.onopen = () => {
                chatStreamConnected = true;
            };
            stream.addEventListener('chat', (event) => {
                try {
                    const data = JSON.parse(event.data || '{}');
                    applyChatPayload(data);
                } catch (error) {
                    console.error('Invalid SSE chat payload:', error);
                }
                restartStream(25);
            });
            stream.addEventListener('heartbeat', () => {
                restartStream(25);
            });
            stream.onerror = () => {
                restartStream(CHAT_STREAM_RETRY_MS);
            };
        }

        async function loadChatData() {
            try {
                const params = new URLSearchParams({
                    after: chatCursor,
                    with_subscribers: '1',
                    subscribers_mtime: String(chatSubscribersMtime),
                    temp_groups_token: String(chatTempGroupsToken)
                });
                const requestHeaders = {};
                if (chatEtag) {
                    requestHeaders['If-None-Match'] = chatEtag;
                }
                const response = await fetch(`/map-items/api_get_chat.php?${params.toString()}`, { headers: requestHeaders });
                const responseEtag = response.headers.get('ETag');
                if (responseEtag) {
                    chatEtag = responseEtag;
                }
                if (response.status === 304) {
                    renderAllChats();
                    return;
                }
                if (!response.ok) {
                    console.error('Failed to fetch chat data on demand. Status:', response.status);
                    dmChatContainer.innerHTML = `<div class="text-center text-red-400 py-16"><p>Error loading messages.</p></div>`;
                    return;
                }
                const data = await response.json();
                applyChatPayload(data, true);
            } catch (error) {
                console.error('Error in loadChatData:', error);
                dmChatContainer.innerHTML = `<div class="text-center text-red-400 py-16"><p>Error loading messages.</p></div>`;
            }
        }

        async function updateChat() {
            if (updateChatInFlight) {
                return updateChatInFlight;
            }
            const requestPromise = (async () => {
                try {
                    const params = new URLSearchParams({
                        after: chatCursor,
                        with_subscribers: '1',
                        subscribers_mtime: String(chatSubscribersMtime),
                        temp_groups_token: String(chatTempGroupsToken)
                    });
                    const requestHeaders = {};
                    if (chatEtag) {
                        requestHeaders['If-None-Match'] = chatEtag;
                    }
                    const response = await fetch(`/map-items/api_get_chat.php?${params.toString()}`, { headers: requestHeaders });
                    const responseEtag = response.headers.get('ETag');
                    if (responseEtag) {
                        chatEtag = responseEtag;
                    }
                    if (response.status === 304) {
                        return true;
                    }
                    if (!response.ok) {
                        console.error('Failed to fetch chat data. Status:', response.status);
                        return false;
                    }
                    const data = await response.json();
                    return applyChatPayload(data);
                } catch (error) {
                    console.error('Error updating chat:', error);
                    return false;
                }
            })();
            updateChatInFlight = requestPromise;
            try {
                return await requestPromise;
            } finally {
                if (updateChatInFlight === requestPromise) {
                    updateChatInFlight = null;
                }
            }
        }

