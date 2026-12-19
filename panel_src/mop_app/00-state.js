// GuardianBridge MOP page script. Values from the server come from window.GB_MOP_CFG,
// set by mop_script.php just before this file loads. Served as a static file so browsers cache it.
// BUILT FILE: edit the parts in panel_src/mop_app/, then run python3 scripts/build_panel_js.py.
        document.addEventListener('DOMContentLoaded', function() {
            // --- GLOBAL STATE & CONFIG ---
            let map;
            let nodeMarkers = {};
            let nodeMarkersMeta = {};
            let lastNodesSignature = '';
            let lastPositionsSignature = '';
            let autoFitEnabled = true;
            let chatCursor = 0;
            let subscribersMtime = 0;
            let chatSubscribersMtime = 0;
            let nodesEtag = '';
            let dashboardEtag = '';
            let chatEtag = '';
            let chatTempGroupsToken = '';
            let lastFetchedMessages = [];
            let chatMessageKeys = new Set();
            let lastFetchedSubscribers = {};
            let subscriberNameTargets = new Set();
            let localUserDirectory = Object.create(null);
            let userEditButtonsByNodeId = Object.create(null);
            let lastFetchedTempGroups = [];
            const CHAT_GROUP_CHANNEL = '__CHANNEL__';
            let selectedChatGroup = '';
            let chatGroupSignature = '';
            let lastFetchedNodesById = {};
            let lastNodePositions = {};
            const sosPopupPanels = new Map();
            let sosPopupExpandedKey = null;
            let sosPopupOrderKeys = [];
            const opsNotesDraftByNode = new Map();
            let userInfoPopupMinimized = false;
            const acknowledgedSosNodes = new Set();
            let activeSosNodeId = null;
            let sosAudioEnabled = true;
            let sosMutedUntil = 0;
            let sosAudioInterval = null;
            let sosMuteCountdownTimer = null;
            let sosAudioContext = null;
            let isStatusPolling = false;
            let isChatPolling = false;
            let statusBackoffMs = 0;
            let chatBackoffMs = 0;
            let statusPollTimer = null;
            let chatPollTimer = null;
            let statusPollInFlight = false;
            let chatPollInFlight = false;
            let updatePageInFlight = null;
            let updateDashboardInFlight = null;
            let updateChatInFlight = null;
            let adminUsersTableEtag = '';
            let adminBroadcastsTableEtag = '';
            let adminUsersFetchInFlight = null;
            let adminBroadcastsFetchInFlight = null;
            let isPollingPaused = document.hidden;
            let chatStreamSource = null;
            let chatStreamRetryTimer = null;
            let chatStreamConnected = false;
            const MAX_BACKOFF_MS = 60000;
            const CHAT_STREAM_ENABLED = false;
            const CHAT_STREAM_TIMEOUT_MS = 20000;
            const CHAT_STREAM_RETRY_MS = 1500;
            const serverMessagePrefixes = [
                '\u2600\uFE0F',
                '\uD83D\uDD2E',
                '\u26A1\uFE0F',
                '\uD83D\uDDD3\uFE0F',
                '\uD83D\uDCE7',
                '\uD83E\uDD16',
                '\u2601\uFE0F',
                '\uD83C\uDD98'
            ];

            const POLLING_INTERVAL = window.GB_MOP_CFG.pollingInterval;
            const CHAT_POLLING_INTERVAL = window.GB_MOP_CFG.chatPollingInterval;
            const STALE_NODE_MINUTES = window.GB_MOP_CFG.staleNodeMinutes;
            const STALE_NODE_SECONDS = Math.max(0, Number(STALE_NODE_MINUTES)) * 60;
            const NODE_SCOPE_LIVE = 'live';
            const NODE_SCOPE_ALL = 'all';
            const GATEWAY_LAT = window.GB_MOP_CFG.gatewayLat;
            const GATEWAY_LON = window.GB_MOP_CFG.gatewayLon;
            const csrfToken = document.getElementById('csrf-token').value;
            let nodeListScope = NODE_SCOPE_LIVE;
            L.Icon.Default.imagePath = '/map-items/';

            const TILE_RADIUS_MILES = 25;
            const EARTH_RADIUS_MILES = 3958.8;

