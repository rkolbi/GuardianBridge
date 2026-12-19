// GuardianBridge MAP page script. Values from the server come from window.GB_MAP_CFG,
// set by map_script.php just before this file loads. Served as a static file so browsers cache it.
// BUILT FILE: edit the parts in panel_src/map_app/, then run python3 scripts/build_panel_js.py.
    document.addEventListener('DOMContentLoaded', function() {
        // --- GLOBAL STATE & CONFIG ---
        let isStatusTabInitialized = false, isChatTabInitialized = false, isPollingActive = false;
        let isStatusPolling = false, isChatPolling = false;
        
        let map;
        let nodeMarkers = {};
        let nodeMarkersMeta = {};
        let lastNodesSignature = '';
        let lastPositionsSignature = '';
        const acknowledgedSosNodes = new Set();
        let activeSosNodeId = null;
        let autoFitEnabled = true; // Flag to control map auto-zoom
        let gbMapFocus = null;      // [lat, lon] that "Map It" asked for, applied once the map exists
        const POLLING_INTERVAL = window.GB_MAP_CFG.pollingInterval;
        const csrfToken = window.GB_MAP_CFG.csrfToken;
        const CHAT_POLLING_INTERVAL = window.GB_MAP_CFG.chatPollingInterval;
        const STALE_NODE_MINUTES = window.GB_MAP_CFG.staleNodeMinutes;
        const STALE_NODE_SECONDS = Math.max(0, Number(STALE_NODE_MINUTES)) * 60;
        const NODE_SCOPE_LIVE = 'live';
        const NODE_SCOPE_ALL = 'all';
        let chatCursor = 0;
        let subscribersMtime = 0;
        let chatSubscribersMtime = 0;
        let nodesEtag = '';
        let nodeListScope = NODE_SCOPE_LIVE;
        let dashboardEtag = '';
        let chatEtag = '';
        let chatTempGroupsToken = '';
        let lastFetchedTempGroups = [];
        const CHAT_GROUP_CHANNEL = '__CHANNEL__';
        let selectedChatGroup = '';
        let chatGroupSignature = '';
        let chatStreamSource = null;
        let chatStreamRetryTimer = null;
        let chatStreamConnected = false;
        const CHAT_STREAM_ENABLED = false;
        const CHAT_STREAM_TIMEOUT_MS = 20000;
        const CHAT_STREAM_RETRY_MS = 1500;
        const MAX_BACKOFF_MS = 30000;
        let statusBackoffMs = 0;
        let chatBackoffMs = 0;
        let statusPollTimer = null;
        let chatPollTimer = null;
        let statusPollInFlight = false;
        let chatPollInFlight = false;
        let updatePageInFlight = null;
        let updateDashboardInFlight = null;
        let updateChatInFlight = null;
        let mapUsersTableEtag = '';
        let mapUsersFetchInFlight = null;
        const opsNotesDraftByNode = new Map();
        const GATEWAY_LAT = window.GB_MAP_CFG.gatewayLat;
        const GATEWAY_LON = window.GB_MAP_CFG.gatewayLon;
        L.Icon.Default.imagePath = '/map-items/';
        // Connection watch: the time of the last good answer from the server, and whether the
        // login was lost. A banner says so when this page stops updating (see gbCheckStale).
        const gbConn = { lastOk: Date.now(), authLost: false, dash: null, visibleSince: Date.now() };
        const GB_STALE_MS = Math.max(30000, 3 * POLLING_INTERVAL);
