<?php if (!defined('GB_MAP')) { http_response_code(404); exit; } // part of map.php: not served on its own ?>
<script>
    window.GB_MAP_CFG = <?= json_encode([
        'pollingInterval' => max(1000, intval($all_settings['POLLING_INTERVAL_MS'] ?? 5000)),
        'chatPollingInterval' => max(500, intval($all_settings['CHAT_POLLING_INTERVAL_MS'] ?? 1000)),
        'staleNodeMinutes' => intval($all_settings['STALE_NODE_MINUTES'] ?? 120),
        'csrfToken' => (string)$csrf_token,
        'gatewayLat' => $gateway_lat,
        'gatewayLon' => $gateway_lon,
        'tabs' => GB_MAP_TABS,
        'counts' => (object)($gb_cnt ?? []),
    ], JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>;
</script>
<script src="/map-items/mesh_insights_ui.js?v=<?= @filemtime(__DIR__ . '/mesh_insights_ui.js') ?: 1 ?>"></script>
<script src="/map-items/map_app.js?v=<?= @filemtime(__DIR__ . '/map_app.js') ?: 1 ?>"></script>
<script>
    // Live cards (gb_live.js): the open tab's cards update by themselves, without a page reload.
    if (window.GBLive) {
        const gbLiveTabs = <?= json_encode(GB_MAP_LIVE_TABS) ?>;
        GBLive.start({
            url: window.location.pathname,
            scope: () => {
                const tab = document.querySelector('.tab-button.active')?.dataset?.tab;
                return gbLiveTabs.includes(tab) ? tab : null;
            },
            root: (tab) => document.getElementById(tab + '-content'),
            blocked: () => {
                const modal = document.getElementById('confirm-action-modal');
                return !!modal && getComputedStyle(modal).display !== 'none';
            },
        });
    }
</script>
