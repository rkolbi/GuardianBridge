<?php if (!defined('GB_MOP')) { http_response_code(404); exit; } // part of mop.php: not served on its own ?>
<script>
    window.GB_MOP_CFG = <?= json_encode([
        'pollingInterval' => $polling_interval,
        'chatPollingInterval' => $chat_polling_interval,
        'staleNodeMinutes' => $stale_node_minutes,
        'gatewayLat' => $gateway_lat,
        'gatewayLon' => $gateway_lon,
        'counts' => (object)($gb_cnt ?? []),
        'reopenPanel' => $gb_reopen_panel,
    ], JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>;
</script>
<script src="/map-items/mop_app.js?v=<?= @filemtime(__DIR__ . '/mop_app.js') ?: 1 ?>"></script>
<script>
    // Live cards (gb_live.js): the Actions panel's queues update by themselves while it is open.
    if (window.GBLive) {
        GBLive.start({
            url: window.location.pathname,
            scope: () => (document.getElementById('modal-actions')?.classList.contains('active') ? 'actions' : null),
            root: () => document.getElementById('modal-actions'),
            blocked: () => {
                const modal = document.getElementById('confirm-action-modal');
                return !!modal && getComputedStyle(modal).display !== 'none';
            },
        });
    }
</script>
