<?php
// GuardianBridge - MAP Settings: "Dispatcher service" card (status and Restart button).
// Rendered by map.php and by api_dispatcher_service.php, which the card polls while a restart
// runs. The restart itself: MAP writes data/dispatcher_restart_request.json; systemd
// (guardianbridge-restart.path/.service, scripts/dispatcher_restart.py) checks it and restarts.

const GB_RESTART_GAP_SECONDS = 180;

function gb_dispatcher_service_info($data_dir) {
    $read = function ($path) {
        $data = is_readable($path) ? json_decode((string)@file_get_contents($path), true) : null;
        return is_array($data) ? $data : [];
    };
    $status = $read($data_dir . '/dispatcher_status.json');
    $state = $read($data_dir . '/dispatcher_restart_state.json');
    $last_update = (int)strtotime((string)($status['last_update'] ?? ''));
    $started = (int)($status['runtime']['process_start_ts'] ?? 0);
    $pending = file_exists($data_dir . '/dispatcher_restart_request.json');
    $restarted_at = (int)($state['restarted_at'] ?? 0);
    $coming_back = ($state['result'] ?? '') === 'restarting' && $restarted_at > 0 && $started < $restarted_at
        && (time() - $restarted_at) < 300;
    return [
        'running' => $last_update > 0 && (time() - $last_update) <= 120,
        'last_update_age' => $last_update > 0 ? time() - $last_update : null,
        'started' => $started,
        'state' => $state,
        'pending' => $pending,
        'coming_back' => $coming_back,
        'restarted_at' => $restarted_at,
    ];
}

/** Why MAP should not ask for a restart now, or ''. The restart script checks again itself. */
function gb_dispatcher_restart_blocker($data_dir, array $info) {
    if ($info['pending'] || $info['coming_back']) {
        return 'A restart is already under way.';
    }
    if (!empty(gb_load_active_sos_logs())) {
        return 'An SOS is active. Restart after it is closed (or at the server if really needed).';
    }
    if (file_exists($data_dir . '/radio_update_request.json') || file_exists($data_dir . '/radio_update_running.json')) {
        return 'A radio firmware update is running; the dispatcher restarts by itself when it finishes.';
    }
    if ($info['restarted_at'] > 0 && (time() - $info['restarted_at']) < GB_RESTART_GAP_SECONDS) {
        return 'The dispatcher was restarted less than 3 minutes ago.';
    }
    return '';
}

/** [inner HTML, live] of the Dispatcher service card. */
function gb_dispatcher_service_card($data_dir, $csrf_token) {
    $info = gb_dispatcher_service_info($data_dir);
    $state = $info['state'];
    $blocker = gb_dispatcher_restart_blocker($data_dir, $info);
    $live = $info['pending'] || $info['coming_back'];
    ob_start();
?>
<div class="flex flex-wrap items-center justify-between gap-4">
    <div>
        <h2 class="text-2xl font-bold text-slate-100 mb-1">Dispatcher service</h2>
        <p class="text-sm text-slate-300" id="dispatcher-service-status">
            <?php if ($info['pending']): ?>
                <span class="status-warn font-bold">Restart requested:</span> waiting for the server to start it (a few seconds).
            <?php elseif ($info['coming_back']): ?>
                <span class="status-warn font-bold">Restarting:</span> waiting for the dispatcher to reconnect to the radio (about 30 seconds).
            <?php elseif ($info['running']): ?>
                <span class="status-ok font-bold">Running</span><?php if ($info['started'] > 0): ?> since <span class="gb-local-time" data-ts="<?= intval($info['started']) ?>"><?= htmlspecialchars(gmdate('M j H:i', $info['started'])) ?> UTC</span><?php endif; ?>.
            <?php else: ?>
                <span class="status-fail font-bold">Not running</span><?= $info['last_update_age'] !== null ? ' (no update for ' . intval(max(1, round($info['last_update_age'] / 60))) . ' min)' : '' ?>. systemd restarts it by itself; if this stays, check the server.
            <?php endif; ?>
        </p>
        <?php if (!empty($state['result']) && !$live): ?>
            <p class="text-xs mt-1 <?= ($state['result'] === 'refused') ? 'text-red-300' : 'text-slate-500' ?>" id="dispatcher-service-last">
                Last restart from MAP (<?= htmlspecialchars((string)($state['requested_by'] ?? '')) ?>, <span class="gb-local-time" data-ts="<?= intval(strtotime((string)($state['handled_at'] ?? '')) ?: 0) ?>"></span>):
                <?= $state['result'] === 'refused' ? 'refused: ' . htmlspecialchars((string)($state['message'] ?? '')) : 'done.' ?>
            </p>
        <?php endif; ?>
    </div>
    <?php if (!$live): ?>
    <form method="POST" data-confirm="Restart the dispatcher now? Radio messages pause for about 30 seconds; messages waiting to be sent are kept and go out afterwards. Settings changes take effect.">
        <input type="hidden" name="action" value="restart_dispatcher"><input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
        <button type="submit" class="btn btn-secondary"<?= $blocker !== '' ? ' disabled title="' . htmlspecialchars($blocker) . '"' : '' ?>>Restart dispatcher</button>
        <?php if ($blocker !== ''): ?><p class="text-xs text-slate-400 mt-1 max-w-xs"><?= htmlspecialchars($blocker) ?></p><?php endif; ?>
    </form>
    <?php endif; ?>
</div>
<?php
    return [ob_get_clean(), $live];
}
