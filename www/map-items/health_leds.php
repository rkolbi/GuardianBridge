<?php
// GuardianBridge - MAP health lights: the row of status LEDs under the page title.
// One function decides every light, so the page (first paint) and api_get_dashboard.php (live
// updates every few seconds) always agree. Reads only data/dispatcher_status.json (passed in) and
// a few small files in data/. No output when requested directly: it only defines functions.

/**
 * The health lights, in display order. Each: key, label, state ('ok' green, 'warn' amber,
 * 'bad' red, 'off' grey = not in use or not known), value (short text on the light),
 * detail (tooltip) and where clicking it goes (tab, and an element id on that tab).
 */
function gb_health_leds($data_dir, $status, $maintenance = null, $now = null) {
    $now = $now ?? time();
    $status = is_array($status) ? $status : [];
    $h = is_array($status['health'] ?? null) ? $status['health'] : [];
    $age = function ($iso) use ($now) {
        $t = (is_string($iso) && $iso !== '') ? strtotime($iso) : false;
        return $t ? max(0, $now - $t) : null;
    };
    $ago = function ($s) {
        if ($s === null) { return 'unknown'; }
        if ($s < 90) { return 'just now'; }
        if ($s < 5400) { return round($s / 60) . ' min ago'; }
        if ($s < 172800) { return round($s / 3600) . ' h ago'; }
        return round($s / 86400) . ' days ago';
    };
    $led = function ($key, $label, $state, $value, $detail, $tab, $target) {
        return ['key' => $key, 'label' => $label, 'short' => (['NOAA Weather Radio' => 'NOAA'][$label] ?? $label), 'state' => $state, 'value' => $value,
                'detail' => $detail, 'tab' => $tab, 'target' => $target];
    };
    $leds = [];

    // Dispatcher: the gateway service. Everything else on this row comes from it.
    $upd_age = $age($status['last_update'] ?? '');
    if ($upd_age === null && is_file($data_dir . '/dispatcher_status.json')) {
        $upd_age = max(0, $now - (int)@filemtime($data_dir . '/dispatcher_status.json'));
    }
    $live = $upd_age !== null && $upd_age <= 120;
    if ($live) {
        $leds[] = $led('dispatcher', 'Dispatcher', 'ok', 'Running', 'Gateway service running; last update ' . $ago($upd_age) . '.', 'status', 'system-health-card');
    } elseif (is_array($maintenance)) {
        $leds[] = $led('dispatcher', 'Dispatcher', 'warn', $maintenance['kind'] === 'firmware' ? 'Radio update' : 'Restarting',
            (string)($maintenance['text'] ?? 'Planned downtime') . '; ' . (string)($maintenance['expect'] ?? ''), 'status', 'system-health-card');
    } else {
        $leds[] = $led('dispatcher', 'Dispatcher', 'bad', 'Stopped',
            'Gateway service not running (last update ' . $ago($upd_age) . '): radio messages and new SOS alerts are not received.', 'status', 'system-health-card');
    }
    // Without a running dispatcher the other readings are old: show them grey, not green.
    $known = $live && !empty($h);
    $unknown = 'Not known while the dispatcher is stopped.';

    // Radio: the USB link to the gateway's Meshtastic radio.
    if (!$live) {
        $leds[] = $led('radio', 'Radio', 'off', 'Unknown', $unknown, 'radio', 'radio-content');
    } elseif (!empty($status['radio_connected'])) {
        $leds[] = $led('radio', 'Radio', 'ok', 'Connected', 'The dispatcher is connected to the gateway radio.', 'radio', 'radio-content');
    } else {
        $leds[] = $led('radio', 'Radio', 'bad', 'Not connected', 'The dispatcher cannot reach the gateway radio.', 'radio', 'radio-content');
    }

    // Mesh: when the gateway last heard any other radio.
    $rx_age = $age($h['radio_last_rx'] ?? '');
    if (!$known) {
        $leds[] = $led('mesh', 'Mesh', 'off', 'Unknown', $unknown, 'nodes', 'nodes-content');
    } elseif (!empty($h['radio_rx_alert'])) {
        $leds[] = $led('mesh', 'Mesh', 'bad', 'Silent', 'No other radio heard for a long time (' . $ago($rx_age) . '): check the antenna and the radio.', 'nodes', 'nodes-content');
    } elseif ($rx_age === null) {
        $leds[] = $led('mesh', 'Mesh', 'warn', 'Not heard', 'No other radio heard since the dispatcher started.', 'nodes', 'nodes-content');
    } else {
        $leds[] = $led('mesh', 'Mesh', $rx_age < 7200 ? 'ok' : 'warn', 'Heard ' . $ago($rx_age), 'Another radio was last heard ' . $ago($rx_age) . '.', 'nodes', 'nodes-content');
    }

    // Internet: as the dispatcher sees it (weather and email need it; SOS and mesh do not).
    $net = strtolower((string)($h['internet'] ?? ''));
    $net_since = $age($h['internet_since'] ?? '');
    if (!$known || ($net !== 'up' && $net !== 'down')) {
        $leds[] = $led('internet', 'Internet', 'off', 'Unknown', $known ? 'Not checked yet.' : $unknown, 'status', 'readiness-card');
    } elseif ($net === 'up') {
        $leds[] = $led('internet', 'Internet', 'ok', 'UP', 'Internet reachable' . ($net_since !== null ? ' since ' . $ago($net_since) : '') . '.', 'status', 'readiness-card');
    } else {
        $leds[] = $led('internet', 'Internet', 'bad', 'DOWN', 'Internet down' . ($net_since !== null ? ' since ' . $ago($net_since) : '')
            . ': email is queued and NWS alerts stop; SOS, mesh and NOAA Weather Radio still work.', 'status', 'readiness-card');
    }

    // NOAA Weather Radio: the RTL-SDR receiver (alerts without internet).
    $rx = is_array($h['noaa_receiver'] ?? null) ? $h['noaa_receiver'] : [];
    $rx_state = strtolower((string)($rx['state'] ?? ''));
    $freq = is_numeric($rx['frequency_mhz'] ?? null) ? number_format((float)$rx['frequency_mhz'], 3) . ' MHz' : '';
    if (!$known) {
        $leds[] = $led('noaa', 'NOAA Weather Radio', 'off', 'Unknown', $unknown, 'radio', 'radio-noaa-card');
    } elseif ($rx_state === 'listening' && ($rx['signal'] ?? null) === 'none') {
        $leds[] = $led('noaa', 'NOAA Weather Radio', 'warn', 'No station', 'Listening' . ($freq !== '' ? ' on ' . $freq : '') . ', but only static for 5+ minutes: radio alerts will not arrive. Check the antenna and cable; the Weather radio button lets you hear it.', 'radio', 'radio-noaa-card');
    } elseif ($rx_state === 'listening') {
        $leds[] = $led('noaa', 'NOAA Weather Radio', 'ok', $freq !== '' ? $freq : 'Listening', 'Receiver listening' . ($freq !== '' ? ' on ' . $freq : '') . '.', 'radio', 'radio-noaa-card');
    } elseif ($rx_state === 'scanning') {
        $leds[] = $led('noaa', 'NOAA Weather Radio', 'warn', 'Scanning', 'Measuring the 7 NOAA channels (about 30 seconds).', 'radio', 'radio-noaa-card');
    } elseif ($rx_state === 'disabled') {
        $leds[] = $led('noaa', 'NOAA Weather Radio', 'off', 'Off', 'Turned off in the Radio tab.', 'radio', 'radio-noaa-card');
    } elseif ($rx_state === 'absent') {
        $leds[] = $led('noaa', 'NOAA Weather Radio', 'warn', 'No receiver', 'No RTL-SDR dongle attached: NOAA alerts are not received.', 'radio', 'radio-noaa-card');
    } else {
        $leds[] = $led('noaa', 'NOAA Weather Radio', 'bad', $rx_state === 'error' ? 'Error' : 'Not running',
            'Receiver ' . ($rx_state !== '' ? $rx_state : 'not running') . '. Check the guardianbridge-noaa service.', 'radio', 'radio-noaa-card');
    }

    // Email: sending and receiving (SOS emails, email-to-mesh).
    $em = is_array($h['email'] ?? null) ? $h['email'] : null;
    if (!$known || $em === null) {
        $leds[] = $led('email', 'Email', 'off', 'Unknown', $known ? 'No email status yet.' : $unknown, 'status', 'readiness-card');
    } elseif (empty($em['configured'])) {
        $leds[] = $led('email', 'Email', 'off', 'Not set up', 'No email account configured (Settings tab).', 'settings', 'settings-content');
    } elseif (intval($em['send_failures'] ?? 0) > 0 || intval($em['receive_failures'] ?? 0) > 0) {
        $leds[] = $led('email', 'Email', 'bad', 'Failing', 'Recent email ' . (intval($em['send_failures'] ?? 0) > 0 ? 'sending' : 'checking') . ' failed; see the Readiness card.', 'status', 'readiness-card');
    } elseif (intval($em['oldest_waiting_mins'] ?? 0) >= 30) {
        $leds[] = $led('email', 'Email', 'warn', 'Backlog', 'Emails have been waiting ' . intval($em['oldest_waiting_mins']) . ' min to be sent.', 'status', 'readiness-card');
    } else {
        $leds[] = $led('email', 'Email', 'ok', 'OK', 'Sending and checking email work.', 'status', 'readiness-card');
    }

    // Weather: how fresh the NWS weather data is.
    $wx_limit = 7200;
    $config = @file(dirname($data_dir) . '/.env', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    foreach ($config ?: [] as $line) {
        if (preg_match('/^\s*WEATHER_DATA_MAX_AGE_MINUTES\s*=\s*(.*?)\s*$/', $line, $match)) {
            $minutes = trim($match[1], " \"'");
            if (is_numeric($minutes) && (float)$minutes > 0) {
                $wx_limit = (float)$minutes * 60;
            }
            break;
        }
    }
    $wx_file = $data_dir . '/weather_current.json';
    $wx_age = is_file($wx_file) ? max(0, $now - (int)@filemtime($wx_file)) : null;
    if ($wx_age === null) {
        $leds[] = $led('weather', 'Weather', 'off', 'No data', 'No weather data downloaded yet.', 'status', 'weather-card');
    } else {
        $leds[] = $led('weather', 'Weather', $wx_age < $wx_limit ? 'ok' : 'warn', $wx_age < $wx_limit ? 'Current' : 'Old',
            'Weather data updated ' . $ago($wx_age) . ($wx_age >= $wx_limit ? ' (needs internet).' : '.'), 'status', 'weather-card');
    }

    // Backups: newest database backup and the daily restore test.
    $bk = is_array($h['last_backup'] ?? null) ? $h['last_backup'] : [];
    $bk_age = $age($bk['local'] ?? '');
    $drill = is_readable($data_dir . '/restore_drill.json') ? json_decode((string)@file_get_contents($data_dir . '/restore_drill.json'), true) : null;
    $drill_failed = is_array($drill) && empty($drill['ok']);
    $drill_age = is_array($drill) ? $age((string)($drill['at'] ?? '')) : null;
    if ($drill_failed) {
        $leds[] = $led('backups', 'Backups', 'bad', 'Restore test failed', 'The daily restore test failed: see the Readiness card.', 'status', 'readiness-restore-drill');
    } elseif (!$known && $bk_age === null) {
        $leds[] = $led('backups', 'Backups', 'off', 'Unknown', $unknown, 'status', 'readiness-restore-drill');
    } elseif ($bk_age === null || $bk_age >= 8 * 3600) {
        $leds[] = $led('backups', 'Backups', 'warn', $bk_age === null ? 'None found' : 'Old', 'Newest database backup: ' . $ago($bk_age) . '.', 'status', 'readiness-restore-drill');
    } elseif (!is_array($drill) || $drill_age === null || $drill_age > 2 * 86400) {
        $leds[] = $led('backups', 'Backups', 'warn', 'Not tested', 'Newest backup ' . $ago($bk_age) . '; the daily restore test has not run recently.', 'status', 'readiness-restore-drill');
    } else {
        $leds[] = $led('backups', 'Backups', 'ok', 'OK', 'Newest backup ' . $ago($bk_age) . '; restore test passed ' . $ago($drill_age) . '.', 'status', 'readiness-restore-drill');
    }
    return $leds;
}

/**
 * The "clock may be wrong" warning shown under the lights, or '' when there is none. The
 * dispatcher decides (dispatcher/clock.py) and rewrites its status every few seconds, so this only
 * passes its verdict on (no age check: with a wrong clock, ages are wrong too).
 */
function gb_clock_warning($status) {
    $clock = (is_array($status) && is_array($status['clock'] ?? null)) ? $status['clock'] : [];
    if (empty($clock['suspect'])) { return ''; }
    return (string)($clock['message'] ?? '') ?: 'The system clock may be wrong.';
}

/** The lights as HTML (first paint); map_script.php updates them in place from the dashboard API. */
function gb_health_leds_html($leds) {
    $h = function ($v) { return htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8'); };
    $out = '';
    foreach ($leds as $l) {
        $out .= '<button type="button" class="gb-led gb-led-' . $h($l['state']) . '" data-led="' . $h($l['key']) . '" data-tab-target="' . $h($l['tab'])
            . '" data-el-target="' . $h($l['target']) . '" title="' . $h($l['detail']) . '">'
            . '<span class="gb-led-label"><span class="gb-led-dot" aria-hidden="true"></span><span class="gb-led-name"><span class="gb-led-long">' . $h($l['label']) . '</span><span class="gb-led-short" aria-hidden="true">' . $h($l['short'] ?? $l['label']) . '</span></span></span>'
            . '<span class="gb-led-value">' . $h($l['value']) . '</span>'
            . '<span class="gb-sr">(' . $h(['ok' => 'OK', 'warn' => 'warning', 'bad' => 'problem', 'off' => 'not in use'][$l['state']] ?? $l['state']) . ')</span></button>';
    }
    return $out;
}
