<?php if (!defined('GB_MAP')) { http_response_code(404); exit; } // part of map.php: not served on its own ?>
            <div id="status-content" class="tab-content">
                <div class="grid grid-cols-1 lg:grid-cols-2 gap-6">
                    <div class="card p-6" id="system-health-card">
                        <h2 class="text-2xl font-bold mb-4 text-slate-100">System Health</h2>
                        <div class="space-y-4 text-slate-300" id="system-health-body">
                            <?php
                                $status_age_seconds = get_iso_age_seconds($dispatcher_status['last_update'] ?? null, $dispatcher_status_file);
                                $dispatcher_live = ($status_age_seconds !== null && $status_age_seconds <= 120);
                                if ($dispatcher_live) {
                                    echo '<p class="flex items-center"><span class="font-bold status-ok mr-3 text-lg">●</span> Dispatcher Service is ACTIVE</p>';
                                } else {
                                    echo '<p class="flex items-center"><span class="font-bold status-fail mr-3 text-lg">●</span> Dispatcher Service is INACTIVE or 
FAILED</p>';
                                }
                                $dispatcher_restart_count = intval($dispatcher_metrics['service_restart_count'] ?? 0);
                                $dispatcher_result = trim((string)($dispatcher_metrics['service_result'] ?? 'unknown'));
                                $dispatcher_sub_state = trim((string)($dispatcher_metrics['service_sub_state'] ?? 'unknown'));
                                $dispatcher_exec_code = trim((string)($dispatcher_metrics['service_exec_code'] ?? 'n/a'));
                                $dispatcher_exec_status = trim((string)($dispatcher_metrics['service_exec_status'] ?? 'n/a'));
                                $service_meta_available = (
                                    $dispatcher_restart_count > 0 ||
                                    $dispatcher_result !== 'unknown' ||
                                    $dispatcher_sub_state !== 'unknown' ||
                                    $dispatcher_exec_code !== 'n/a' ||
                                    $dispatcher_exec_status !== 'n/a'
                                );
                                if ($service_meta_available) {
                                    $restart_class = ($dispatcher_restart_count > 0) ? 'status-warn' : 'status-ok';
                                    $exec_class = ($dispatcher_exec_code === '0') ? 'status-ok' : 'status-warn';
                                    echo '<p class="flex items-center"><span class="font-bold ' . $restart_class . ' mr-3 text-lg">&#9679;</span> Restarts: '
                                        . $dispatcher_restart_count . ' | Result: ' . htmlspecialchars($dispatcher_result)
                                        . ' | SubState: ' . htmlspecialchars($dispatcher_sub_state) . '</p>';
                                    echo '<p class="flex items-center"><span class="font-bold ' . $exec_class . ' mr-3 text-lg">&#9679;</span> Exec: code='
                                        . htmlspecialchars($dispatcher_exec_code) . ' status=' . htmlspecialchars($dispatcher_exec_status) . '</p>';
                                }
                                $radio_ok = $dispatcher_status['radio_connected'] ?? false;
                                if (!$dispatcher_live) {  // its last reading may be hours old
                                    echo '<p class="flex items-center"><span class="font-bold status-unknown mr-3 text-lg">●</span> Radio: not known (dispatcher not running)</p>';
                                } else {
                                    echo '<p class="flex items-center"><span class="font-bold ' . ($radio_ok ? 'status-ok' : 'status-fail') . ' mr-3 text-lg">●</span> Radio: ' . ($radio_ok ? 'connected' : 'NOT connected') . '</p>';
                                }
                                $weather_lastrun_age = file_exists($weather_fetcher_lastrun_file) ? time() - filemtime($weather_fetcher_lastrun_file) : 9999;
                                echo '<p class="flex items-center"><span class="font-bold ' . ($weather_lastrun_age < 1800 ? 'status-ok' : 'status-warn') . ' mr-3 
text-lg">●</span> Weather Fetcher Cron (Last run: ' . get_file_age_string($weather_fetcher_lastrun_file) . ')</p>';
                                $email_lastrun_age = file_exists($email_processor_lastrun_file) ? time() - filemtime($email_processor_lastrun_file) : 9999;
                                echo '<p class="flex items-center"><span class="font-bold ' . ($email_lastrun_age < 600 ? 'status-ok' : 'status-warn') . ' mr-3 text-lg">●</span> Email Processor Cron (Last run: ' . get_file_age_string($email_processor_lastrun_file) . ')</p>';
                            ?>
                        </div>
                    </div>
                    <?php
                        $gb_health = is_array($dispatcher_status['health'] ?? null) ? $dispatcher_status['health'] : [];
                        $gb_rx = is_array($gb_health['noaa_receiver'] ?? null) ? $gb_health['noaa_receiver'] : [];
                        $gb_cov = is_array($gb_health['responder_coverage'] ?? null) ? $gb_health['responder_coverage'] : [];
                        $gb_stale_h = intval($gb_health['responder_stale_hours'] ?? 6);
                        $gb_dm = is_array($dispatcher_metrics['dm_delivery'] ?? null) ? $dispatcher_metrics['dm_delivery'] : [];
                        $gb_backup = is_array($gb_health['last_backup'] ?? null) ? $gb_health['last_backup'] : [];
                        $gb_dot = function ($ok) { return '<span class="font-bold ' . ($ok === true ? 'status-ok' : ($ok === false ? 'status-fail' : 'status-warn')) . ' mr-3 text-lg">&#9679;</span>'; };
                        // Readings that come from the dispatcher: grey (not known) while it is not running, never old green.
                        $gb_ddot = function ($ok) use ($gb_dot, $dispatcher_live) { return $dispatcher_live ? $gb_dot($ok) : '<span class="font-bold status-unknown mr-3 text-lg">&#9679;</span>'; };
                    ?>
                    <div data-gb-live="readiness" style="display: contents">
                    <div class="card p-6 lg:row-span-2" id="readiness-card">
                        <h2 class="text-2xl font-bold mb-4 text-slate-100">Emergency Readiness</h2>
                        <?php $details = gb_readiness_details($dispatcher_status, $dispatcher_live, $data_dir); ?>
                        <div id="gb-readiness-details" aria-live="polite">
                            <?php if ($details['issues']): ?><p class="text-red-300 font-bold">DEGRADED · <?= htmlspecialchars(implode(' · ', $details['issues'])) ?></p><?php endif; ?>
                            <?php foreach ($details['lines'] as $line): ?><p class="text-sm text-slate-300"><?= htmlspecialchars($line) ?></p><?php endforeach; ?>
                        </div>
                        <?php if (empty($gb_health)): ?>
                            <p class="text-slate-400">No readiness data yet (dispatcher not running or older version).</p>
                        <?php else: ?>
                        <div class="space-y-3 text-slate-300">
                            <?php if (!$dispatcher_live): ?>
                                <p class="text-amber-300 text-sm">The dispatcher is not running: internet, NOAA, radio, email and message readings below are its last known values (grey), not current.</p>
                            <?php endif; ?>
                            <?php $gb_net = ($gb_health['internet'] ?? 'unknown'); ?>
                            <p class="flex items-center"><?= $gb_ddot($gb_net === 'up' ? true : false) ?> Internet: <?= htmlspecialchars(strtoupper($gb_net)) ?>
                                <?php if (!empty($gb_health['internet_since'])): ?><span class="text-slate-500 ml-2">since <?= htmlspecialchars(format_age_string(get_iso_age_seconds($gb_health['internet_since'], null))) ?></span><?php endif; ?>
                                <?php if ($gb_net === 'down'): ?><span class="text-slate-400 ml-2">(email queued; SOS and mesh still work)</span><?php endif; ?>
                            </p>
                            <?php
                                $gb_rx_state = (string)($gb_rx['state'] ?? 'not running');
                                $gb_rx_static = $gb_rx_state === 'listening' && ($gb_rx['signal'] ?? null) === 'none';
                                $gb_rx_ok = $gb_rx_static ? null : ($gb_rx_state === 'listening' ? true : (in_array($gb_rx_state, ['absent', 'disabled'], true) ? null : false));
                                $gb_rx_label = $gb_rx_static ? 'listening, but NO STATION HEARD (only static: check the antenna)' : ['listening' => 'listening', 'absent' => 'no RTL-SDR attached', 'disabled' => 'disabled', 'scanning' => 'scanning for station'][$gb_rx_state] ?? $gb_rx_state;
                            ?>
                            <p class="flex items-center"><?= $gb_ddot($gb_rx_ok) ?> NOAA Weather Radio: <?= htmlspecialchars($gb_rx_label) ?>
                                <?php if (!empty($gb_rx['frequency_mhz'])): ?><span class="text-slate-500 ml-2"><?= htmlspecialchars(number_format((float)$gb_rx['frequency_mhz'], 3)) ?> MHz<?= !empty($gb_rx['mode']) ? ' (' . htmlspecialchars($gb_rx['mode']) . ')' : '' ?></span><?php endif; ?>
                                <?php if ($gb_rx_state === 'listening'): ?><span class="text-slate-500 ml-2">last weekly test: <?= htmlspecialchars(!empty($gb_rx['last_test_at']) ? format_age_string(get_iso_age_seconds($gb_rx['last_test_at'], null)) : 'not heard yet') ?></span><?php endif; ?>
                            </p>
                            <div>
                                <p class="font-semibold text-slate-200 mb-1">SOS responders heard in the last <?= $gb_stale_h ?> h</p>
                                <div class="flex flex-wrap gap-2">
                                <?php foreach ($gb_cov as $gb_code => $gb_c):
                                    $gb_total = intval($gb_c['responders'] ?? 0); $gb_reach = intval($gb_c['reachable'] ?? 0);
                                    $gb_cls = $gb_reach > 0 ? 'bg-green-900 text-green-200' : ($gb_total > 0 ? 'bg-red-900 text-red-200' : 'bg-slate-700 text-slate-300'); ?>
                                    <span class="px-2 py-1 rounded text-sm <?= $gb_cls ?>" title="<?= $gb_total ?> tagged, <?= $gb_reach ?> heard recently"><?= htmlspecialchars($gb_code) ?>: <?= $gb_reach ?>/<?= $gb_total ?></span>
                                <?php endforeach; ?>
                                </div>
                                <p class="text-xs text-slate-500 mt-1">Reachable/tagged. A type with none tagged falls back to all SOS responders and admins. If nobody is reachable, an SOS goes network-wide immediately.</p>
                            </div>
                            <?php $gb_rx_age = !empty($gb_health['radio_last_rx']) ? get_iso_age_seconds($gb_health['radio_last_rx'], null) : null; ?>
                            <p class="flex items-center"><?= $gb_ddot(!empty($gb_health['radio_rx_alert']) ? false : ($gb_rx_age !== null ? true : null)) ?> Radio last heard another radio: <?= htmlspecialchars($gb_rx_age !== null ? format_age_string($gb_rx_age) : 'not since the dispatcher started') ?>
                                <?php if (!empty($gb_health['radio_rx_alert'])): ?><span class="text-red-300 ml-2">test pings unanswered: check antenna/radio</span><?php endif; ?></p>
                            <?php
                                // Gateway radio (Radio tab): a change waiting for Keep, firmware, the settings backup.
                                $gb_rd = gb_radio_readiness($data_dir, $base_dir);
                                $gb_rd_link = ' <a href="#radio" data-tab-link="radio" class="underline text-slate-400 ml-2">Radio tab</a>';
                            ?>
                            <?php if ($gb_rd['undo']): ?>
                                <p class="flex items-center flex-wrap" id="readiness-radio-undo"><?= $gb_dot(false) ?> Radio change waiting for Keep: <?= htmlspecialchars($gb_rd['undo']['description']) ?>.
                                    <span class="ml-1">Undone automatically at <span class="gb-local-time" data-ts="<?= intval($gb_rd['undo']['deadline']) ?>"><?= htmlspecialchars(gmdate('H:i', intval($gb_rd['undo']['deadline']))) ?> UTC</span> unless kept.</span><?= $gb_rd_link ?></p>
                            <?php endif; ?>
                            <?php if ($gb_rd['fw_running']): ?>
                                <p class="flex items-center" id="readiness-radio-firmware"><?= $gb_dot(null) ?> Radio firmware update in progress: the gateway is off the mesh for a few minutes.<?= $gb_rd_link ?></p>
                            <?php elseif ($gb_rd['fw_failed']): ?>
                                <p class="flex items-center flex-wrap" id="readiness-radio-firmware"><?= $gb_dot(false) ?> Last radio firmware update failed: <?= htmlspecialchars($gb_rd['fw_failed']) ?><?= $gb_rd_link ?></p>
                            <?php elseif ($gb_rd['fw_version'] !== ''): ?>
                                <p class="flex items-center flex-wrap" id="readiness-radio-firmware"><?= $gb_dot($gb_rd['fw_latest'] === '' ? true : null) ?> Radio firmware: <span class="font-mono ml-1"><?= htmlspecialchars($gb_rd['fw_version']) ?></span>
                                    <?php if ($gb_rd['fw_latest'] !== ''): ?><span class="text-amber-300 ml-2">update available (<?= htmlspecialchars($gb_rd['fw_latest']) ?>)</span><?= $gb_rd_link ?><?php endif; ?></p>
                            <?php endif; ?>
                            <p class="flex items-center" id="readiness-radio-backup"><?= $gb_dot($gb_rd['backup_age'] === null ? false : ($gb_rd['backup_age'] < 8 * 3600 ? true : ($gb_rd['backup_age'] < 48 * 3600 ? null : false))) ?> Radio settings backup: <?= htmlspecialchars($gb_rd['backup_age'] !== null ? format_age_string($gb_rd['backup_age']) : 'none found') ?>
                                <span class="text-slate-500 ml-2">(every 6 hours; needed to set up a spare radio)</span></p>
                            <?php if (intval($gb_health['unsent_messages'] ?? 0) > 0): ?>
                                <p class="flex items-center"><?= $gb_ddot(null) ?> Messages waiting to be sent: <?= intval($gb_health['unsent_messages']) ?></p>
                            <?php endif; ?>
                            <?php $gb_em = is_array($gb_health['email'] ?? null) ? $gb_health['email'] : null; ?>
                            <?php if ($gb_em !== null): ?>
                                <?php if (empty($gb_em['configured'])): ?>
                                    <p class="flex items-center"><?= $gb_dot(null) ?> Email: not set up (Settings)</p>
                                <?php else:
                                    $gb_em_send_bad = intval($gb_em['send_failures'] ?? 0) > 0 || intval($gb_em['oldest_waiting_mins'] ?? 0) >= 30;
                                    $gb_em_recv_bad = intval($gb_em['receive_failures'] ?? 0) > 0;
                                    $gb_em_ok_age = !empty($gb_em['send_last_ok']) ? get_iso_age_seconds($gb_em['send_last_ok'], null) : null;
                                ?>
                                    <p class="flex items-center flex-wrap"><?= $gb_ddot($gb_em_send_bad ? false : ($gb_em_ok_age !== null ? true : null)) ?> Email sending:
                                        <?= $gb_em_send_bad ? '<span class="text-red-300 ml-1">FAILING</span>' : 'OK' ?>
                                        <span class="text-slate-500 ml-2">last sent <?= htmlspecialchars($gb_em_ok_age !== null ? format_age_string($gb_em_ok_age) : 'not yet recorded') ?><?php if (intval($gb_em['waiting'] ?? 0) > 0): ?>, <?= intval($gb_em['waiting']) ?> waiting<?php endif; ?></span>
                                        <?php if (!empty($gb_em['send_error'])): ?><span class="text-red-300 ml-2 text-sm"><?= htmlspecialchars($gb_em['send_error']) ?></span><?php endif; ?></p>
                                    <p class="flex items-center flex-wrap"><?= $gb_ddot($gb_em_recv_bad ? false : (!empty($gb_em['receive_last_ok']) ? true : null)) ?> Incoming email check: <?= $gb_em_recv_bad ? '<span class="text-red-300 ml-1">FAILING</span>' : 'OK' ?>
                                        <?php if (!empty($gb_em['receive_error'])): ?><span class="text-red-300 ml-2 text-sm"><?= htmlspecialchars($gb_em['receive_error']) ?></span><?php endif; ?></p>
                                    <?php if (intval($gb_em['admin_recipients'] ?? 0) === 0): ?>
                                        <p class="flex items-center"><?= $gb_dot(false) ?> No admin email address: give an ADMIN-tagged subscriber an email, or set ADMIN_ALERT_EMAILS.</p>
                                    <?php endif; ?>
                                    <form method="POST" action="#status" class="inline-block" onsubmit="return confirm('Send a test email to every admin address now?');">
                                        <input type="hidden" name="action" value="email_test"><input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                                        <button type="submit" class="btn btn-secondary text-sm">Send test email to admins</button>
                                    </form>
                                <?php endif; ?>
                            <?php endif; ?>
                            <?php
                                $gb_local_age = !empty($gb_backup['local']) ? get_iso_age_seconds($gb_backup['local'], null) : null;
                                $gb_ext_age = !empty($gb_backup['external']) ? get_iso_age_seconds($gb_backup['external'], null) : null;
                            ?>
                            <p class="flex items-center"><?= $gb_dot($gb_local_age !== null && $gb_local_age < 8 * 3600 ? true : null) ?> Last backup: <?= htmlspecialchars(format_age_string($gb_local_age)) ?>
                                <span class="text-slate-500 ml-2">USB copy: <?= htmlspecialchars($gb_ext_age !== null ? format_age_string($gb_ext_age) : 'none yet') ?></span></p>
                            <?php
                                // Daily restore drill (scripts/restore_drill.py): were the backups actually restorable?
                                $gb_drill = is_readable($data_dir . '/restore_drill.json') ? json_decode((string)@file_get_contents($data_dir . '/restore_drill.json'), true) : null;
                                $gb_drill_age = is_array($gb_drill) ? get_iso_age_seconds((string)($gb_drill['at'] ?? ''), null) : null;
                                $gb_drill_stale = $gb_drill_age === null || $gb_drill_age > 2 * 86400;
                                $gb_drill_failed = is_array($gb_drill) && empty($gb_drill['ok']);
                                $gb_drill_warn = is_array($gb_drill) && !empty($gb_drill['warnings']);
                            ?>
                            <p class="flex items-center flex-wrap" id="readiness-restore-drill"><?= $gb_dot(!is_array($gb_drill) ? null : (($gb_drill_failed || $gb_drill_stale) ? false : ($gb_drill_warn ? null : true))) ?> Backup restore test:
                                <?php if (!is_array($gb_drill)): ?>
                                    <span class="ml-1">not run yet (runs daily at 04:15)</span>
                                <?php elseif ($gb_drill_failed): ?>
                                    <span class="text-red-300 ml-1">FAILED</span><span class="text-red-300 ml-2 text-sm"><?= htmlspecialchars(implode('; ', array_slice((array)($gb_drill['problems'] ?? []), 0, 3))) ?></span>
                                <?php else: ?>
                                    <span class="ml-1">OK</span>
                                <?php endif; ?>
                                <?php if (is_array($gb_drill)): ?><span class="<?= $gb_drill_stale ? 'text-red-300' : 'text-slate-500' ?> ml-2"><?= htmlspecialchars($gb_drill_stale ? 'last run ' . format_age_string($gb_drill_age) . ': check the daily job' : format_age_string($gb_drill_age)) ?></span><?php endif; ?>
                                <?php if ($gb_drill_warn && !$gb_drill_failed): ?><span class="text-amber-300 ml-2 text-sm"><?= htmlspecialchars(implode('; ', array_slice((array)$gb_drill['warnings'], 0, 2))) ?></span><?php endif; ?></p>
                            <?php if (!empty($gb_health['welfare_open'])): ?>
                                <p class="flex items-center"><?= $gb_dot(null) ?> A welfare check is open. See the Welfare tab.</p>
                            <?php endif; ?>
                        </div>
                        <?php endif; ?>
                    </div>
                    </div>
                    <div class="card p-6" id="weather-card">
                        <h2 class="text-2xl font-bold mb-4 text-slate-100">Weather & Alerts</h2>
                        <div>
                            <h3 class="font-semibold text-lg text-blue-400">Current Weather</h3>
                            <p class="text-slate-300 mt-1">
                                Temp: <span class="font-medium text-slate-100"><?= htmlspecialchars($weather_current['temperature_f'] ?? 'N/A') ?>°F</span>,
                                Humidity: <span class="font-medium text-slate-100"><?= htmlspecialchars($weather_current['humidity'] ?? 'N/A') ?>% RH</span>
                            </p>
                            <p class="text-xs mt-2 <?= $weather_is_stale ? 'text-red-400' : 'text-slate-500' ?>">
                                Updated: <?= htmlspecialchars($weather_age_label) ?>
                                <?php if ($weather_station_id): ?>
                                    <span class="text-slate-600">· Station <?= htmlspecialchars($weather_station_id) ?></span>
                                <?php endif; ?>
                                <?php if ($weather_is_stale): ?>
                                    <span class="ml-2 font-semibold">STALE</span>
                                <?php endif; ?>
                            </p>
                        </div>
                        <div class="mt-4">
                            <h3 class="font-semibold text-lg text-cyan-400">Forecast</h3>
                            <p class="text-slate-300 mt-1"><?= htmlspecialchars($weather_forecast_summary) ?></p>
                        </div>
                        <?php if (!empty($weather_sun_moon)): $gb_sm = fn($kind) => implode(' · ', array_map(fn($i) => htmlspecialchars($i[0] . ' ' . $i[1]), array_filter($weather_sun_moon, fn($i) => strpos($i[0], $kind) === 0))); ?>
                        <div class="mt-4" id="weather-sun-moon">
                            <h3 class="font-semibold text-lg text-amber-300">Sun &amp; Moon Today</h3>
                            <p class="text-slate-300 mt-1">&#9728;&#65038; <?= $gb_sm('Sun') ?></p>
                            <p class="text-slate-300">&#9790; <?= $gb_sm('Moon') ?: 'No moonrise or moonset today' ?></p>
                        </div>
                        <?php endif; ?>
                        <div class="mt-4">
                            <h3 class="font-semibold text-lg text-yellow-400">Active Weather Alerts</h3>
                            <?php if (!empty($gb_wx['alerts'])): ?>
                                <p class="text-slate-300 mt-1"><?= implode('<br>', array_map(fn($a) => '<button type="button" class="gb-wx-link" data-wx-alert="' . htmlspecialchars($a['key'] ?? '') . '" title="Show the full alert">' . htmlspecialchars($a['headline']) . '</button>', $gb_wx['alerts'])) ?></p>
                            <?php else: ?>
                                <p class="text-slate-500 mt-1">No active alerts.</p>
                            <?php endif; ?>
                        </div>
                    </div>
                </div>

                <!-- One card: dispatcher figures (live, from the dashboard feed) beside what is waiting (live card). -->
                <div class="card p-6 mt-6 mb-6" id="metrics-card">
                    <h2 class="text-2xl font-bold text-slate-100 mb-4">Metrics &amp; Queues</h2>
                    <div class="grid grid-cols-1 lg:grid-cols-2 gap-x-10 gap-y-6">
                    <div class="text-slate-300" id="metrics-card-body">
                        <h3 class="gb-subhead">Gateway</h3>
                        <div id="metrics-body">
                            <p class="text-slate-500">Loading metrics...</p>
                        </div>
                    </div>
                <div data-gb-live="queues" style="display: contents">
                <div id="queue-status-card">
                    <h3 class="gb-subhead">Waiting</h3>
                    <div id="queue-status-card-body">
                        <dl class="gb-kv">
                            <dt>Scheduled broadcasts saved</dt><dd><?= htmlspecialchars((string)$db_counts['dispatcher_jobs']) ?></dd>
                            <dt>Emails waiting to be sent</dt><dd><?= htmlspecialchars((string)$db_counts['outgoing_emails']) ?></dd>
                            <dt>Direct messages waiting to retry</dt><dd><?= htmlspecialchars((string)$db_counts['failed_dm_queue']) ?></dd>
                        </dl>

                        <?php if (!empty($dispatcher_jobs)): ?>
                            <div class="mt-4">
                                <h3 class="text-lg font-semibold text-slate-200 mb-2">Scheduled Broadcasts</h3>
                                <div class="space-y-2 max-h-60 overflow-y-auto border border-slate-700 rounded-md p-3">
                                    <?php foreach (array_slice($dispatcher_jobs, 0, 50) as $job): ?>
                                        <div class="bg-black/20 p-3 rounded text-sm">
                                            <div><span class="font-medium text-slate-300">Name:</span> <span class="text-slate-400"><?= htmlspecialchars($job['name'] ?? 'Untitled') ?></span></div>
                                            <div><span class="font-medium text-slate-300">Enabled:</span> <span class="text-slate-400"><?= !empty($job['enabled']) ? 'Yes' : 'No' ?></span></div>
                                            <div><span class="font-medium text-slate-300">Interval:</span> <span class="text-slate-400"><?= htmlspecialchars((string)($job['interval_mins'] ?? 'N/A')) ?> mins</span></div>
                                            <?php if (!empty($job['start_time']) || !empty($job['stop_time'])): ?>
                                                <div><span class="font-medium text-slate-300">Window:</span> <span class="text-slate-400"><?= htmlspecialchars($job['start_time'] ?? 'N/A') ?> - <?= htmlspecialchars($job['stop_time'] ?? 'N/A') ?></span></div>
                                            <?php elseif (!empty($job['start_datetime']) || !empty($job['stop_datetime'])): ?>
                                                <div><span class="font-medium text-slate-300">Window:</span> <span class="text-slate-400"><?= htmlspecialchars($job['start_datetime'] ?? 'N/A') ?> - <?= htmlspecialchars($job['stop_datetime'] ?? 'N/A') ?></span></div>
                                            <?php endif; ?>
                                        </div>
                                    <?php endforeach; ?>
                                </div>
                            </div>
                        <?php endif; ?>

                        <?php if (!empty($outgoing_emails)): ?>
                            <div class="mt-4">
                                <h3 class="text-lg font-semibold text-slate-200 mb-2">Emails Waiting</h3>
                                <div class="space-y-2 max-h-60 overflow-y-auto border border-slate-700 rounded-md p-3">
                                    <?php foreach (array_slice($outgoing_emails, 0, 50) as $email): ?>
                                        <div class="bg-black/20 p-3 rounded text-sm">
                                            <div><span class="font-medium text-slate-300">To:</span> <span class="text-slate-400"><?= htmlspecialchars($email['recipient'] ?? '') ?></span></div>
                                            <div><span class="font-medium text-slate-300">Subject:</span> <span class="text-slate-400"><?= htmlspecialchars($email['subject'] ?? '') ?></span></div>
                                            <div><span class="font-medium text-slate-300">Sender:</span> <span class="text-slate-400"><?= htmlspecialchars($email['sender_node'] ?? '') ?></span></div>
                                        </div>
                                    <?php endforeach; ?>
                                </div>
                            </div>
                        <?php endif; ?>

                        <?php if (!empty($failed_dms)): ?>
                            <div class="mt-4">
                                <h3 class="text-lg font-semibold text-slate-200 mb-2">Direct Messages Waiting for Retry</h3>
                                <div class="space-y-2 max-h-60 overflow-y-auto border border-slate-700 rounded-md p-3">
                                    <?php foreach (array_slice($failed_dms, 0, 50) as $dm): ?>
                                        <div class="bg-black/20 p-3 rounded text-sm">
                                            <div><span class="font-medium text-slate-300">To:</span> <span class="text-slate-400"><?= htmlspecialchars($dm['destination_id'] ?? '') ?></span></div>
                                            <div><span class="font-medium text-slate-300">Text:</span> <span class="text-slate-400"><?= htmlspecialchars($dm['text'] ?? '') ?></span></div>
                                            <div><span class="font-medium text-slate-300">Timestamp:</span> <span class="text-slate-400"><?= htmlspecialchars($dm['timestamp'] ?? '') ?></span></div>
                                        </div>
                                    <?php endforeach; ?>
                                </div>
                            </div>
                        <?php endif; ?>
                    </div>
                </div>
                </div>
                    </div>
                </div>
            </div>

