<?php if (!defined('GB_MAP')) { http_response_code(404); exit; } // part of map.php: not served on its own ?>
            <div id="settings-content" class="tab-content" style="display: none;">
                <?php [$gb_ds_html, $gb_ds_live] = gb_dispatcher_service_card($data_dir, $csrf_token); ?>
                <div class="card p-6 mb-6" id="dispatcher-service-card" data-live="<?= $gb_ds_live ? '1' : '0' ?>"><?= $gb_ds_html ?></div>
                <div class="card p-6 mb-6" id="db-maintenance-card">
                    <div class="flex items-center justify-between mb-4">
                        <h2 class="text-2xl font-bold text-slate-100">Database Maintenance</h2>
                        <button type="button" class="btn btn-secondary btn-sm collapse-toggle" data-target="db-maintenance-card-body" aria-expanded="true">Collapse</button>
                    </div>
                    <div id="db-maintenance-card-body">
                        <p class="text-slate-400 text-sm mb-4 max-w-3xl">
                            These actions run SQLite maintenance tasks on <code class="bg-slate-700/60 text-slate-200 px-1 py-0.5 rounded text-sm">guardianbridge.db</code>.
                            Backup creates a timestamped DB snapshot in <code class="bg-slate-700/60 text-slate-200 px-1 py-0.5 rounded text-sm">/opt/GuardianBridge/AutoBackUp</code>.
                            Restore can use a selected AutoBackUp file or an uploaded local <code class="bg-slate-700/60 text-slate-200 px-1 py-0.5 rounded text-sm">.db</code> file.
                            Backup/Restore/VACUUM are queued for dispatcher-side execution.
                        </p>
                        <form method="POST" id="db-maintenance-form" class="flex flex-wrap gap-3" enctype="multipart/form-data">
                            <input type="hidden" name="action" value="db_maintenance">
                            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                            <input type="hidden" name="maintenance_action" id="maintenance_action_input" value="">
                            <button type="button" data-action="integrity_check" data-confirm="Run SQLite integrity check? This will read the entire database and may briefly slow the system." class="btn btn-secondary db-maintenance-btn">Integrity Check</button>
                            <button type="button" data-action="wal_checkpoint" data-confirm="Run WAL checkpoint? This may briefly stall writes while the log is checkpointed." class="btn btn-secondary db-maintenance-btn">WAL Checkpoint</button>
                            <button type="button" data-action="audit_prune" data-confirm="Run audit-log retention prune now using current settings?" class="btn btn-secondary db-maintenance-btn">Prune Audit Log</button>
                            <button type="button" data-action="backup_db" data-confirm="Queue a DB backup now in /opt/GuardianBridge/AutoBackUp?" class="btn btn-secondary db-maintenance-btn">Backup DB</button>
                            <button type="button" data-action="restore_db" data-confirm="Restore the database from the selected backup? Everything changed since that backup (subscribers, messages, SOS records, settings stored in the database) is replaced. A safety copy of the current database is saved first." class="btn btn-red db-maintenance-btn">Restore DB</button>
                            <button type="button" data-action="vacuum" data-confirm="Compact the database now (VACUUM)? Database writes pause while it runs, which can delay messages. Use only when things are quiet." class="btn btn-red db-maintenance-btn">Vacuum</button>
                            <div class="w-full border-t border-slate-700/60 pt-4 mt-1 space-y-3">
                                <div>
                                    <label for="restore_backup_file" class="block text-sm font-semibold text-slate-200 mb-2">Restore Source: AutoBackUp File</label>
                                    <select id="restore_backup_file" name="restore_backup_file" class="max-w-2xl">
                                        <option value="">Use newest available backup automatically</option>
                                        <?php foreach ($auto_backup_files as $backup_file): ?>
                                            <?php
                                                $backup_name = (string)($backup_file['name'] ?? '');
                                                $backup_mtime = intval($backup_file['mtime'] ?? 0);
                                                $backup_size_mb = number_format((intval($backup_file['size'] ?? 0) / 1048576), 2);
                                                $backup_label = $backup_name . ' | ' . ($backup_mtime > 0 ? date('Y-m-d H:i:s', $backup_mtime) : 'unknown time') . ' | ' . $backup_size_mb . ' MB';
                                            ?>
                                            <option value="<?= htmlspecialchars($backup_name) ?>"><?= htmlspecialchars($backup_label) ?></option>
                                        <?php endforeach; ?>
                                    </select>
                                    <?php if (empty($auto_backup_files)): ?>
                                        <p class="text-slate-500 text-xs mt-2">No AutoBackUp DB files found yet.</p>
                                    <?php endif; ?>
                                </div>
                                <div>
                                    <label for="restore_backup_upload" class="block text-sm font-semibold text-slate-200 mb-2">Or Upload Local Backup (.db, up to <?= htmlspecialchars(gb_format_bytes(gb_upload_limit_bytes())) ?>)</label>
                                    <input type="file" id="restore_backup_upload" name="restore_backup_upload" accept=".db" class="max-w-2xl">
                                    <p class="text-slate-500 text-xs mt-2">If a local file is uploaded, it takes priority over the dropdown selection.</p>
                                </div>
                            </div>
                        </form>
                        <div class="mt-4 border-t border-slate-700/60 pt-4">
                            <h3 class="text-sm font-semibold text-slate-200 mb-2">Automatic Backup Interval</h3>
                            <p class="text-slate-400 text-xs mb-3">
                                Set hours between automatic DB backups in <code class="bg-slate-700/60 text-slate-200 px-1 py-0.5 rounded text-xs">/opt/GuardianBridge/AutoBackUp</code>.
                                Set to <strong>0</strong> to disable auto backup.
                            </p>
                            <form method="POST" id="auto-backup-settings-form" class="flex flex-wrap items-end gap-3">
                                <input type="hidden" name="action" value="update_auto_backup_interval">
                                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                                <div>
                                    <label for="auto_backup_interval_hours" class="block text-xs text-slate-400 mb-1">Hours</label>
                                    <input
                                        type="number"
                                        id="auto_backup_interval_hours"
                                        name="auto_backup_interval_hours"
                                        min="0"
                                        step="1"
                                        value="<?= htmlspecialchars((string)($settings['AUTO_BACKUP_INTERVAL_HOURS'] !== '' ? $settings['AUTO_BACKUP_INTERVAL_HOURS'] : '6')) ?>"
                                        class="max-w-[9rem]"
                                    >
                                </div>
                                <button type="submit" class="btn btn-secondary">Save AutoBackUp Interval</button>
                            </form>
                        </div>
                    </div>
                </div>
                <div class="card p-6 mb-6" id="admin-auth-card">
                    <div class="flex items-center justify-between mb-4">
                        <h2 class="text-2xl font-bold text-slate-100">Admin Authentication</h2>
                        <button type="button" class="btn btn-secondary btn-sm collapse-toggle" data-target="admin-auth-card-body" aria-expanded="true">Collapse</button>
                    </div>
                    <div id="admin-auth-card-body">
                        <p class="text-slate-400 text-sm mb-4 max-w-3xl">
                            Admin login is configured via <code class="bg-slate-700/60 text-slate-200 px-1 py-0.5 rounded text-sm">.env</code>.
                            Set a username and a bcrypt hash for the password, then reload this page.
                        </p>
                        <div class="bg-slate-900/70 border border-slate-700 text-slate-300 p-4 rounded-lg mb-4">
                            <div><code>ADMIN_USERNAME=admin</code></div>
                            <div><code>ADMIN_PASSWORD_HASH=$2y$10$...</code></div>
                        </div>
                        <p class="text-slate-400 text-sm mb-2 max-w-3xl">Generate a bcrypt hash with:</p>
                        <pre class="bg-slate-900/70 border border-slate-700 text-slate-300 p-3 rounded-lg text-sm overflow-x-auto"><code class="language-sh">php -r "echo password_hash('YourStrongPasswordHere', PASSWORD_BCRYPT) . PHP_EOL;"</code></pre>
                    </div>
                </div>
                <div class="card p-6">
                    <h2 class="text-2xl font-bold mb-4 text-slate-100">Manageable Settings</h2>
                    <div class="bg-yellow-500/10 border border-yellow-500/20 text-yellow-300 p-4 rounded-lg mb-6">
                        <strong>Important:</strong> most settings take effect after the dispatcher restarts. NOAA Weather Radio settings (Radio tab) apply within about 10 seconds without a restart; panel refresh settings apply when the page is next loaded. Restart from the terminal:<br>
                        <code class="bg-yellow-400/10 text-yellow-200 px-1 py-0.5 rounded text-sm mt-1 inline-block">sudo systemctl restart guardianbridge.service</code>
                    </div>
                    <form method="POST" id="save-settings-form">
    <input type="hidden" name="action" value="update_settings">
    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
    
    <?php 
        $all_settings = get_env_settings($env_file, $manageable_settings);
    ?>

    <?php
        // Plain labels and sections; the .env names stay as they are (shown small for reference).
        $gb_setting_groups = [
            'Gateway location and radio' => [
                'LATITUDE' => 'Gateway latitude', 'LONGITUDE' => 'Gateway longitude',
                'MESHTASTIC_PORT' => 'Radio port', 'LOG_LEVEL' => 'Log detail',
            ],
            'Email account' => [
                'EMAIL_USER' => 'Gateway email address', 'EMAIL_PASS' => 'Email app password',
                'SMTP_SERVER' => 'Outgoing mail server (SMTP)', 'SMTP_PORT' => 'Outgoing mail port',
                'IMAP_SERVER' => 'Incoming mail server (IMAP)', 'IMAP_PORT' => 'Incoming mail port',
                'TRASH_FOLDER_NAME' => 'Trash folder name', 'MAX_EMAIL_BODY_LEN' => 'Longest email from the mesh (characters)',
                'OUTGOING_EMAIL_QUARANTINE_MAX' => 'Quarantined emails kept',
            ],
            'Weather broadcasts' => [
                'WEATHER_ALERT_INTERVAL_MINS' => 'Repeat an NWS alert every (minutes)',
                'WEATHER_UPDATE_INTERVAL_MINS' => 'Send current weather every (minutes)',
                'WEATHER_DATA_MAX_AGE_MINUTES' => 'Weather data is old after (minutes)',
                'FORECAST_MORNING_SEND_TIME' => 'Morning forecast time', 'FORECAST_AFTERNOON_SEND_TIME' => 'Afternoon forecast time',
            ],
            'Panels and chat groups' => [
                'STALE_NODE_MINUTES' => 'Node shown as stale after (minutes)',
                'POLLING_INTERVAL_MS' => 'Status refresh (milliseconds)', 'CHAT_POLLING_INTERVAL_MS' => 'Chat refresh (milliseconds)',
                'TEMP_GROUP_TTL_DAYS' => 'Close idle temporary groups after (days)',
            ],
        ];
        $setting_descriptions['TEMP_GROUP_TTL_DAYS'] = $setting_descriptions['TEMP_GROUP_TTL_DAYS']
            ?? 'Temporary chat groups close after this many days without a join, leave or group message.';
    ?>
    <div class="space-y-6">
        <?php foreach ($gb_setting_groups as $gb_group => $gb_fields): ?>
        <section class="gb-setting-group">
            <h3 class="text-xl font-bold mb-4 text-slate-100"><?= htmlspecialchars($gb_group) ?></h3>
            <div class="grid md:grid-cols-2 gap-x-8 gap-y-5">
            <?php foreach ($gb_fields as $key => $label):
                $value = $all_settings[$key] ?? ($key === 'TEMP_GROUP_TTL_DAYS' ? '14' : '');
                $description = $setting_descriptions[$key] ?? '';
                $input_type = ($key === 'EMAIL_PASS') ? 'password' : 'text';
                $display_value = $value;
                $placeholder = '';
                if ($key === 'EMAIL_PASS' && !empty($value)) {
                    $display_value = '********';
                    $placeholder = 'Leave unchanged to keep current password';
                }
            ?>
                <div>
                    <label for="setting_<?= htmlspecialchars($key) ?>" class="text-sm font-semibold text-slate-200"><?= htmlspecialchars($label) ?></label>
                    <span class="text-xs text-slate-500 font-mono ml-1"><?= htmlspecialchars($key) ?></span>
                    <?php if ($description !== ''): ?><p class="text-slate-400 text-xs mt-1 mb-2"><?= htmlspecialchars($description) ?></p><?php endif; ?>
                    <input type="<?= $input_type ?>" id="setting_<?= htmlspecialchars($key) ?>" name="settings[<?= htmlspecialchars($key) ?>]" value="<?= htmlspecialchars($display_value) ?>" placeholder="<?= htmlspecialchars($placeholder) ?>" class="w-full">
                </div>
            <?php endforeach; ?>
            </div>
            <?php if ($gb_group === 'Weather broadcasts'): ?>
            <div class="mt-5">
                <label class="flex items-center gap-3 text-sm font-semibold text-slate-200 cursor-pointer">
                    <input type="checkbox" id="setting_SUN_MOON_TIMES" name="settings[SUN_MOON_TIMES]" value="True" <?= (strtolower($all_settings['SUN_MOON_TIMES'] ?? 'True') !== 'false') ? 'checked' : '' ?>>
                    Sunrise, sunset, moonrise and moonset in the forecasts
                    <span class="text-xs text-slate-500 font-mono">SUN_MOON_TIMES</span>
                </label>
                <p class="text-slate-400 text-xs mt-1 pl-7"><?= htmlspecialchars($setting_descriptions['SUN_MOON_TIMES'] ?? '') ?></p>
            </div>
            <?php endif; ?>
        </section>
        <?php endforeach; ?>
    </div>

    <div class="card p-6 mt-8">
        <h3 class="text-xl font-bold mb-4 text-slate-100">SOS Email Notifications</h3>
        <div class="space-y-6">
            <?php
            $sos_types = ['SOS' => 'General (SOS)', 'SOSM' => 'Medical (SOSM)', 'SOSF' => 'Fire (SOSF)', 'SOSP' => 'Police (SOSP)'];
            foreach ($sos_types as $key => $label):
                $enabled_key = $key . '_EMAIL_ENABLED';
                $recipients_key = $key . '_EMAIL_RECIPIENTS';
                $is_checked = (isset($all_settings[$enabled_key]) && $all_settings[$enabled_key] === 'True');
                $recipients_value = $all_settings[$recipients_key] ?? '';
            ?>
            <div class="border-t border-slate-700/50 pt-4 first:border-t-0">
                <label class="flex items-center gap-3 font-semibold text-slate-200 cursor-pointer">
                    <input type="checkbox" name="settings[<?= htmlspecialchars($enabled_key) ?>]" value="True" <?= $is_checked ? 'checked' : '' ?>>
                    <?= htmlspecialchars($label) ?>
                </label>
                <p class="text-slate-400 text-sm mt-2 mb-2 max-w-3xl pl-7">Recipient emails (comma-separated). Leave blank if none.</p>
                <div class="pl-7">
                    <input type="text" name="settings[<?= htmlspecialchars($recipients_key) ?>]" value="<?= htmlspecialchars($recipients_value) ?>" placeholder="e.g., user1@example.com, user2@example.com">
                </div>
            </div>
            <?php endforeach; ?>
        </div>
    </div>

    <div class="card p-6 mt-8" id="stock-settings">
        <h3 class="text-xl font-bold mb-4 text-slate-100">Community Stock</h3>
        <label class="flex items-center gap-3 text-base font-semibold text-slate-200 cursor-pointer">
            <input type="checkbox" id="setting_STOCK_ENABLED" name="settings[STOCK_ENABLED]" value="True" onchange="document.getElementById('stock-settings-details').style.display = this.checked ? '' : 'none'" <?= gb_stock_enabled() ? 'checked' : '' ?>>
            Members can share supplies with the STOCK command
        </label>
        <p class="text-slate-400 text-sm mt-1 mb-4 max-w-3xl pl-7">Offers, requests, reservations and handovers over the mesh; see the Stock tab. Turned off, the feature is gone for members and operators (no STOCK command, no help line, no Stock tab) within a minute of saving; listings and history are kept for when it is turned on again. Restart the dispatcher after changing the times below.</p>
        <div id="stock-settings-details"<?= gb_stock_enabled() ? '' : ' style="display: none;"' ?>><?php /* still submitted when hidden, so saving keeps the values */ ?>
        <div class="grid grid-cols-1 md:grid-cols-2 gap-4 pl-7">
            <?php foreach (['STOCK_RESERVE_HOURS' => ['Reservation held (hours)', 4], 'STOCK_OFFER_HOURS' => ['Offer listed (hours, default)', 24], 'STOCK_NEED_HOURS' => ['Request open (hours, default)', 72], 'STOCK_BORROW_DAYS' => ['Borrowed items due back (days)', 7], 'STOCK_MODE_TIMEOUT_MINUTES' => ['Stock mode ends after idle (minutes)', 10]] as $gb_k => $gb_meta): ?>
            <div>
                <label for="setting_<?= $gb_k ?>" class="text-slate-300"><?= htmlspecialchars($gb_meta[0]) ?></label>
                <input type="number" min="1" max="720" id="setting_<?= $gb_k ?>" name="settings[<?= $gb_k ?>]" value="<?= htmlspecialchars($all_settings[$gb_k] ?? '') ?>" placeholder="<?= $gb_meta[1] ?>" class="max-w-[8rem]">
            </div>
            <?php endforeach; ?>
        </div>
        <div class="pl-7 mt-4">
            <label for="setting_STOCK_RESTRICTED_WORDS" class="text-slate-300">Not allowed (comma-separated)</label>
            <p class="text-slate-400 text-sm mb-2 max-w-3xl">Offers and requests containing these words are refused with "please talk to an operator", e.g. <code>firearm, ammunition, prescription</code>. Blank = no limits.</p>
            <input type="text" id="setting_STOCK_RESTRICTED_WORDS" name="settings[STOCK_RESTRICTED_WORDS]" value="<?= htmlspecialchars($all_settings['STOCK_RESTRICTED_WORDS'] ?? '') ?>" placeholder="e.g. firearm, ammunition" class="max-w-lg">
        </div>
        </div>
    </div>

    <div class="card p-6 mt-8">
        <h3 class="text-xl font-bold mb-4 text-slate-100">Admin Notices</h3>
        <p class="text-slate-400 text-sm mb-4 max-w-3xl">The NOAA Weather Radio receiver (RTL-SDR, station, SAME codes) is set at the bottom of the <a href="#radio" class="text-blue-300 underline" onclick="document.querySelector('.tab-button[data-tab=radio]')?.click(); return false;">Radio tab</a>.</p>
        <div class="space-y-6">
            <div>
                <label for="setting_ADMIN_ALERT_EMAILS" class="text-base font-semibold text-slate-200">Admin Notice Emails</label>
                <p class="text-slate-400 text-sm mt-1 mb-3 max-w-3xl">Gateway health notices (restarts, internet lost/restored, NOAA receiver, errors, daily status) go to ADMIN-tagged subscribers by mesh and email. Add extra email addresses here.</p>
                <input type="text" id="setting_ADMIN_ALERT_EMAILS" name="settings[ADMIN_ALERT_EMAILS]" value="<?= htmlspecialchars($all_settings['ADMIN_ALERT_EMAILS'] ?? '') ?>" placeholder="e.g., ops@example.org">
            </div>
            <div>
                <label for="setting_ADMIN_HEARTBEAT_TIME" class="text-base font-semibold text-slate-200">Daily Status Time</label>
                <p class="text-slate-400 text-sm mt-1 mb-3 max-w-3xl">When admins get the daily "gateway OK" message (HH:MM, 24h). Type off to disable.</p>
                <input type="text" id="setting_ADMIN_HEARTBEAT_TIME" name="settings[ADMIN_HEARTBEAT_TIME]" value="<?= htmlspecialchars(($all_settings['ADMIN_HEARTBEAT_TIME'] ?? '') !== '' ? $all_settings['ADMIN_HEARTBEAT_TIME'] : '08:00') ?>" class="max-w-xs" pattern="^(([01]?\d|2[0-3]):[0-5]\d|off|OFF|Off)$">
            </div>
        </div>
    </div>

    <div class="card p-6 mt-8">
        <h3 class="text-xl font-bold mb-4 text-slate-100">SOS Timers & Escalation</h3>
        <div class="space-y-6">
            <div>
                <label class="flex items-center gap-3 text-base font-semibold text-slate-200 cursor-pointer">
                    <input type="checkbox" id="setting_PUBLIC_CHANNEL_SOS_ENABLED" name="settings[PUBLIC_CHANNEL_SOS_ENABLED]" value="True" <?= (($all_settings['PUBLIC_CHANNEL_SOS_ENABLED'] ?? 'False') === 'True') ? 'checked' : '' ?>>
                    Accept SOS on the public channel
                </label>
                <p class="text-slate-400 text-sm mt-1 mb-3 max-w-3xl pl-7">When on, an SOS (SOS, SOSM, SOSF, SOSP) typed on the public channel is handled exactly like one sent as a direct message to the gateway. When off, it is ignored. Restart the dispatcher after changing.</p>
            </div>
            <div>
                <label for="setting_SOS_ACK_TIMEOUT_MINS" class="text-base font-semibold text-slate-200">No-Acknowledgement Timeout (Minutes)</label>
                <p class="text-slate-400 text-sm mt-1 mb-3 max-w-3xl">Time to wait for a tagged responder to ACK an SOS before broadcasting the alert network-wide.</p>
                <input type="number" id="setting_SOS_ACK_TIMEOUT_MINS" name="settings[SOS_ACK_TIMEOUT_MINS]" value="<?= htmlspecialchars($all_settings['SOS_ACK_TIMEOUT_MINS'] ?? 5) ?>" class="max-w-xs">
            </div>
            <div>
                <label for="setting_SOS_CHECKIN_INTERVAL_MINS" class="text-base font-semibold text-slate-200">Active Check-in Interval (Minutes)</label>
                <p class="text-slate-400 text-sm mt-1 mb-3 max-w-3xl">How often to send an automated "Are you OK?" ping to a user in 
an active SOS.</p>
                <input type="number" id="setting_SOS_CHECKIN_INTERVAL_MINS" name="settings[SOS_CHECKIN_INTERVAL_MINS]" value="<?= htmlspecialchars($all_settings['SOS_CHECKIN_INTERVAL_MINS'] ?? 5) ?>" class="max-w-xs">
            </div>
            <div>
                <label for="setting_SOS_CHECKIN_MAX_ATTEMPTS" class="text-base font-semibold text-slate-200">Max Check-in Attempts</label>
                <p class="text-slate-400 text-sm mt-1 mb-3 max-w-3xl">Number of unanswered check-in pings before escalating an SOS to "UNRESPONSIVE".</p>
                <input type="number" id="setting_SOS_CHECKIN_MAX_ATTEMPTS" name="settings[SOS_CHECKIN_MAX_ATTEMPTS]" value="<?= htmlspecialchars($all_settings['SOS_CHECKIN_MAX_ATTEMPTS'] ?? 3) ?>" class="max-w-xs">
            </div>
        </div>
    </div>
    <div class="card p-6 mt-8">
        <h3 class="text-xl font-bold mb-4 text-slate-100">Rate Limiting</h3>
        <div class="space-y-6">
            <div>
                <label for="setting_COMMAND_BURST_LIMIT" class="text-base font-semibold text-slate-200">Command Burst Limit</label>
                <p class="text-slate-400 text-sm mt-1 mb-3 max-w-3xl">Max commands per sender within the burst window. Set to 0 to disable.</p>
                <input type="number" id="setting_COMMAND_BURST_LIMIT" name="settings[COMMAND_BURST_LIMIT]" value="<?= htmlspecialchars($all_settings['COMMAND_BURST_LIMIT'] ?? 8) ?>" class="max-w-xs">
            </div>
            <div>
                <label for="setting_COMMAND_BURST_WINDOW_SECONDS" class="text-base font-semibold text-slate-200">Command Burst Window (Seconds)</label>
                <p class="text-slate-400 text-sm mt-1 mb-3 max-w-3xl">Rolling window size for command burst limiting.</p>
                <input type="number" id="setting_COMMAND_BURST_WINDOW_SECONDS" name="settings[COMMAND_BURST_WINDOW_SECONDS]" value="<?= htmlspecialchars($all_settings['COMMAND_BURST_WINDOW_SECONDS'] ?? 30) ?>" class="max-w-xs">
            </div>
            <div>
                <label for="setting_COMMAND_COOLDOWN_SECONDS" class="text-base font-semibold text-slate-200">Command Cooldown (Seconds)</label>
                <p class="text-slate-400 text-sm mt-1 mb-3 max-w-3xl">Minimum delay between accepted commands from the same sender. Set to 0 to disable.</p>
                <input type="number" step="0.1" min="0" id="setting_COMMAND_COOLDOWN_SECONDS" name="settings[COMMAND_COOLDOWN_SECONDS]" value="<?= htmlspecialchars($all_settings['COMMAND_COOLDOWN_SECONDS'] ?? 1.0) ?>" class="max-w-xs">
            </div>
            <div>
                <label for="setting_MIN_SEND_INTERVAL_SECONDS" class="text-base font-semibold text-slate-200">Min Send Interval (Seconds)</label>
                <p class="text-slate-400 text-sm mt-1 mb-3 max-w-3xl">Minimum spacing between outbound mesh sends. Lower values improve responsiveness but can increase radio congestion.</p>
                <input type="number" step="0.1" min="0.1" id="setting_MIN_SEND_INTERVAL_SECONDS" name="settings[MIN_SEND_INTERVAL_SECONDS]" value="<?= htmlspecialchars($all_settings['MIN_SEND_INTERVAL_SECONDS'] ?? 0.6) ?>" class="max-w-xs">
            </div>
            <div>
                <label for="setting_EMAIL_RATE_LIMIT_MAX" class="text-base font-semibold text-slate-200">Email Rate Limit (Max)</label>
                <p class="text-slate-400 text-sm mt-1 mb-3 max-w-3xl">Max inbound emails per sender within the email window. Set to 0 to disable.</p>
                <input type="number" id="setting_EMAIL_RATE_LIMIT_MAX" name="settings[EMAIL_RATE_LIMIT_MAX]" value="<?= htmlspecialchars($all_settings['EMAIL_RATE_LIMIT_MAX'] ?? 6) ?>" class="max-w-xs">
            </div>
            <div>
                <label for="setting_EMAIL_RATE_LIMIT_WINDOW_SECONDS" class="text-base font-semibold text-slate-200">Email Rate Limit Window (Seconds)</label>
                <p class="text-slate-400 text-sm mt-1 mb-3 max-w-3xl">Rolling window size for inbound email rate limiting.</p>
                <input type="number" id="setting_EMAIL_RATE_LIMIT_WINDOW_SECONDS" name="settings[EMAIL_RATE_LIMIT_WINDOW_SECONDS]" value="<?= htmlspecialchars($all_settings['EMAIL_RATE_LIMIT_WINDOW_SECONDS'] ?? 300) ?>" class="max-w-xs">
            </div>
        </div>
    </div>
    <div class="card p-6 mt-8">
        <h3 class="text-xl font-bold mb-4 text-slate-100">Audit Retention</h3>
        <div class="space-y-6">
            <div>
                <label for="setting_AUDIT_RETENTION_DAYS" class="text-base font-semibold text-slate-200">Audit Retention Days</label>
                <p class="text-slate-400 text-sm mt-1 mb-3 max-w-3xl">Delete audit rows older than this many days. Set to 0 to disable age-based pruning.</p>
                <input type="number" id="setting_AUDIT_RETENTION_DAYS" name="settings[AUDIT_RETENTION_DAYS]" value="<?= htmlspecialchars($all_settings['AUDIT_RETENTION_DAYS'] ?? 90) ?>" class="max-w-xs" min="0">
            </div>
            <div>
                <label for="setting_AUDIT_MAX_ROWS" class="text-base font-semibold text-slate-200">Audit Max Rows</label>
                <p class="text-slate-400 text-sm mt-1 mb-3 max-w-3xl">Maximum audit rows to keep. Oldest rows are pruned when this cap is exceeded. Set to 0 to disable count-based pruning.</p>
                <input type="number" id="setting_AUDIT_MAX_ROWS" name="settings[AUDIT_MAX_ROWS]" value="<?= htmlspecialchars($all_settings['AUDIT_MAX_ROWS'] ?? 50000) ?>" class="max-w-xs" min="0">
            </div>
        </div>
    </div>
    <div class="gb-savebar" id="settings-savebar">
        <span id="settings-dirty-note" class="text-sm text-slate-400">No unsaved changes.</span>
        <button type="submit" class="btn btn-primary">Save Settings</button>
    </div>
</form>
    <div class="card p-6 mt-8">
    <h2 class="text-2xl font-bold mb-4 text-slate-100">SOS Email Instructions</h2>
    <p class="text-slate-400 text-sm mb-4">
        This content will be appended to the bottom of every SOS notification email. Use it for standard procedures, contact lists, or important reminders for email recipients.
    </p>
    <form method="POST">
        <input type="hidden" name="action" value="update_sos_instructions">
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
        
        <div>
            <label for="sos_instructions_content" class="block text-sm font-medium text-slate-400 mb-2">Instructions Content</label>
            <textarea id="sos_instructions_content" name="sos_instructions_content" rows="10" class="font-mono text-sm" placeholder="Enter your canned SOS handling instructions here..."><?= htmlspecialchars($sos_instructions_content) ?></textarea>
        </div>
        
        <div class="mt-6">
            <button type="submit" class="btn btn-primary">Save Instructions</button>
        </div>
    </form>
</div>
                </div>
            </div>
