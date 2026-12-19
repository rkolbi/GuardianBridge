<?php if (!defined('GB_MAP')) { http_response_code(404); exit; } // part of map.php: not served on its own ?>
            <div id="actions-content" class="tab-content" style="display: none;">
                <div class="grid grid-cols-1 md:grid-cols-2 gap-6">
                    <div class="card p-6 md:col-span-2">
                        <h2 class="text-2xl font-bold mb-4 text-slate-100">Manual Actions</h2>
                        <div class="flex flex-col sm:flex-row gap-4">
                            <form method="POST"><input type="hidden" name="action" value="run_weather_fetcher"><input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>"><button type="submit" class="btn btn-secondary w-full sm:w-auto">Fetch 
Weather Now</button></form>
                            <form method="POST"><input type="hidden" name="action" value="run_email_processor"><input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>"><button type="submit" class="btn btn-secondary w-full sm:w-auto">Process Emails Now</button></form>
                            <form method="POST" id="clear-chat-history-form" data-gb-n="<?= isset($gb_cnt['chat']) && $gb_cnt['chat'] !== null ? intval($gb_cnt['chat']) : '' ?>">
                                <input type="hidden" name="action" value="clear_chat_history">
                                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                                <button type="submit" class="btn btn-red w-full sm:w-auto">Clear Message History</button>
                            </form>
                        </div>
                    </div>
                    <div class="card p-6 md:col-span-2" id="queues-card">
                        <h2 class="text-2xl font-bold mb-1 text-slate-100">Queues</h2>
                        <p class="text-slate-400 text-sm mb-4">Each queue opens by itself when something is waiting.</p>
                    <div data-gb-live="email-queue" style="display: contents">
                    <div class="gb-queue-wrap">
                        <details class="gb-queue"<?= intval($outgoing_email_count) > 0 ? ' open' : '' ?>><summary><span>Emails waiting to be sent</span><span class="gb-count<?= intval($outgoing_email_count) > 0 ? ' gb-count-on' : '' ?>"><?= intval($outgoing_email_count) ?></span></summary><div class="gb-queue-body">                        <?php if (!empty($outgoing_emails)): ?>
                            <?php if (count($outgoing_emails) >= $queue_preview_limit): ?>
                                <p class="text-slate-500 text-xs mb-2">Showing latest <?= count($outgoing_emails) ?> entries for fast page load.</p>
                            <?php endif; ?>
                            <div class="space-y-2 max-h-60 overflow-y-auto border border-slate-700 rounded-md p-3">
                                <?php foreach($outgoing_emails as $email): ?>
                                    <div class="bg-black/20 p-3 rounded text-sm">
                                        <span class="font-medium text-slate-300">To:</span> <span class="text-slate-400"><?= htmlspecialchars($email['recipient']) 
?></span><br>
                                        <span class="font-medium text-slate-300">Subject:</span> <span class="text-slate-400"><?= htmlspecialchars($email['subject']) 
?></span>
                                    </div>
                                <?php endforeach; ?>
                            </div>
                            <form method="POST" class="mt-4" id="clear-email-queue-form" data-gb-n="<?= isset($gb_cnt['email_queue']) && $gb_cnt['email_queue'] !== null ? intval($gb_cnt['email_queue']) : '' ?>">
                                <input type="hidden" name="action" value="clear_email_queue">
                                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                                <button type="submit" class="btn btn-red">Clear Queue</button>
                            </form>
                        <?php else: ?>
                            <p class="text-slate-500">The outgoing email queue is empty.</p>
                        <?php endif; ?>
                        </div></details>
                    </div>
                    </div>
                    <div data-gb-live="email-quarantine" style="display: contents">
                    <div class="gb-queue-wrap">
                        <details class="gb-queue"<?= intval($outgoing_quarantine_count) > 0 ? ' open' : '' ?>><summary><span>Emails that could not be sent (quarantine)</span><span class="gb-count<?= intval($outgoing_quarantine_count) > 0 ? ' gb-count-on' : '' ?>"><?= intval($outgoing_quarantine_count) ?></span></summary><div class="gb-queue-body">
                        <?php if (!empty($outgoing_quarantine)): ?>
                            <?php if (count($outgoing_quarantine) >= $queue_preview_limit): ?>
                                <p class="text-slate-500 text-xs mb-2">Showing latest <?= count($outgoing_quarantine) ?> entries for fast page load.</p>
                            <?php endif; ?>
                            <div class="space-y-2 max-h-60 overflow-y-auto border border-slate-700 rounded-md p-3">
                                <?php foreach($outgoing_quarantine as $email): ?>
                                    <div class="bg-black/20 p-3 rounded text-sm">
                                        <span class="font-medium text-slate-300">Reason:</span> <span class="text-slate-400"><?= htmlspecialchars($email['reason'] ?? 'unknown') ?></span><br>
                                        <span class="font-medium text-slate-300">Queued:</span> <span class="text-slate-400"><?= htmlspecialchars(date("Y-m-d H:i:s", $email['created_at'] ?? time())) ?></span><br>
                                        <span class="font-medium text-slate-300">To:</span> <span class="text-slate-400"><?= htmlspecialchars($email['recipient'] ?? '') ?></span><br>
                                        <span class="font-medium text-slate-300">Subject:</span> <span class="text-slate-400"><?= htmlspecialchars($email['subject'] ?? '') ?></span>
                                    </div>
                                <?php endforeach; ?>
                            </div>
                            <form method="POST" class="mt-4" id="clear-email-quarantine-form" data-gb-n="<?= isset($gb_cnt['email_quarantine']) && $gb_cnt['email_quarantine'] !== null ? intval($gb_cnt['email_quarantine']) : '' ?>">
                                <input type="hidden" name="action" value="clear_email_quarantine">
                                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                                <button type="submit" class="btn btn-red">Clear Quarantine</button>
                            </form>
                            <form method="POST" class="mt-2" id="export-email-quarantine-form">
                                <input type="hidden" name="action" value="export_email_quarantine">
                                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                                <button type="submit" class="btn btn-secondary">Export Quarantine JSON</button>
                            </form>
                            <p class="text-slate-500 text-xs mt-2">Export includes recipient addresses and message metadata.</p>
                        <?php else: ?>
                            <p class="text-slate-500">The quarantine is empty.</p>
                        <?php endif; ?>
                        </div></details>
                    </div>
                    </div>
                    <div data-gb-live="failed-dms" style="display: contents">
                    <div class="gb-queue-wrap">
                        <details class="gb-queue"<?= intval($failed_dm_count) > 0 ? ' open' : '' ?>><summary><span>Direct messages waiting to retry</span><span class="gb-count<?= intval($failed_dm_count) > 0 ? ' gb-count-on' : '' ?>"><?= intval($failed_dm_count) ?></span></summary><div class="gb-queue-body">
                        <?php if (!empty($failed_dms)): ?>
                            <?php if (count($failed_dms) >= $queue_preview_limit): ?>
                                <p class="text-slate-500 text-xs mb-2">Showing latest <?= count($failed_dms) ?> entries for fast page load.</p>
                            <?php endif; ?>
                            <div class="space-y-2 max-h-60 overflow-y-auto border border-slate-700 rounded-md p-3">
                                <?php foreach($failed_dms as $dm): ?>
                                    <?php
                                        $dm_destination = (string)($dm['destination_id'] ?? '');
                                        $dm_text = (string)($dm['text'] ?? '');
                                        $dm_timestamp_raw = trim((string)($dm['timestamp'] ?? ''));
                                        $dm_timestamp_unix = ($dm_timestamp_raw !== '') ? strtotime($dm_timestamp_raw) : false;
                                        if ($dm_timestamp_unix === false) {
                                            $dm_timestamp_display = ($dm_timestamp_raw !== '') ? $dm_timestamp_raw : 'Unknown';
                                        } else {
                                            $dm_timestamp_display = date('Y-m-d H:i:s', $dm_timestamp_unix);
                                        }
                                    ?>
                                    <div class="bg-black/20 p-3 rounded text-sm">
                                        <span class="font-medium text-slate-300">To:</span> <span class="text-slate-400 font-mono"><?= htmlspecialchars($dm_destination) ?></span><br>
                                        <span class="font-medium text-slate-300">Queued:</span> <span class="text-slate-400"><?= htmlspecialchars($dm_timestamp_display) ?></span><br>
                                        <span class="font-medium text-slate-300">Text:</span> <span class="text-slate-400"><?= htmlspecialchars($dm_text) ?></span>
            </div>
                                <?php endforeach; ?>
                            </div>
                        <?php else: ?>
                            <p class="text-slate-500">The direct message queue is empty.</p>
                        <?php endif; ?>
                        </div></details>
                    </div>
                    </div>
                    <div data-gb-live="dead-letters" style="display: contents">
                    <div class="gb-queue-wrap">
                        <details class="gb-queue"<?= intval($command_dead_letter_count) > 0 ? ' open' : '' ?>><summary><span>Failed commands (dead letters)</span><span class="gb-count<?= intval($command_dead_letter_count) > 0 ? ' gb-count-on' : '' ?>"><?= intval($command_dead_letter_count) ?></span></summary><div class="gb-queue-body">
                        <?php if (!empty($command_dead_letters)): ?>
                            <?php if (count($command_dead_letters) >= $dead_letter_preview_limit): ?>
                                <p class="text-slate-500 text-xs mb-2">Showing latest <?= count($command_dead_letters) ?> entries for fast page load.</p>
                            <?php endif; ?>
                            <div class="space-y-2 max-h-72 overflow-y-auto border border-slate-700 rounded-md p-3">
                                <?php foreach($command_dead_letters as $row): ?>
                                    <?php
                                        $details = is_array($row['details'] ?? null) ? $row['details'] : [];
                                        $detail_parts = [];
                                        foreach ($details as $k => $v) {
                                            if (!is_scalar($v) || $v === '') { continue; }
                                            $detail_parts[] = $k . '=' . $v;
                                            if (count($detail_parts) >= 4) { break; }
                                        }
                                    ?>
                                    <div class="bg-black/20 p-3 rounded text-xs">
                                        <div class="text-slate-300">
                                            <span class="font-mono text-slate-400"><?= htmlspecialchars(date('Y-m-d H:i:s', intval($row['created_at'] ?? 0))) ?></span>
                                            <span class="mx-2 text-slate-500">|</span>
                                            <span class="font-semibold"><?= htmlspecialchars($row['reason'] ?? 'unknown') ?></span>
                                        </div>
                                        <div class="text-slate-400 mt-1">
                                            Source: <span class="font-mono"><?= htmlspecialchars($row['source_file'] ?? '') ?></span>
                                            <span class="mx-1 text-slate-500">|</span>
                                            ID: <span class="font-mono"><?= htmlspecialchars($row['command_id'] ?? '') ?></span>
                                        </div>
                                        <?php if (!empty($detail_parts)): ?>
                                            <div class="text-slate-500 mt-1"><?= htmlspecialchars(implode(' | ', $detail_parts)) ?></div>
                                        <?php endif; ?>
                                        <div class="flex gap-2 mt-2">
                                            <form method="POST">
                                                <input type="hidden" name="action" value="requeue_dead_letter_command">
                                                <input type="hidden" name="dead_letter_id" value="<?= intval($row['id'] ?? 0) ?>">
                                                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                                                <button type="submit" class="btn btn-secondary btn-sm">Requeue</button>
                                            </form>
                                            <form method="POST">
                                                <input type="hidden" name="action" value="delete_dead_letter_command">
                                                <input type="hidden" name="dead_letter_id" value="<?= intval($row['id'] ?? 0) ?>">
                                                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                                                <button type="submit" class="btn btn-red btn-sm">Delete</button>
                                            </form>
                                        </div>
                                    </div>
                                <?php endforeach; ?>
                            </div>
                            <form method="POST" class="mt-4" id="clear-dead-letter-queue-form" data-gb-n="<?= isset($gb_cnt['dead_letters']) && $gb_cnt['dead_letters'] !== null ? intval($gb_cnt['dead_letters']) : '' ?>">
                                <input type="hidden" name="action" value="clear_dead_letter_commands">
                                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                                <button type="submit" class="btn btn-red">Clear Dead-Letter Table</button>
                            </form>
                            <p class="text-slate-500 text-xs mt-2">Requeue creates a new queued command with a fresh command ID so duplicate suppression does not block retries.</p>
                        <?php else: ?>
                            <p class="text-slate-500">No dead-letter command rows.</p>
                        <?php endif; ?>
                        </div></details>
                    </div>
                    </div>
                    </div>
                    <div class="card p-6 md:col-span-2">
                        <h2 class="text-2xl font-bold mb-4 text-slate-100">Blocked Email Senders</h2>
                        <div id="blocklist-container" class="space-y-2 mb-4 max-h-60 overflow-y-auto border border-slate-700 rounded-md p-3">
                            <p class="text-slate-500">Loading blocklist...</p>
                        </div>
                        <form id="add-to-blocklist-form" class="flex flex-wrap items-center gap-4">
                            <input type="email" id="new-blocked-email" placeholder="email-to-block@example.com" required class="flex-grow min-w-[220px]">
                            <button type="submit" class="btn btn-primary whitespace-nowrap">Add to Blocklist</button>
                        </form>
                    </div>
                    <div data-gb-live="audit" style="display: contents">
                    <div class="card p-6 md:col-span-2">
                        <h2 class="text-2xl font-bold mb-4 text-slate-100">Recent Audit Activity (<?= count($recent_audit_entries) ?>)</h2>
                        <?php if (count($recent_audit_entries) >= $audit_preview_limit): ?>
                            <p class="text-slate-500 text-xs mb-2">Showing latest <?= count($recent_audit_entries) ?> entries for fast page load.</p>
                        <?php endif; ?>
                        <p class="text-slate-400 text-sm mb-3">Download the panel audit log (every admin and operator action).</p>
                        <form method="POST" class="flex flex-wrap items-end gap-3 mb-4" id="audit-export-form">
                            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                            <label class="text-xs text-slate-400">
                                Panel
                                <select name="audit_panel" class="mt-1 block min-w-[140px] py-2 px-3">
                                    <option value="">All</option>
                                    <option value="map">MAP only</option>
                                    <option value="mop">MOP only</option>
                                </select>
                            </label>
                            <label class="text-xs text-slate-400">
                                Max rows
                                <input type="number" name="audit_limit" value="2000" min="1" max="10000" class="mt-1 block w-28 py-2 px-3">
                            </label>
                            <button type="submit" name="action" value="export_audit_log_csv" class="btn btn-secondary">Export CSV</button>
                            <button type="submit" name="action" value="export_audit_log_json" class="btn btn-secondary">Export JSON</button>
                        </form>
                        <?php if (!empty($recent_audit_entries)): ?>
                            <div class="space-y-2 max-h-72 overflow-y-auto border border-slate-700 rounded-md p-3">
                                <?php foreach ($recent_audit_entries as $entry): ?>
                                    <?php
                                    $detail_parts = [];
                                    if (is_array($entry['details'] ?? null)) {
                                        foreach (($entry['details'] ?? []) as $k => $v) {
                                            if (!is_scalar($v) || $v === '') { continue; }
                                            $detail_parts[] = $k . '=' . $v;
                                            if (count($detail_parts) >= 4) { break; }
                                        }
                                    }
                                    ?>
                                    <div class="bg-black/20 p-3 rounded text-xs">
                                        <div class="text-slate-300">
                                            <span class="font-mono text-slate-400"><?= htmlspecialchars(date('Y-m-d H:i:s', intval($entry['created_at'] ?? 0))) ?></span>
                                            <span class="mx-2 text-slate-500">|</span>
                                            <span class="font-semibold"><?= htmlspecialchars($entry['actor'] ?? 'unknown') ?></span>
                                            <span class="mx-1 text-slate-500">[<?= htmlspecialchars($entry['panel'] ?? '-') ?>]</span>
                                            <span><?= htmlspecialchars($entry['action'] ?? '-') ?></span>
                                            <?php if (!empty($entry['target'])): ?>
                                                <span class="mx-1 text-slate-500">-&gt;</span><span class="font-mono"><?= htmlspecialchars($entry['target']) ?></span>
                                            <?php endif; ?>
                                        </div>
                                        <?php if (!empty($detail_parts)): ?>
                                            <div class="text-slate-500 mt-1"><?= htmlspecialchars(implode(' | ', $detail_parts)) ?></div>
                                        <?php endif; ?>
                                    </div>
                                <?php endforeach; ?>
                            </div>
                        <?php else: ?>
                            <p class="text-slate-500">No audit events recorded yet.</p>
                        <?php endif; ?>
                    </div>
                    </div>
                </div>
            </div>

