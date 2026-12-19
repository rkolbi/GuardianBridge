<?php if (!defined('GB_MOP')) { http_response_code(404); exit; } // part of mop.php: not served on its own ?>
    <div id="modal-actions" class="modal-overlay" data-admin-panel>
        <div class="modal-card">
            <div class="modal-header">
                <h2>Actions</h2>
                <button type="button" class="modal-close" data-close>&times;</button>
            </div>
            <div class="modal-body">
                <?php if (!empty($message)): ?>
                    <div class="alert success"><?= htmlspecialchars($message) ?></div>
                <?php endif; ?>
                <?php if (!empty($error)): ?>
                    <div class="alert error"><?= htmlspecialchars($error) ?></div>
                <?php endif; ?>

                <div class="card">
                    <div class="card-title">Manual Actions</div>
                    <div class="row">
                        <form method="POST">
                            <input type="hidden" name="action" value="run_weather_fetcher">
                            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                            <button type="submit" class="btn btn-secondary">Fetch Weather Now</button>
                        </form>
                        <form method="POST">
                            <input type="hidden" name="action" value="run_email_processor">
                            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                            <button type="submit" class="btn btn-secondary">Process Emails Now</button>
                        </form>
                    </div>
                </div>

                <div data-gb-live="email-queue" style="display: contents">
                <details class="card gb-qcard"<?= intval($outgoing_email_count) > 0 ? ' open' : '' ?>>
                    <summary class="card-title"><span>Emails waiting to be sent</span><span class="gb-count<?= intval($outgoing_email_count) > 0 ? ' gb-count-on' : '' ?>"><?= intval($outgoing_email_count) ?></span></summary>
                    <?php if (!empty($outgoing_emails)): ?>
                        <?php if (count($outgoing_emails) >= $queue_preview_limit): ?>
                            <div class="status-muted">Showing latest <?= count($outgoing_emails) ?> entries for fast page load.</div>
                        <?php endif; ?>
                        <div class="scroll-list">
                            <?php foreach ($outgoing_emails as $email): ?>
                                <div class="list-item">
                                    <div><strong>To:</strong> <?= htmlspecialchars($email['recipient'] ?? '') ?></div>
                                    <div><strong>Subject:</strong> <?= htmlspecialchars($email['subject'] ?? '') ?></div>
                                </div>
                            <?php endforeach; ?>
                        </div>
                        <form method="POST" class="mt-2" id="clear-email-queue-form" data-gb-n="<?= isset($gb_cnt['email_queue']) && $gb_cnt['email_queue'] !== null ? intval($gb_cnt['email_queue']) : '' ?>">
                            <input type="hidden" name="action" value="clear_email_queue">
                            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                            <button type="submit" class="btn btn-red">Clear Queue</button>
                        </form>
                    <?php else: ?>
                        <div class="status-muted">The outgoing email queue is empty.</div>
                    <?php endif; ?>
                </details>
                </div>

                <div data-gb-live="email-quarantine" style="display: contents">
                <details class="card gb-qcard"<?= intval($outgoing_quarantine_count) > 0 ? ' open' : '' ?>>
                    <summary class="card-title"><span>Emails that could not be sent</span><span class="gb-count<?= intval($outgoing_quarantine_count) > 0 ? ' gb-count-on' : '' ?>"><?= intval($outgoing_quarantine_count) ?></span></summary>
                    <?php if (!empty($outgoing_quarantine)): ?>
                        <?php if (count($outgoing_quarantine) >= $queue_preview_limit): ?>
                            <div class="status-muted">Showing latest <?= count($outgoing_quarantine) ?> entries for fast page load.</div>
                        <?php endif; ?>
                        <div class="scroll-list">
                            <?php foreach ($outgoing_quarantine as $email): ?>
                                <div class="list-item">
                                    <div><strong>Reason:</strong> <?= htmlspecialchars($email['reason'] ?? 'unknown') ?></div>
                                    <div><strong>Queued:</strong> <?= htmlspecialchars(date('Y-m-d H:i:s', $email['created_at'] ?? time())) ?></div>
                                    <div><strong>To:</strong> <?= htmlspecialchars($email['recipient'] ?? '') ?></div>
                                    <div><strong>Subject:</strong> <?= htmlspecialchars($email['subject'] ?? '') ?></div>
                                </div>
                            <?php endforeach; ?>
                        </div>
                        <div class="row mt-2">
                            <form method="POST" id="clear-email-quarantine-form" data-gb-n="<?= isset($gb_cnt['email_quarantine']) && $gb_cnt['email_quarantine'] !== null ? intval($gb_cnt['email_quarantine']) : '' ?>">
                                <input type="hidden" name="action" value="clear_email_quarantine">
                                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                                <button type="submit" class="btn btn-red">Clear Quarantine</button>
                            </form>
                            <form method="POST" id="export-email-quarantine-form">
                                <input type="hidden" name="action" value="export_email_quarantine">
                                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                                <button type="submit" class="btn btn-secondary">Export Quarantine JSON</button>
                            </form>
                        </div>
                        <div class="status-muted">Export includes recipient addresses and message metadata.</div>
                    <?php else: ?>
                        <div class="status-muted">The quarantine is empty.</div>
                    <?php endif; ?>
                </details>
                </div>

                <div data-gb-live="failed-dms" style="display: contents">
                <details class="card gb-qcard"<?= intval($failed_dm_count) > 0 ? ' open' : '' ?>>
                    <summary class="card-title"><span>Direct messages waiting to retry</span><span class="gb-count<?= intval($failed_dm_count) > 0 ? ' gb-count-on' : '' ?>"><?= intval($failed_dm_count) ?></span></summary>
                    <?php if (!empty($failed_dms)): ?>
                        <?php if (count($failed_dms) >= $queue_preview_limit): ?>
                            <div class="status-muted">Showing latest <?= count($failed_dms) ?> entries for fast page load.</div>
                        <?php endif; ?>
                        <div class="scroll-list">
                            <?php foreach ($failed_dms as $dm): ?>
                                <div class="list-item">
                                    <div><strong>To:</strong> <?= htmlspecialchars($dm['destination_id'] ?? '') ?></div>
                                    <div><strong>Queued:</strong> <?= htmlspecialchars($dm['timestamp'] ?? '') ?></div>
                                    <div><strong>Text:</strong> <?= htmlspecialchars($dm['text'] ?? '') ?></div>
                                </div>
                            <?php endforeach; ?>
                        </div>
                    <?php else: ?>
                        <div class="status-muted">The direct message queue is empty.</div>
                    <?php endif; ?>
                </details>
                </div>

                <div data-gb-live="dead-letters" style="display: contents">
                <details class="card gb-qcard"<?= intval($command_dead_letter_count) > 0 ? ' open' : '' ?>>
                    <summary class="card-title"><span>Failed commands (dead letters)</span><span class="gb-count<?= intval($command_dead_letter_count) > 0 ? ' gb-count-on' : '' ?>"><?= intval($command_dead_letter_count) ?></span></summary>
                    <?php if (!empty($command_dead_letters)): ?>
                        <?php if (count($command_dead_letters) >= $dead_letter_preview_limit): ?>
                            <div class="status-muted">Showing latest <?= count($command_dead_letters) ?> entries for fast page load.</div>
                        <?php endif; ?>
                        <div class="scroll-list">
                            <?php foreach ($command_dead_letters as $row): ?>
                                <?php
                                $details = is_array($row['details'] ?? null) ? $row['details'] : [];
                                $detail_parts = [];
                                foreach ($details as $k => $v) {
                                    if (!is_scalar($v) || $v === '') { continue; }
                                    $detail_parts[] = $k . '=' . $v;
                                    if (count($detail_parts) >= 4) { break; }
                                }
                                ?>
                                <div class="list-item">
                                    <div><strong><?= htmlspecialchars(date('Y-m-d H:i:s', intval($row['created_at'] ?? 0))) ?></strong></div>
                                    <div><strong>Reason:</strong> <?= htmlspecialchars($row['reason'] ?? 'unknown') ?></div>
                                    <div><strong>Source:</strong> <span class="font-mono"><?= htmlspecialchars($row['source_file'] ?? '') ?></span></div>
                                    <div><strong>ID:</strong> <span class="font-mono"><?= htmlspecialchars($row['command_id'] ?? '') ?></span></div>
                                    <?php if (!empty($detail_parts)): ?>
                                        <div class="status-muted"><?= htmlspecialchars(implode(' | ', $detail_parts)) ?></div>
                                    <?php endif; ?>
                                    <?php if ($audit_can_view_all): ?>
                                        <div class="row mt-2">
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
                                    <?php endif; ?>
                                </div>
                            <?php endforeach; ?>
                        </div>
                        <?php if ($audit_can_view_all): ?>
                            <form method="POST" class="mt-2" id="clear-dead-letter-queue-form" data-gb-n="<?= isset($gb_cnt['dead_letters']) && $gb_cnt['dead_letters'] !== null ? intval($gb_cnt['dead_letters']) : '' ?>">
                                <input type="hidden" name="action" value="clear_dead_letter_commands">
                                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                                <button type="submit" class="btn btn-red">Clear Dead-Letter Table</button>
                            </form>
                        <?php else: ?>
                            <div class="status-muted">Admin role required for dead-letter requeue/delete actions.</div>
                        <?php endif; ?>
                        <div class="status-muted">Requeue creates a new queued command with a fresh command ID so duplicate suppression does not block retries.</div>
                    <?php else: ?>
                        <div class="status-muted">No dead-letter command rows.</div>
                    <?php endif; ?>
                </details>
                </div>

                <div class="card">
                    <div class="card-title">Blocked Email Senders</div>
                    <div id="blocklist-container" class="scroll-list">
                        <div class="status-muted">Loading blocklist...</div>
                    </div>
                    <form id="add-to-blocklist-form" class="row mt-2">
                        <input type="email" id="new-blocked-email" placeholder="email-to-block@example.com" required>
                        <button type="submit" class="btn btn-primary">Add to Blocklist</button>
                    </form>
                </div>

                <div data-gb-live="audit" style="display: contents">
                <div class="card">
                    <div class="card-title">Recent Audit Activity (<?= count($recent_audit_entries) ?>)</div>
                    <div class="status-muted">Scope: <?= htmlspecialchars($audit_scope_label) ?>. Showing latest <?= count($recent_audit_entries) ?> entries for fast page load.</div>
                    <div class="row mt-2">
                        <form method="POST" class="row">
                            <input type="hidden" name="action" value="export_audit_log_json">
                            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                            <?php if ($audit_can_view_all): ?>
                                <select name="audit_panel">
                                    <option value="">All panels</option>
                                    <option value="mop">MOP only</option>
                                    <option value="map">MAP only</option>
                                </select>
                            <?php else: ?>
                                <input type="hidden" name="audit_panel" value="mop">
                            <?php endif; ?>
                            <input type="number" name="audit_limit" value="2000" min="1" max="10000" style="max-width: 6rem;">
                            <button type="submit" class="btn btn-secondary">Export JSON</button>
                        </form>
                        <form method="POST" class="row">
                            <input type="hidden" name="action" value="export_audit_log_csv">
                            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                            <input type="hidden" name="audit_panel" value="<?= $audit_can_view_all ? '' : 'mop' ?>">
                            <input type="hidden" name="audit_limit" value="2000">
                            <button type="submit" class="btn btn-secondary">Export CSV</button>
                        </form>
                    </div>
                    <?php if (!empty($recent_audit_entries)): ?>
                        <div class="scroll-list">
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
                                <div class="list-item">
                                    <div><strong><?= htmlspecialchars(date('Y-m-d H:i:s', intval($entry['created_at'] ?? 0))) ?></strong></div>
                                    <div><?= htmlspecialchars($entry['actor'] ?? 'unknown') ?> [<?= htmlspecialchars($entry['panel'] ?? '-') ?>] <?= htmlspecialchars($entry['action'] ?? '-') ?><?php if (!empty($entry['target'])): ?> -> <?= htmlspecialchars($entry['target']) ?><?php endif; ?></div>
                                    <?php if (!empty($detail_parts)): ?>
                                        <div class="status-muted"><?= htmlspecialchars(implode(' | ', $detail_parts)) ?></div>
                                    <?php endif; ?>
                                </div>
                            <?php endforeach; ?>
                        </div>
                    <?php else: ?>
                        <div class="status-muted">No audit events recorded yet.</div>
                    <?php endif; ?>
                </div>
                </div>

                <div class="card">
                    <div class="row-between">
                        <div class="card-title">SOS Incident Command</div>
                        <div class="row">
                            <form method="POST" id="admin-clear-sos-form">
                                <input type="hidden" name="action" value="admin_clear_sos">
                                <input type="hidden" name="incident_id" value="">
                                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                                <input type="hidden" name="node_id" value="">
                                <button type="submit" class="btn btn-secondary" disabled title="No active SOS detected.">Admin Clear Active SOS</button>
                            </form>
                            <a href="/map-items/api_download_sos_log.php" class="btn btn-secondary" download>SOS Log Download</a>
                        </div>
                    </div>
                    <div class="status-muted">Live list of nodes actively sending or responding to SOS events.</div>
                    <div class="table-wrap">
                        <table class="admin-table">
                            <thead>
                                <tr>
                                    <th>Node ID / Name</th>
                                    <th>Last Contact</th>
                                    <th>SNR</th>
                                    <th>Hops</th>
                                    <th>Role</th>
                                    <th>Position</th>
                                    <th>Actions</th>
                                </tr>
                            </thead>
                            <tbody id="admin-sos-node-list-body">
                                <tr><td colspan="7" class="status-muted">Loading live SOS data...</td></tr>
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>
        </div>
    </div>

