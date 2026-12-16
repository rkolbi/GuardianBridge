<?php if (!defined('GB_MAP')) { http_response_code(404); exit; } // part of map.php: not served on its own ?>
            <div id="sos-content" class="tab-content" style="display: none;">
                <div class="card p-6 mb-6 border border-red-500/30" id="sos-incident-card">
                    <div class="flex justify-between items-center mb-4">
                        <h2 class="text-2xl font-bold text-red-400">SOS Incident Command</h2>
                         <div class="flex items-center gap-4">
                            <form method="POST" id="admin-clear-sos-form" class="inline-block">
                                <input type="hidden" name="action" value="admin_clear_sos">
                                <input type="hidden" name="incident_id" value="">
                                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                                <input type="hidden" name="node_id" value="">
                                <button type="submit" class="btn btn-secondary" disabled title="No active SOS detected.">Admin Clear Active SOS</button>
                            </form>
                            <a href="/map-items/api_download_sos_log.php" class="btn btn-secondary" download>SOS Log Download</a>
                        </div>
                    </div>
                    <p class="text-slate-400 mb-4 text-sm">Live list of radios sending or responding to an SOS (refreshes while this tab is open). STAND DOWN ends that SOS once the person is confirmed safe; responders and the sender are told.</p>
                    <div class="overflow-x-auto">
                        <table class="gb-stack w-full text-left min-w-[600px]">
                            <thead class="bg-black/20 border-b-2 border-slate-700/50">
                                <tr>
                                    <th class="p-3 font-semibold text-sm text-slate-400 uppercase">Node ID / Name</th>
                                    <th class="p-3 font-semibold text-sm text-slate-400 uppercase">Last Contact</th>
                                    <th class="p-3 font-semibold text-sm text-slate-400 uppercase">SNR</th>
                                    <th class="p-3 font-semibold text-sm text-slate-400 uppercase">Hops</th>
                                    <th class="p-3 font-semibold text-sm text-slate-400 uppercase">Role</th>
                                    <th class="p-3 font-semibold text-sm text-slate-400 uppercase">Position</th>
                                    <th class="p-3 font-semibold text-sm text-slate-400 uppercase">Actions</th>
                                </tr>
                            </thead>
                            <tbody id="sos-node-list-body" class="divide-y divide-slate-700/50">
                                <tr><td colspan="7" class="p-8 text-center text-slate-500">Loading live SOS data...</td></tr>
                            </tbody>
                        </table>
                    </div>
                </div>

                <div class="grid grid-cols-1 md:grid-cols-2 gap-6">
                    <div data-gb-live="sos-coverage" style="display: contents">
                    <div class="card p-6" id="sos-coverage-card">
                        <?php
                            $gb_sos_health = is_array($dispatcher_status['health'] ?? null) ? $dispatcher_status['health'] : [];
                            $gb_sos_cov = is_array($gb_sos_health['responder_coverage'] ?? null) ? $gb_sos_health['responder_coverage'] : [];
                            $gb_sos_stale_h = intval($gb_sos_health['responder_stale_hours'] ?? 6);
                        ?>
                        <h2 class="text-2xl font-bold mb-2 text-slate-100">Responder Coverage</h2>
                        <p class="text-slate-400 text-sm mb-3">Responders heard in the last <?= $gb_sos_stale_h ?> h / responders tagged, per SOS type.</p>
                        <?php if (empty($gb_sos_cov)): ?>
                            <p class="text-slate-500">No coverage data yet (dispatcher not running).</p>
                        <?php else: ?>
                            <div class="flex flex-wrap gap-2">
                            <?php foreach ($gb_sos_cov as $gb_code => $gb_c):
                                $gb_total = intval($gb_c['responders'] ?? 0); $gb_reach = intval($gb_c['reachable'] ?? 0);
                                $gb_cls = $gb_reach > 0 ? 'bg-green-900 text-green-200' : ($gb_total > 0 ? 'bg-red-900 text-red-200' : 'bg-slate-700 text-slate-300'); ?>
                                <span class="px-3 py-1 rounded text-base <?= $gb_cls ?>" title="<?= $gb_total ?> tagged, <?= $gb_reach ?> heard recently"><?= htmlspecialchars((string)$gb_code) ?>: <?= $gb_reach ?>/<?= $gb_total ?></span>
                            <?php endforeach; ?>
                            </div>
                        <?php endif; ?>
                        <p class="text-xs text-slate-500 mt-3">A type with no one tagged falls back to all SOS responders and admins. If nobody is reachable, an SOS goes network-wide immediately. Tag responders on the <a href="#users" class="underline gb-tab-link" data-tab-link="users">Users</a> tab (SOS, SOSM, SOSF, SOSP).</p>
                        <div class="mt-4 pt-4 border-t border-slate-700/50 text-sm text-slate-400">
                            SOS settings (email notifications, check-in timers, escalation, email instructions) are on the <a href="#settings" class="underline gb-tab-link" data-tab-link="settings">Settings</a> tab.
                            Members can test their link with <code class="text-slate-300">SOS TEST</code> (nobody is alerted).
                        </div>
                    </div>
                    </div>
                    <div class="card p-6" id="sos-history-card">
                        <div class="flex justify-between items-center mb-4 gap-3 flex-wrap">
                            <h2 class="text-2xl font-bold text-slate-100">SOS History</h2>
                            <form method="POST" id="clear-sos-log-form" class="inline-block">
                                <input type="hidden" name="action" value="clear_sos_log">
                                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                                <button type="submit" class="btn btn-secondary btn-sm" title="Delete closed SOS records (active SOS are kept; a database backup is saved first).">Delete closed records</button>
                            </form>
                        </div>
                        <p class="text-slate-400 text-sm mb-3">Latest 10, newest first. "Report" opens a printable incident report.</p>
                        <div class="space-y-3 max-h-[32rem] overflow-y-auto" id="sos-log-list">
                            <?php
                                $gb_sos_recent = [];
                                try { $gb_sos_recent = gb_load_recent_sos_logs(10); } catch (Throwable $e) { error_log('GuardianBridge MAP: SOS history failed: ' . $e->getMessage()); }
                                // Newest first by time (ids follow insert order, which a restore or import can change).
                                usort($gb_sos_recent, function ($a, $b) {
                                    $ta = strtotime((string)($a['timestamp'] ?? '')) ?: 0; $tb = strtotime((string)($b['timestamp'] ?? '')) ?: 0;
                                    return ($tb <=> $ta) ?: (intval($b['id'] ?? 0) <=> intval($a['id'] ?? 0));
                                });
                            ?>
                            <?php if (empty($gb_sos_recent)): ?>
                                <p class="text-slate-500">The SOS log is empty.</p>
                            <?php else: foreach ($gb_sos_recent as $gb_log):
                                $gb_ui = is_array($gb_log['user_info'] ?? null) ? $gb_log['user_info'] : [];
                                $gb_ts = strtotime((string)($gb_log['timestamp'] ?? '')); ?>
                                <div class="<?= !empty($gb_log['active']) ? 'bg-red-900/40 border border-red-500/40' : 'bg-black/20' ?> p-4 rounded-lg">
                                    <div class="flex justify-between items-center mb-1 gap-2">
                                        <span class="font-bold text-red-300"><?= !empty($gb_log['drill']) ? '[TEST DRILL] ' : '' ?>SOS: <?= htmlspecialchars((string)($gb_log['sos_type'] ?? 'GENERAL')) ?><?php if (!empty($gb_log['active'])): ?> <span class="text-yellow-300 text-sm">(active)</span><?php endif; ?></span>
                                        <span class="text-sm text-slate-400"><span class="gb-local-time" data-ts="<?= $gb_ts ? intval($gb_ts) : '' ?>"><?= $gb_ts ? htmlspecialchars(gmdate('M j, H:i', $gb_ts)) . ' UTC' : '' ?></span> <a href="?view=report&amp;sos=<?= intval($gb_log['id'] ?? 0) ?>" target="_blank" rel="noopener" class="underline ml-2">Report</a></span>
                                    </div>
                                    <p class="text-sm">From <b><?= htmlspecialchars((string)($gb_ui['name'] ?? 'N/A')) ?></b> <span class="font-mono text-slate-400"><?= htmlspecialchars((string)($gb_log['node_id'] ?? '')) ?></span><?php if (!empty($gb_ui['phone_1'])): ?> · <?= htmlspecialchars((string)$gb_ui['phone_1']) ?><?php endif; ?></p>
                                    <?php if (!empty($gb_log['message_payload'])): ?><p class="text-sm text-slate-300 mt-1">"<?= htmlspecialchars((string)$gb_log['message_payload']) ?>"</p><?php endif; ?>
                                </div>
                            <?php endforeach; endif; ?>
                        </div>
                    </div>
                </div>
            </div>

