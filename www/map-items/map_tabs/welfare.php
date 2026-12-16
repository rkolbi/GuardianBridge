<?php if (!defined('GB_MAP')) { http_response_code(404); exit; } // part of map.php: not served on its own ?>
<?php
// Welfare data, also used by map_script.php ($gb_welfare_open).
    $gb_welfare = gb_load_welfare_view();
    $gb_welfare_names = [];
    $gb_welfare_pos = [];
    if ($gb_welfare) {
        try {
            foreach (gb_load_subscribers() as $gb_nid => $gb_sub) { $gb_welfare_names[$gb_nid] = $gb_sub['name'] ?? $gb_nid; }
            $gb_welfare_pos = gb_load_node_statuses();
        } catch (Throwable $e) { /* names/positions are optional */ }
    }
    $gb_welfare_open = $gb_welfare && empty($gb_welfare['closed_at']);
?>
            <div id="welfare-content" class="tab-content" style="display: none;">
                <div data-gb-live="welfare-check" style="display: contents">
                <div class="card p-6">
                    <div class="flex justify-between items-start gap-4 flex-wrap">
                        <h2 class="text-2xl font-bold mb-2 text-slate-100">Welfare Check</h2>
                        <div class="flex gap-2 flex-wrap">
                            <a href="?view=roster" target="_blank" rel="noopener" class="btn btn-secondary">Print paper roster (go-bag)</a>
                            <a href="?view=joinkit" target="_blank" rel="noopener" class="btn btn-secondary">Print Join Kit for new users</a>
                        </div>
                    </div>
                    <p class="text-slate-400 mb-4 max-w-3xl">Ask every subscriber "Are you OK?". They reply OK (safe) or HELP (an SOS is raised for them). People who have not answered get one reminder after <?= intval($settings['WELFARE_REMIND_MINS'] ?? 30) ?: 30 ?> minutes. Admins can also send WELFARE START, WELFARE STATUS and WELFARE END over the mesh.</p>
                    <?php if ($gb_welfare_open): ?>
                        <form method="POST" action="#welfare" onsubmit="return confirm('Close this welfare check and send the summary to admins?');">
                            <input type="hidden" name="action" value="welfare_end"><input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                            <button type="submit" class="btn btn-secondary">End Welfare Check</button>
                        </form>
                    <?php else: ?>
                        <form method="POST" action="#welfare" class="space-y-3" onsubmit="return confirm('Send a welfare check DM to every subscriber?');">
                            <input type="hidden" name="action" value="welfare_start"><input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                            <input type="text" name="welfare_message" maxlength="160" placeholder="Optional message (default: Welfare check: are you OK? Reply OK if you are safe, or HELP if you need help.)">
                            <button type="submit" class="btn btn-primary">Start Welfare Check</button>
                        </form>
                    <?php endif; ?>
                </div>
                </div>
                <div data-gb-live="welfare-history" style="display: contents">
                <?php if ($gb_welfare):
                    $gb_counts = ['ok' => 0, 'resolved' => 0, 'help' => 0, 'pending' => 0];
                    foreach ($gb_welfare['responses'] as $gb_r) { $gb_counts[$gb_r['status']] = ($gb_counts[$gb_r['status']] ?? 0) + 1; }
                    $gb_order = ['help' => 0, 'pending' => 1, 'ok' => 2];
                    usort($gb_welfare['responses'], function ($a, $b) use ($gb_order) { return ($gb_order[$a['status']] ?? 3) <=> ($gb_order[$b['status']] ?? 3); });
                ?>
                <div class="card p-6 mt-8">
                    <div class="flex justify-between items-start gap-4 flex-wrap">
                    <h3 class="text-xl font-bold mb-1 text-slate-100">Check #<?= intval($gb_welfare['id']) ?> <?= $gb_welfare_open ? '<span class="status-ok">(open)</span>' : '<span class="text-slate-500">(closed)</span>' ?></h3>
                    <a href="?view=report&amp;welfare=<?= intval($gb_welfare['id']) ?>" target="_blank" rel="noopener" class="btn btn-secondary text-sm">Print report</a>
                    </div>
                    <p class="text-slate-400 mb-4">Started <?= htmlspecialchars(gb_local_date('M j, H:i', intval($gb_welfare['started_at']))) ?> by <?= htmlspecialchars($gb_welfare['started_by']) ?>.
                        <span class="text-red-300 font-semibold ml-2"><?= $gb_counts['help'] ?> need help</span>
                        <span class="text-yellow-300 ml-2"><?= $gb_counts['pending'] ?> no answer</span>
                        <span class="text-green-300 ml-2"><?= $gb_counts['ok'] ?> OK</span>
                        <span class="ml-2"><?= $gb_counts['resolved'] ?> resolved</span></p>
                    <div class="overflow-x-auto"><table class="gb-stack w-full text-left text-sm">
                        <thead><tr class="text-slate-400"><th class="py-2 pr-4">Name</th><th class="py-2 pr-4">Status</th><th class="py-2 pr-4">Answered</th><th class="py-2 pr-4">Last heard</th><th class="py-2 pr-4">Last known location</th></tr></thead>
                        <tbody>
                        <?php foreach ($gb_welfare['responses'] as $gb_r):
                            $gb_nid = $gb_r['node_id'];
                            $gb_ns = $gb_welfare_pos[$gb_nid] ?? [];
                            $gb_lh = isset($gb_ns['lastHeard']) && is_numeric($gb_ns['lastHeard']) ? time() - intval($gb_ns['lastHeard']) : null;
                            $gb_lat = $gb_ns['latitude'] ?? null; $gb_lon = $gb_ns['longitude'] ?? null;
                            $gb_st = ['resolved' => ['HELP RESOLVED', 'text-slate-300'], 'help' => ['NEEDS HELP', 'text-red-300 font-semibold'], 'pending' => ['no answer', 'text-yellow-300'], 'ok' => ['OK', 'text-green-300']][$gb_r['status']] ?? [$gb_r['status'], '']; ?>
                            <tr class="border-t border-slate-700">
                                <td class="py-2 pr-4"><?= htmlspecialchars($gb_welfare_names[$gb_nid] ?? $gb_nid) ?> <span class="text-slate-500"><?= htmlspecialchars($gb_nid) ?></span></td>
                                <td class="py-2 pr-4 <?= $gb_st[1] ?>"><?= htmlspecialchars($gb_st[0]) ?><?php if (!empty($gb_r['resolved_at'])): ?>
                                    <small><?= htmlspecialchars(gb_local_date('M j, H:i', intval($gb_r['resolved_at'])) . ' by ' . $gb_r['resolved_by']) ?></small>
                                <?php endif; ?><?= (!empty($gb_r['reminded_at']) && $gb_r['status'] === 'pending') ? ' <span class="text-slate-500">(reminded)</span>' : '' ?></td>
                                <td class="py-2 pr-4"><?= !empty($gb_r['responded_at']) ? htmlspecialchars(gb_local_date('H:i', intval($gb_r['responded_at']))) : '&ndash;' ?></td>
                                <td class="py-2 pr-4"><?= htmlspecialchars(format_age_string($gb_lh)) ?></td>
                                <td class="py-2 pr-4"><?= ($gb_lat !== null && $gb_lon !== null) ? htmlspecialchars(sprintf('%.5f, %.5f', $gb_lat, $gb_lon)) : '&ndash;' ?></td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table></div>
                    <?php if ($gb_welfare_open): ?><p class="text-xs text-slate-500 mt-3">This list updates by itself while the Welfare tab is open.</p><?php endif; ?>
                </div>
                <?php endif; ?>
                </div>
            </div>

