<?php if (!defined('GB_MAP')) { http_response_code(404); exit; } // part of map.php: not served on its own ?>
            <div id="users-content" class="tab-content" style="display: none;">
                <?php
                    $gb_gaps = [];
                    $gb_gw = (string)($dispatcher_status['health']['gateway_node_id'] ?? '');
                    try {
                        $gb_gap_status = gb_load_node_statuses();
                        foreach (gb_load_subscribers() as $gb_nid => $gb_sub) {
                            if (!empty($gb_sub['blocked']) || $gb_nid === $gb_gw) { continue; }
                            $gb_missing = gb_profile_gaps($gb_nid, $gb_sub, $gb_gap_status[$gb_nid] ?? []);
                            if ($gb_missing) { $gb_gaps[$gb_nid] = ['sub' => $gb_sub, 'missing' => $gb_missing, 'status' => $gb_gap_status[$gb_nid] ?? []]; }
                        }
                    } catch (Throwable $e) { $gb_gaps = []; }
                ?>
                <div class="card p-6 mb-8" id="profile-gaps-card">
                    <div class="flex justify-between items-start gap-4 flex-wrap">
                        <div>
                            <h2 class="text-2xl font-bold mb-1 text-slate-100">Missing Contact Details (<?= count($gb_gaps) ?>)</h2>
                            <p class="text-slate-400 max-w-3xl">Responders need a name, phone, address and location to find someone. "Ask" sends each person one radio message listing exactly what to send (at most once a day per person).</p>
                        </div>
                        <?php if ($gb_gaps): ?>
                        <form method="POST" action="#users" onsubmit="return confirm('Send each of these <?= count($gb_gaps) ?> people a message asking for their missing details?');">
                            <input type="hidden" name="action" value="request_profiles"><input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                            <button type="submit" class="btn btn-primary">Ask all to complete</button>
                        </form>
                        <?php endif; ?>
                    </div>
                    <?php if (!$gb_gaps): ?>
                        <p class="text-green-300 mt-4">Every subscriber has a name, phone, address and location.</p>
                    <?php else: ?>
                    <div class="overflow-x-auto mt-4"><table class="gb-stack w-full text-left text-sm">
                        <thead><tr class="text-slate-400"><th class="py-2 pr-4">Subscriber</th><th class="py-2 pr-4">Missing</th><th class="py-2 pr-4">Last heard</th><th class="py-2 pr-4">Last asked</th><th class="py-2"></th></tr></thead>
                        <tbody>
                        <?php foreach ($gb_gaps as $gb_nid => $gb_g):
                            $gb_lh = isset($gb_g['status']['lastHeard']) && is_numeric($gb_g['status']['lastHeard']) ? time() - intval($gb_g['status']['lastHeard']) : null;
                            $gb_asked = isset($gb_g['sub']['profile_requested_at']) && is_numeric($gb_g['sub']['profile_requested_at']) ? time() - intval($gb_g['sub']['profile_requested_at']) : null;
                        ?>
                            <tr class="border-t border-slate-700/50">
                                <td class="py-2 pr-4"><?= htmlspecialchars((string)($gb_g['sub']['name'] ?? '') ?: $gb_nid) ?> <span class="text-slate-500"><?= htmlspecialchars($gb_nid) ?></span></td>
                                <td class="py-2 pr-4 text-yellow-300"><?= htmlspecialchars(implode(', ', $gb_g['missing'])) ?></td>
                                <td class="py-2 pr-4"><?= htmlspecialchars($gb_lh !== null ? format_age_string($gb_lh) : 'never') ?></td>
                                <td class="py-2 pr-4"><?= htmlspecialchars($gb_asked !== null ? format_age_string($gb_asked) : 'never') ?></td>
                                <td class="py-2">
                                    <form method="POST" action="#users">
                                        <input type="hidden" name="action" value="request_profiles"><input type="hidden" name="node_id" value="<?= htmlspecialchars($gb_nid) ?>"><input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                                        <button type="submit" class="btn btn-secondary text-xs"<?= ($gb_asked !== null && $gb_asked < 86400) ? ' disabled title="Asked in the last 24 hours"' : '' ?>>Ask</button>
                                    </form>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table></div>
                    <?php endif; ?>
                </div>
                <div class="card overflow-x-auto">
                    <div class="p-6 pb-3"><h2 class="text-2xl font-bold text-slate-100">Manage Subscribers</h2></div>
                    <div class="px-6 pb-4 flex flex-wrap items-center gap-3" id="users-toolbar">
                        <input type="text" id="users-search" placeholder="Search name, node, phone, email or tag" autocomplete="off" style="width: 23rem; max-width: 100%;">
                        <select id="users-filter" title="Responders: tagged SOS, SOSM, SOSF or SOSP">
                            <option value="">All subscribers</option>
                            <option value="admin">Admins</option>
                            <option value="responder">SOS responders</option>
                            <option value="missing">Missing contact details</option>
                            <option value="silent7">Not heard in 7 days</option>
                            <option value="never">Never heard</option>
                            <option value="blocked">Blocked</option>
                        </select>
                        <select id="users-tag"><option value="">Any tag</option></select>
                        <span id="users-count" class="text-sm text-slate-400"></span>
                    </div>
                    <table class="gb-stack w-full text-left min-w-[1000px]">
                        <thead class="bg-black/20 border-b-2 border-slate-700/50">
                            <tr>
                                <th class="p-4 font-semibold text-sm text-slate-400 uppercase tracking-wider users-sort cursor-pointer select-none" data-sort="node_id" title="Sort">Node ID</th>
                                <th class="p-4 font-semibold text-sm text-slate-400 uppercase tracking-wider users-sort cursor-pointer select-none" data-sort="name" title="Sort">Username</th>
                                <th class="p-4 font-semibold text-sm text-slate-400 uppercase tracking-wider">Role</th>
                                <th class="p-4 font-semibold text-sm text-slate-400 uppercase tracking-wider users-sort cursor-pointer select-none" data-sort="full_name" title="Sort">Full Name</th>
                                <th class="p-4 font-semibold text-sm text-slate-400 uppercase tracking-wider">Phone 1</th>
                                <th class="p-4 font-semibold text-sm text-slate-400 uppercase tracking-wider users-sort cursor-pointer select-none" data-sort="last_heard" title="Sort">Last Heard</th>
                                <th class="p-4 font-semibold text-sm text-slate-400 uppercase tracking-wider">Tags</th>
                                <th class="p-4 font-semibold text-sm text-slate-400 uppercase tracking-wider">Actions</th>
                            </tr>
                        </thead>
                        <tbody id="map-users-table-body" class="divide-y divide-slate-700/50">
                            <tr><td colspan="8" class="p-8 text-center text-slate-500">Loading subscribers...</td></tr>
                        </tbody>
                    </table>
                </div>
                <div class="mt-8 pt-6 border-t border-slate-700/50">
                    <h3 class="text-xl font-bold mb-4 text-slate-100">Add New Subscriber</h3>
                    <form method="POST" class="card p-6 flex flex-wrap items-end gap-4">
                        <input type="hidden" name="action" value="add_user">
                        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                        <div>
                            <label for="new_node_id">Node ID</label>
                            <input type="text" id="new_node_id" name="new_node_id" placeholder="!a1b2c3d4" required class="font-mono">
                        </div>
                        <div>
                            <label for="new_name">Username</label>
                            <input type="text" id="new_name" name="new_name" placeholder="New User" required>
                        </div>
                        <div>
                            <label for="new_password">Password</label>
                            <input type="password" id="new_password" name="new_password" required>
                        </div>
                        <div>
                            <label for="new_password_confirm">Confirm Password</label>
                            <input type="password" id="new_password_confirm" name="new_password_confirm" required>
                        </div>
                        <div>
                            <button type="submit" class="btn btn-primary">Add User</button>
                        </div>
                    </form>
                </div>
            </div>

            <?php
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
