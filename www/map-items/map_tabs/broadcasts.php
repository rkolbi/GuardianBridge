<?php if (!defined('GB_MAP')) { http_response_code(404); exit; } // part of map.php: not served on its own ?>
            <div id="broadcasts-content" class="tab-content" style="display: none;">
                <div data-gb-live="broadcasts-list" style="display: contents">
                <div class="card overflow-x-auto">
                    <div class="p-6"><h2 class="text-2xl font-bold text-slate-100">Manage Custom Broadcasts</h2></div>
                    <table class="gb-stack w-full text-left min-w-[1000px]">
                        <thead class="bg-black/20 border-b-2 border-slate-700/50">
                            <tr>
                                <th class="p-4 font-semibold text-sm text-slate-400 uppercase tracking-wider">Status</th>
                                <th class="p-4 font-semibold text-sm text-slate-400 uppercase tracking-wider">Broadcast Name</th>
                                <th class="p-4 font-semibold text-sm text-slate-400 uppercase tracking-wider">Active Days</th>
                                <th class="p-4 font-semibold text-sm text-slate-400 uppercase tracking-wider">Interval</th>
                                <th class="p-4 font-semibold text-sm text-slate-400 uppercase tracking-wider">Time / Date Window</th>                                <th class="p-4 font-semibold text-sm text-slate-400 uppercase tracking-wider">Actions</th>
                            </tr>
                        </thead>
                        <tbody class="divide-y divide-slate-700/50">
                            <?php if (!empty($dispatcher_jobs)): foreach ($dispatcher_jobs as $index => $job): 
                                // Add index to job data for the modal
                                $job['job_index'] = $index;
                            ?>
                            <tr class="hover:bg-black/20">
                                <td class="p-4">
                                    <?php $enabled = $job['enabled'] ?? false; ?>
                                    <span class="flex items-center">
                                        <span class="font-bold <?= $enabled ? 'status-ok' : 'text-slate-500' ?> mr-2 text-lg">●</span>
                                        <?= $enabled ? 'Enabled' : 'Disabled' ?>
                                    </span>
                            </td>
                            <td class="p-4 font-medium"><?= htmlspecialchars($job['name'] ?? 'N/A') ?></td>
                                <td class="p-4 font-mono text-sm">
                                    <?php
                                    if (isset($job['days'])) {
                                        foreach ($days_of_week as $day) {
                                            $is_active = in_array($day, $job['days']);
                                            $char = substr($day, 0, 1);
                                            echo '<span class="' . ($is_active ? 'text-blue-400' : 'text-slate-600') . '">' . $char . '</span> ';
                                        }
                                    } else {
                                        echo '<span class="text-slate-500">Event</span>';
                                    }
                                    ?>
                                </td>
                                <td class="p-4"><?= htmlspecialchars($job['interval_mins'] ?? 'N/A') ?> mins</td>
                                <td class="p-4">
                                    <?php 
                                    if (isset($job['start_datetime'])) {
                                        echo htmlspecialchars($job['start_datetime']) . ' to ' . htmlspecialchars($job['stop_datetime']);
                                    } else {
                                        echo htmlspecialchars($job['start_time'] ?? 'N/A') . ' - ' . htmlspecialchars($job['stop_time'] ?? 'N/A');
                                    }
                                    ?>
                                </td>
                                <td class="p-4">
                                    <button type="button" class="btn btn-secondary text-sm open-broadcast-edit-modal" data-job-data="<?= htmlspecialchars(json_encode($job), ENT_QUOTES, 'UTF-8') ?>">
                                        More...
                                    </button>
                                </td>
                            </tr>
                            <?php endforeach; else: ?>
                                <tr><td colspan="5" class="p-8 text-center text-slate-500">No custom broadcast jobs found.</td></tr>
                            <?php endif; ?>
                        </tbody>
                    </table>
                </div>
                </div>
                <div class="mt-8 pt-6 border-t border-slate-700/50">
                    <h3 class="text-xl font-bold mb-4 text-slate-100">Add New Broadcast</h3>
                    <form method="POST" class="card p-6 flex flex-wrap items-end gap-4">
                        <input type="hidden" name="action" value="add_broadcast_job">
                        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                        <div class="flex-grow">
                            <label for="new_broadcast_name">New Broadcast Name</label>
                            <input type="text" id="new_broadcast_name" name="new_broadcast_name" placeholder="E.g., Daily Weather Summary" required>
                        </div>
                        <div>
                            <button type="submit" class="btn btn-primary">Add Broadcast</button>
                        </div>
                    </form>
                </div>
            </div>

