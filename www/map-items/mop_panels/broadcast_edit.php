<?php if (!defined('GB_MOP')) { http_response_code(404); exit; } // part of mop.php: not served on its own ?>
    <div id="broadcast-edit-modal" class="modal-overlay" style="display: none;">
        <div class="modal-card" style="width: min(980px, 96vw);">
            <div class="modal-header">
                <h2 id="broadcast-modal-title"><span>Edit Broadcast</span></h2>
                <button type="button" id="close-broadcast-modal-btn" class="modal-close">&times;</button>
            </div>
            <div class="modal-body">
                <form id="broadcast-edit-form" method="POST" class="form-grid columns-2">
                    <input type="hidden" name="action" value="save_broadcast_job">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                    <input type="hidden" name="job_index" value="">

                    <div class="field">
                        <label>Broadcast Name</label>
                        <input type="text" name="name" required>
                    </div>
                    <div class="field">
                        <label>Interval (minutes)</label>
                        <input type="number" name="interval_mins" value="60" min="1" required>
                    </div>
                    <div class="field span-2">
                        <label>Broadcast Content</label>
                        <textarea name="content" rows="3" required></textarea>
                    </div>
                    <div class="field span-2">
                        <label><input type="checkbox" name="with_bell" value="true"> Bell (prepend alert with audible bell)</label>
                    </div>
                    <div class="field span-2">
                        <label><input type="checkbox" name="enabled" value="true"> Enable this broadcast job</label>
                        <div class="admin-note">The dispatcher will ignore this job unless this box is checked.</div>
                    </div>
                    <div class="field">
                        <label>Job Type</label>
                        <select name="job_type" class="job-type-selector">
                            <option value="recurring">Recurring Day/Time</option>
                            <option value="event">Specific Date/Time Event</option>
                        </select>
                    </div>
                    <div class="field"></div>

                    <div class="recurring-fields span-2">
                        <div class="field">
                            <label>Days of Week</label>
                            <div class="checkbox-grid">
                                <?php foreach ($days_of_week as $day): ?>
                                    <label><input type="checkbox" name="days[]" value="<?= $day ?>"> <?= $day ?></label>
                                <?php endforeach; ?>
                            </div>
                        </div>
                        <div class="form-grid columns-2">
                            <div class="field">
                                <label>Start Time</label>
                                <input type="time" name="start_time">
                            </div>
                            <div class="field">
                                <label>Stop Time</label>
                                <input type="time" name="stop_time">
                            </div>
                        </div>
                    </div>

                    <div class="event-fields span-2">
                        <div class="form-grid columns-2">
                            <div class="field">
                                <label>Start Date & Time</label>
                                <input type="datetime-local" name="start_datetime">
                            </div>
                            <div class="field">
                                <label>Stop Date & Time</label>
                                <input type="datetime-local" name="stop_datetime">
                            </div>
                        </div>
                    </div>
                </form>
            </div>
            <div class="modal-footer">
                <button type="button" id="close-broadcast-modal-btn-footer" class="btn btn-secondary">Close</button>
                <div class="row">
                    <form id="broadcast-modal-delete-form" method="POST">
                        <input type="hidden" name="action" value="delete_broadcast_job">
                        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                        <input type="hidden" name="job_index" value="">
                        <button type="submit" class="btn btn-red">Delete Job</button>
                    </form>
                    <button type="submit" form="broadcast-edit-form" class="btn btn-green">Save Changes</button>
                </div>
            </div>
        </div>
    </div>

