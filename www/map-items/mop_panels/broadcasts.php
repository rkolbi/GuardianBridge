<?php if (!defined('GB_MOP')) { http_response_code(404); exit; } // part of mop.php: not served on its own ?>
    <div id="modal-broadcasts" class="modal-overlay" data-admin-panel>
        <div class="modal-card">
            <div class="modal-header">
                <h2>Broadcasts</h2>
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
                    <div class="card-title">Manage Custom Broadcasts</div>
                    <div class="table-wrap">
                        <table class="admin-table">
                            <thead>
                                <tr>
                                    <th>Status</th>
                                    <th>Broadcast Name</th>
                                    <th>Active Days</th>
                                    <th>Interval</th>
                                    <th>Time / Date Window</th>
                                    <th>Actions</th>
                                </tr>
                            </thead>
                            <tbody id="mop-broadcasts-table-body">
                                <tr><td colspan="6" class="status-muted">Loading broadcasts...</td></tr>
                            </tbody>
                        </table>
                    </div>
                </div>

                <div class="card">
                    <div class="card-title">Add New Broadcast</div>
                    <form method="POST" class="row">
                        <input type="hidden" name="action" value="add_broadcast_job">
                        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                        <div class="field grow">
                            <label for="new_broadcast_name">New Broadcast Name</label>
                            <input type="text" id="new_broadcast_name" name="new_broadcast_name" placeholder="E.g., Daily Weather Summary" required>
                        </div>
                        <button type="submit" class="btn btn-primary">Add Broadcast</button>
                    </form>
                </div>
            </div>
        </div>
    </div>

