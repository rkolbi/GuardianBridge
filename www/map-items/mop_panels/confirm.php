<?php if (!defined('GB_MOP')) { http_response_code(404); exit; } // part of mop.php: not served on its own ?>
    <div id="confirm-action-modal" class="modal-overlay" style="display: none;">
        <div class="modal-card" style="width: min(420px, 92vw);">
            <div class="modal-header">
                <h2>Confirm Action</h2>
                <button type="button" id="confirm-modal-close-btn" class="modal-close">&times;</button>
            </div>
            <div class="modal-body">
                <p id="confirm-modal-text">Are you sure you wish to proceed?</p>
            </div>
            <div class="modal-footer">
                <button type="button" id="confirm-modal-cancel-btn" class="btn btn-secondary">Cancel</button>
                <button type="button" id="confirm-modal-confirm-btn" class="btn btn-red">Confirm</button>
            </div>
        </div>
    </div>

