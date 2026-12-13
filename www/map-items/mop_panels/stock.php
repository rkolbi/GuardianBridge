<?php if (!defined('GB_MOP')) { http_response_code(404); exit; } // part of mop.php: not served on its own ?>
    <div id="modal-stock" class="modal-overlay" data-admin-panel>
        <div class="modal-card" style="width: min(1100px, 96vw);">
            <div class="modal-header">
                <h2>Community Stock</h2>
                <button type="button" class="modal-close" data-close>&times;</button>
            </div>
            <div class="modal-body">
                <p class="status-muted" style="margin-bottom: 8px;">Offers, reservations, borrowed items and needs that members post with the STOCK command. Actions are carried out by the gateway, which tells the people involved by mesh.</p>
                <div id="gb-stock-view"></div>
            </div>
        </div>
    </div>

