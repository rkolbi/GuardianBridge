<?php if (!defined('GB_MOP')) { http_response_code(404); exit; } // part of mop.php: not served on its own ?>
    <div id="dm-chat-modal">
        <div class="chat-card">
            <div class="chat-header" id="dm-chat-title">
                <button type="button" id="dm-chat-title-btn" class="chat-username chat-title-button" data-node-id="">Direct Message</button>
                <div class="chat-header-actions">
                    <button type="button" id="dm-chat-map-btn" class="chat-map-btn" disabled>Map</button>
                    <button type="button" id="dm-chat-info-btn" class="chat-map-btn" disabled>Info</button>
                    <button type="button" id="dm-chat-user-btn" class="chat-map-btn" disabled>User</button>
                    <button type="button" id="close-dm-modal-btn" aria-label="Close">&times;</button>
                </div>
            </div>
            <div id="dm-chat-window">
                <div id="dm-chat-messages-container"></div>
            </div>
            <form id="dm-chat-form" class="chat-form" onsubmit="return false;">
                <textarea id="dm-chat-textarea" rows="2" placeholder="Send a direct message..."></textarea>
                <button type="button" id="dm-chat-bell-btn" class="secondary">Bell</button>
                <button type="submit" id="dm-chat-send-btn">Send</button>
            </form>
        </div>
    </div>

    <input type="hidden" id="csrf-token" value="<?= htmlspecialchars($csrf_token) ?>">

