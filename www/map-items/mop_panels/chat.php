<?php if (!defined('GB_MOP')) { http_response_code(404); exit; } // part of mop.php: not served on its own ?>
    <div id="modal-chat" class="modal-overlay" data-admin-panel>
        <div class="modal-card" style="width: min(980px, 96vw);">
            <div class="modal-header">
                <h2>Chat</h2>
                <button type="button" class="modal-close" data-close>&times;</button>
            </div>
            <div class="modal-body">
                <div class="chat-panel">
                    <div class="chat-panel-header">
                        <span>Channel Traffic</span>
                        <div class="chat-filters">
                            <label><input type="checkbox" id="show-dms-checkbox" class="filter-checkbox"> DMs</label>
                            <label><input type="checkbox" id="show-sms-checkbox" class="filter-checkbox"> Server Msgs</label>
                        </div>
                    </div>
                    <div class="chat-group-tabs-wrap">
                        <div id="chat-group-tabs" class="chat-group-tabs"></div>
                        <div id="chat-group-caption" class="chat-group-caption">Manual @user, @tag, or @all still overrides the selected group.</div>
                    </div>
                    <div id="chat-window">
                        <div id="chat-messages-container">
                            <div class="placeholder">Loading messages...</div>
                        </div>
                    </div>
                    <div id="main-chat-form" class="chat-form">
                        <textarea id="main-chat-textarea" rows="2" placeholder="Type message, @user, or @all ..."></textarea>
                        <button type="button" id="main-chat-bell-btn" class="secondary">Bell</button>
                        <button type="button" id="main-chat-send-btn">Send</button>
                    </div>
                </div>
            </div>
        </div>
    </div>

