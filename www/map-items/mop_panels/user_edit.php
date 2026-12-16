<?php if (!defined('GB_MOP')) { http_response_code(404); exit; } // part of mop.php: not served on its own ?>
    <div id="user-edit-modal" class="modal-overlay" style="display: none;">
        <div class="modal-card" style="width: min(980px, 96vw);">
            <div class="modal-header">
                <h2 id="user-modal-title"><span>Edit User</span></h2>
                <button type="button" id="close-user-modal-btn" class="modal-close">&times;</button>
            </div>
            <div class="modal-body">
                <form id="user-edit-form" method="POST" class="form-grid columns-2">
                    <input type="hidden" name="action" value="update_user">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                    <input type="hidden" name="node_id" value="">

                    <div class="field">
                        <label for="name">Username</label>
                        <input type="text" name="name" id="name" required>
                    </div>
                    <div class="field">
                        <label for="full_name">Full Name</label>
                        <input type="text" name="full_name" id="full_name">
                    </div>
                    <div class="field">
                        <label for="user_role">Assigned Role</label>
                        <select name="role" id="user_role">
                            <option value="">Not Set</option>
                            <option value="CLIENT">CLIENT (Default Repeater)</option>
                            <option value="CLIENT_MUTE">CLIENT_MUTE (No Repeat)</option>
                            <option value="ROUTER">ROUTER (Fixed Repeater)</option>
                            <option value="REPEATER">REPEATER (Legacy Repeater)</option>
                        </select>
                    </div>
                    <div class="field">
                        <label for="email">Email</label>
                        <input type="email" name="email" id="email">
                    </div>
                    <div class="field">
                        <label for="phone_1">Phone 1</label>
                        <input type="text" name="phone_1" id="phone_1">
                    </div>
                    <div class="field">
                        <label for="phone_2">Phone 2</label>
                        <input type="text" name="phone_2" id="phone_2">
                    </div>
                    <div class="field span-2">
                        <label for="address_street">Street Address</label>
                        <input type="text" name="address_street" id="address_street">
                    </div>
                    <div class="field">
                        <label for="address_city">City</label>
                        <input type="text" name="address_city" id="address_city">
                    </div>
                    <div class="field">
                        <label for="address_state">State</label>
                        <input type="text" name="address_state" id="address_state">
                    </div>
                    <div class="field">
                        <label for="address_zip">Zip Code</label>
                        <input type="text" name="address_zip" id="address_zip">
                    </div>
                    <div class="span-2">
                        <div class="row">
                            <div class="field grow">
                                <label for="address_lat">Address Lat</label>
                                <input type="text" name="address_lat" id="address_lat" class="font-mono" placeholder="e.g., 40.7128">
                            </div>
                            <div class="field grow">
                                <label for="address_lon">Address Lon</label>
                                <input type="text" name="address_lon" id="address_lon" class="font-mono" placeholder="e.g., -74.0060">
                            </div>
                        </div>
                    </div>
                    <div class="field span-2">
                        <label class="flex items-center gap-2 font-normal text-slate-400 cursor-pointer">
                            <input type="checkbox" name="use_address_coords" id="use_address_coords">
                            Use address coordinates for map display
                        </label>
                        <div id="address-coords-warning" class="text-xs text-slate-500 mt-1">Enter both address coordinates to enable.</div>
                    </div>
                    <div class="field span-2">
                        <label for="notes">Notes</label>
                        <textarea name="notes" id="notes" rows="4"></textarea>
                    </div>
                    <div class="field span-2">
                        <label for="ops_notes">Ops Notes</label>
                        <textarea name="ops_notes" id="ops_notes" rows="4"></textarea>
                    </div>
                    <div class="field span-2">
                        <label for="poc_info">Emergency Point of Contact / Next of Kin</label>
                        <textarea name="poc_info" id="poc_info" rows="4"></textarea>
                    </div>
                    <div class="field span-2">
                        <label for="tags">Tags (comma-separated)</label>
                        <input type="text" id="tags" name="tags" placeholder="CERT, MEDICAL, TEAMLEAD" class="font-mono">
                    </div>
                    <div class="field span-2">
                        <label for="sos_notify">SOS Notify (comma-separated names, node IDs, or emails)</label>
                        <input type="text" id="sos_notify" name="sos_notify" placeholder="e.g., responder-team@example.com, !a1b2c3d4, Bob" class="font-mono">
                    </div>
                    <div class="field span-2">
                        <label>Subscriptions & Permissions</label>
                        <div class="checkbox-grid">
                            <label><input type="checkbox" name="alerts"> NWS Alerts</label>
                            <label><input type="checkbox" name="weather"> Weather Reports</label>
                            <label><input type="checkbox" name="scheduled_daily_forecast"> Daily Forecast</label>
                            <label><input type="checkbox" name="email_send"> Email Send</label>
                            <label><input type="checkbox" name="email_receive"> Email Receive</label>
                            <label><input type="checkbox" name="emailbroadcast"> Email Broadcast</label>
                            <label><input type="checkbox" name="node_tag_send"> Node Tag Send</label>
                        </div>
                    </div>
                    <div class="field span-2">
                        <label class="danger-label">Administrative Actions</label>
                        <div class="checkbox-grid">
                            <label class="danger-label"><input type="checkbox" name="blocked"> Block User (Ignore all commands from this node)</label>
                        </div>
                    </div>
                </form>
            </div>
            <div class="modal-footer">
                <button type="button" id="close-user-modal-btn-footer" class="btn btn-secondary">Close</button>
                <div class="row">
                    <button type="submit" form="user-edit-form" class="btn btn-green">Save Changes</button>
                </div>
            </div>
        </div>
    </div>

