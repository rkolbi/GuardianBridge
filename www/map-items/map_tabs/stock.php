<?php if (!defined('GB_MAP')) { http_response_code(404); exit; } // part of map.php: not served on its own ?>
            <div id="stock-content" class="tab-content" style="display: none;">
                <div class="card p-6">
                    <h2 class="text-2xl font-bold mb-2 text-slate-100">Community Stock</h2>
                    <p class="text-slate-400 mb-4 max-w-4xl">Members offer supplies, tools or help, post needs, reserve offers and confirm pickup by direct message to the gateway (send <code>STOCK</code> for the menu). Member radio offer lists hide owner names and pickup notes. The holder receives those details after reserving; signed-in operators can also see them here and in MOP. A <code>STOCK INFO</code> reply for a need shows the requester's radio name and node ID so a member can offer help. Actions are carried out by the gateway, which tells the people involved by mesh.</p>
                    <div id="gb-stock-view" data-csrf="<?= htmlspecialchars($csrf_token) ?>"></div>
                </div>
            </div>

