<?php if (!defined('GB_MAP')) { http_response_code(404); exit; } // part of map.php: not served on its own ?>
            <div id="stock-content" class="tab-content" style="display: none;">
                <div class="card p-6">
                    <h2 class="text-2xl font-bold mb-2 text-slate-100">Community Stock</h2>
                    <p class="text-slate-400 mb-4 max-w-4xl">Members offer spare supplies, tools or help, post what they need, reserve an offer and confirm pickup, all by direct message to the gateway (send <code>STOCK</code> for the menu). Listings never show home addresses or owners' names; pickup notes go only to the person holding the reservation. Your actions here are carried out by the gateway, which tells the people involved by mesh. The same view is in MOP (Stock button).</p>
                    <div id="gb-stock-view" data-csrf="<?= htmlspecialchars($csrf_token) ?>"></div>
                </div>
            </div>

