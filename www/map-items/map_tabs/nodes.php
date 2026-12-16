<?php if (!defined('GB_MAP')) { http_response_code(404); exit; } // part of map.php: not served on its own ?>
            <div id="nodes-content" class="tab-content" style="display: none;">
                <div class="card p-4 mb-6">
                    <div class="flex flex-wrap items-center justify-between gap-3 mb-3 px-2">
                        <h2 class="text-2xl font-bold text-slate-100">Mesh Map</h2>
                        <span class="text-slate-500 text-sm">Nodes with a known position; the gateway is at the centre.</span>
                    </div>
                    <div id="map"></div>
                </div>

                <div class="card p-6">
                    <div class="mb-4 flex flex-wrap items-center justify-between gap-3">
                        <h2 class="text-2xl font-bold text-slate-100"><span id="node-list-title">Live Nodes</span> (<span id="node-list-count">...</span>)</h2>
                        <button type="button" id="node-scope-toggle" class="btn btn-secondary btn-sm">Show All Nodes</button>
                    </div>
                    <div class="overflow-x-auto">
                        <table class="gb-stack w-full text-left min-w-[600px]">
                            <thead class="bg-black/20 border-b-2 border-slate-700/50">
                                <tr>
                                    <th class="p-3 font-semibold text-sm text-slate-400 uppercase">Node ID / Name</th>
                                    <th class="p-3 font-semibold text-sm text-slate-400 uppercase">Last Contact</th>
                                    <th class="p-3 font-semibold text-sm text-slate-400 uppercase">SNR</th>
                                    <th class="p-3 font-semibold text-sm text-slate-400 uppercase">Hops</th>
                                    <th class="p-3 font-semibold text-sm text-slate-400 uppercase">Role</th>
                                    <th class="p-3 font-semibold text-sm text-slate-400 uppercase">Position</th>
                                    <th class="p-3 font-semibold text-sm text-slate-400 uppercase">Actions</th>
                                </tr>
                            </thead>
                            <tbody id="node-list-body" class="divide-y divide-slate-700/50">
                                <tr><td colspan="7" class="p-8 text-center text-slate-500">Loading node data...</td></tr>
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>
