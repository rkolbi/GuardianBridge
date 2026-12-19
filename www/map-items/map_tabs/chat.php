<?php if (!defined('GB_MAP')) { http_response_code(404); exit; } // part of map.php: not served on its own ?>
            <div id="chat-content" class="tab-content" style="display: none;">
                <div class="card flex flex-col h-[70vh]">
                    <h2 class="text-2xl font-bold text-slate-100 p-6 border-b border-slate-700/50 flex justify-between items-center">                        <span>Channel Traffic</span>
                        <div class="flex items-center gap-4">
                            <div class="flex items-center gap-x-3 text-sm text-slate-400">
                                <label class="flex items-center gap-2 cursor-pointer"><input type="checkbox" id="show-dms-checkbox" class="filter-checkbox h-4 w-4"> DMs</label>
                                <label class="flex items-center gap-2 cursor-pointer"><input type="checkbox" id="show-sms-checkbox" class="filter-checkbox h-4 w-4"> Server Msgs</label>
                            </div>
                        </div>
                    </h2>
                    <div class="px-6 pt-4 pb-2 border-b border-slate-700/50 bg-black/10">
                        <div id="chat-group-tabs" class="flex flex-wrap gap-2"></div>
                        <p id="chat-group-caption" class="mt-2 text-xs text-slate-500">Manual `@user`, `@tag`, or `@all` still overrides the selected group.</p>
                    </div>
                    <div id="chat-window" class="flex-grow p-6 overflow-y-auto">
                        <div class="space-y-4" id="chat-messages-container">
                            <div class="text-center text-slate-500 py-16"><p>Loading messages...</p></div>
                        </div>
                    </div>
                    <div class="p-4 border-t border-slate-700/50">
                        <div id="chat-form" class="flex items-center gap-2">
                            <textarea id="main-chat-textarea" rows="2" placeholder="Type message, @user, or @all ..." class="flex-grow resize-none"></textarea>
                            <button type="button" id="main-chat-bell-btn" class="btn btn-secondary">Bell</button>
                            <button type="button" id="main-chat-send-btn" class="btn btn-primary">Send</button>
                        </div>
                    </div>
                </div>
            </div>

