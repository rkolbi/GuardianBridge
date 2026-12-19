<?php if (!defined('GB_MAP')) { http_response_code(404); exit; } // part of map.php: not served on its own ?>
            <div id="help-content" class="tab-content" style="display: none;">
                <div class="card p-6 md:p-8 text-slate-300 space-y-6 help-content">
                    <?php
                        $help_file = '/opt/GuardianBridge/Docs/help_about.html';
                        if (file_exists($help_file)) {
                            $gb_help = (string)file_get_contents($help_file);
                            if (!gb_stock_enabled()) {  // Community Stock turned off: not described either
                                $gb_help = preg_replace('#\s*<li data-feature="stock">.*?</li>#s', '', $gb_help);
                            }
                            echo $gb_help;
                        } else {
                            echo '<p class="text-red-400">Error: help_about.html file not found at: /opt/GuardianBridge/Docs/help_about.html.</p>';
                        }
                    ?>
                </div>
            </div>
            
