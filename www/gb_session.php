<?php
/**
 * Panel login sessions for MAP, MOP and their data feeds.
 *
 * Debian's session cleanup job deletes PHP sessions after 24 minutes idle, which logged admins
 * out mid-incident. Panel sessions are kept in their own folder (not touched by that job) and
 * expire after GB_SESSION_IDLE_SECONDS without any request. MOP polls every few seconds, so an
 * open operator screen never expires. If the folder is missing, PHP's default is used.
 */
const GB_SESSION_DIR = '/var/lib/guardianbridge/sessions';
const GB_SESSION_IDLE_SECONDS = 12 * 3600;

function gb_session_start() {
    if (session_status() === PHP_SESSION_ACTIVE) {
        return true;
    }
    // Login cookie: not readable by page scripts, not sent on requests from other sites, and
    // only session ids this server issued are accepted. (No "secure" flag: panels run on HTTP.)
    ini_set('session.use_strict_mode', '1');
    ini_set('session.use_only_cookies', '1');
    session_set_cookie_params([
        'lifetime' => 0,
        'path' => '/',
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
    if (is_dir(GB_SESSION_DIR) && is_writable(GB_SESSION_DIR)) {
        ini_set('session.save_path', GB_SESSION_DIR);
        ini_set('session.gc_maxlifetime', (string)GB_SESSION_IDLE_SECONDS);
        ini_set('session.gc_probability', '1');   // PHP removes expired panel sessions itself
        ini_set('session.gc_divisor', '200');
    }
    return session_start();
}
