<?php
// GuardianBridge - gb_live.php
// Live cards: MAP and MOP fetch their own page with ?gb_live=<tab> to get the current HTML of one
// tab, rendered by the same templates as the full page, and replace the cards marked
// data-gb-live that changed (see gb_live.js). Read-only: the request changes nothing, does not
// consume the page's one-time result message, and releases the session lock before rendering.

/** The tab or panel asked for by a live request, or '' for a normal page view. */
function gb_live_requested() {
    if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'GET' || !isset($_GET['gb_live'])) {
        return '';
    }
    $tab = (string)$_GET['gb_live'];
    return preg_match('/^[a-z][a-z-]{0,30}$/', $tab) ? $tab : 'invalid';
}

/** A live request from a browser whose sign-in has ended: answer 403, never the sign-in page. */
function gb_live_refuse_logged_out() {
    http_response_code(403);
    header('Content-Type: text/plain; charset=utf-8');
    header('Cache-Control: no-store');
    echo 'Authentication required.';
    exit;
}

/** Send the rendered tab, or 304 when the browser already has exactly this HTML. */
function gb_live_send($html) {
    $etag = '"' . sha1($html) . '"';
    header('Cache-Control: no-store');
    header('ETag: ' . $etag);
    header('X-Robots-Tag: noindex');
    $sent = trim((string)($_SERVER['HTTP_IF_NONE_MATCH'] ?? ''));
    if ($sent !== '' && $sent === $etag) {
        http_response_code(304);
        exit;
    }
    header('Content-Type: text/html; charset=utf-8');
    echo $html;
    exit;
}
