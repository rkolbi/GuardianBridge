<?php
/**
 * Active weather alerts for the panels: NWS (internet) and NOAA Weather Radio (RTL-SDR).
 *
 * Same rules as the dispatcher (dispatcher/weather.py load_active_alerts / _prefer_nws), so the
 * panel shows exactly the alerts members are being sent: an alert is over at its "expires"
 * time (or "ends" if it has no "expires"); a radio alert that NWS also reports (same event, areas and issue minute)
 * is shown once, with the NWS wording.
 */

if (!function_exists('gb_active_weather_alerts')) {

function gb_wx_read_alert_file($path) {
    if (!is_file($path)) {
        return null;
    }
    $fh = @fopen($path, 'r');
    if (!$fh) {
        return null;
    }
    $raw = '';
    if (flock($fh, LOCK_SH)) {
        $raw = stream_get_contents($fh);
        flock($fh, LOCK_UN);
    }
    fclose($fh);
    $data = json_decode((string)$raw, true);
    return is_array($data) ? $data : null;
}

/** date() in the gateway's own time zone. PHP's default is often UTC, which would put
    welfare times and printed reports hours off the clocks people are using. */
function gb_local_date($format, $ts = null) {
    $dt = new DateTime('@' . intval($ts === null ? time() : $ts));
    $dt->setTimezone(gb_wx_local_tz());
    return $dt->format($format);
}

/** The gateway's own time zone (as the dispatcher uses), not PHP's default (often UTC). */
function gb_wx_local_tz() {
    static $tz = null;
    if ($tz !== null) {
        return $tz;
    }
    $name = is_readable('/etc/timezone') ? trim((string)@file_get_contents('/etc/timezone')) : '';
    if ($name === '' && is_link('/etc/localtime')) {
        $target = (string)@readlink('/etc/localtime');
        $pos = strpos($target, 'zoneinfo/');
        $name = $pos !== false ? substr($target, $pos + 9) : '';
    }
    try {
        $tz = new DateTimeZone($name !== '' ? $name : date_default_timezone_get());
    } catch (Exception $e) {
        $tz = new DateTimeZone(date_default_timezone_get());
    }
    return $tz;
}

function gb_wx_format($ts, $pattern) {
    return (new DateTime('@' . $ts))->setTimezone(gb_wx_local_tz())->format($pattern);
}

function gb_wx_time($value) {
    if (!is_string($value) || trim($value) === '') {
        return null;
    }
    $ts = strtotime($value);
    return $ts === false ? null : $ts;
}

function gb_wx_match_key($alert) {
    $codes = $alert['locations'] ?? null;
    $issued = $alert['issued'] ?? $alert['sent'] ?? null;
    $event = strtolower(trim((string)($alert['event'] ?? '')));
    if ($event === '' || !is_array($codes) || !$codes || !is_string($issued)
        || !preg_match('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/D', $issued)) {
        return null;
    }
    foreach ($codes as $code) {
        if (!is_string($code) || !preg_match('/^[0-9]{6}$/D', $code)) {
            return null;
        }
    }
    $time = gb_wx_time($issued);
    if ($time === null) {
        return null;
    }
    sort($codes, SORT_STRING);
    return $event . '|' . intdiv($time, 60) . '|' . implode(',', array_unique($codes));
}

/**
 * Returns ['alerts' => [...], 'nws_age_min' => int|null]. Each alert: headline, event,
 * severity, source, until (display text or ''), level (bad|warn|info).
 */
function gb_active_weather_alerts($data_dir, $now = null) {
    $now = $now ?? time();
    $sources = [
        ['path' => $data_dir . '/nws_alerts.json', 'source' => 'NWS'],
        ['path' => $data_dir . '/same_alerts.json', 'source' => 'NOAA Weather Radio'],
    ];
    $alerts = [];
    $seen = [];
    foreach ($sources as $src) {
        $list = gb_wx_read_alert_file($src['path']);
        if (!is_array($list)) {
            continue;
        }
        foreach ($list as $a) {
            if (!is_array($a) || !isset($a['headline']) || trim((string)$a['headline']) === '') {
                continue;
            }
            $expiry = gb_wx_time($a['expires'] ?? null) ?? gb_wx_time($a['ends'] ?? null);
            if ($expiry !== null && $expiry <= $now) {
                continue;  // over
            }
            $headline = trim((string)$a['headline']);
            if (isset($seen[$headline])) {
                continue;
            }
            $seen[$headline] = true;
            $until_ts = gb_wx_time($a['ends'] ?? null) ?? $expiry;
            $until = '';
            if ($until_ts !== null) {
                $until = gb_wx_format($until_ts, 'Y-m-d') === gb_wx_format($now, 'Y-m-d')
                    ? 'until ' . gb_wx_format($until_ts, 'g:i A T')
                    : 'until ' . gb_wx_format($until_ts, 'D g:i A T');
            }
            $severity = trim((string)($a['severity'] ?? ''));
            $sev = strtolower($severity);
            $issued = gb_wx_time($a['issued'] ?? $a['sent'] ?? null);
            $times = 'issued ' . ($issued === null ? 'unknown' : gb_wx_format($issued, 'D g:i A T'))
                . ' · expires ' . ($expiry === null ? 'unknown' : gb_wx_format($expiry, 'D g:i A T'));
            $alerts[] = [
                'times' => $times,
                'key' => gb_wx_alert_key($src['source'], $a),
                'headline' => $headline,
                'event' => trim((string)($a['event'] ?? '')),
                'severity' => $severity,
                'source' => (string)($a['source'] ?? $src['source']),
                'until' => $until,
                'level' => ($sev === 'extreme' || $sev === 'severe') ? 'bad' : ($sev === 'moderate' ? 'warn' : 'info'),
                '_match' => gb_wx_match_key($a),
                '_rank' => ['extreme' => 0, 'severe' => 1, 'moderate' => 2, 'minor' => 3][$sev] ?? 4,
                '_until' => $until_ts ?? PHP_INT_MAX,
            ];
        }
    }
    // Only suppress radio reports with matching geography and issuance.
    $nws_events = [];
    foreach ($alerts as $a) {
        if ($a['source'] === 'NWS' && $a['_match'] !== null) {
            $nws_events[$a['_match']] = true;
        }
    }
    $alerts = array_values(array_filter($alerts, function ($a) use ($nws_events) {
        return $a['source'] === 'NWS' || $a['_match'] === null || !isset($nws_events[$a['_match']]);
    }));
    usort($alerts, function ($x, $y) {
        return [$x['_rank'], $x['_until'], $x['headline']] <=> [$y['_rank'], $y['_until'], $y['headline']];
    });
    foreach ($alerts as &$a) {
        unset($a['_rank'], $a['_until'], $a['_match']);
    }
    unset($a);
    $nws_file = $data_dir . '/nws_alerts.json';
    $age = is_file($nws_file) ? (int)floor(max(0, $now - filemtime($nws_file)) / 60) : null;
    return ['alerts' => $alerts, 'nws_age_min' => $age];
}

/** A short stable key for one alert (its id, or its headline if it has none), for the details popup. */
function gb_wx_alert_key($source, $a) {
    $id = trim((string)($a['id'] ?? ''));
    return substr(sha1($source . '|' . ($id !== '' ? $id : trim((string)($a['headline'] ?? '')))), 0, 16);
}

/**
 * Everything known about one active alert, for the details popup (api_weather_alert.php).
 * NWS alerts carry the full text; a NOAA Weather Radio (SAME) alert only the event, area,
 * originator and times. Returns null if no active alert has this key.
 */
function gb_weather_alert_detail($data_dir, $key, $now = null) {
    $now = $now ?? time();
    $key = (string)$key;
    if (!preg_match('/^[0-9a-f]{16}$/', $key)) {
        return null;
    }
    $sources = [
        ['path' => $data_dir . '/nws_alerts.json', 'source' => 'NWS'],
        ['path' => $data_dir . '/same_alerts.json', 'source' => 'NOAA Weather Radio'],
    ];
    $str = function ($v, $max = 8000) {
        if (!is_string($v)) {
            return '';
        }
        $v = trim($v);
        return function_exists('mb_substr') ? mb_substr($v, 0, $max, 'UTF-8') : substr($v, 0, $max);
    };
    foreach ($sources as $src) {
        $list = gb_wx_read_alert_file($src['path']);
        if (!is_array($list)) {
            continue;
        }
        foreach ($list as $a) {
            if (!is_array($a) || trim((string)($a['headline'] ?? '')) === '' || gb_wx_alert_key($src['source'], $a) !== $key) {
                continue;
            }
            $expiry = gb_wx_time($a['expires'] ?? null) ?? gb_wx_time($a['ends'] ?? null);
            if ($expiry !== null && $expiry <= $now) {
                return null;  // over
            }
            $ts = function ($field) use ($a) { $t = gb_wx_time($a[$field] ?? null); return $t === null ? null : $t; };
            $is_radio = $src['source'] !== 'NWS';
            $locations = is_array($a['locations'] ?? null) ? array_values(array_filter(array_map('strval', $a['locations']))) : [];
            return [
                'key' => $key,
                'source' => $is_radio ? 'NOAA Weather Radio' : 'NWS',
                'event' => $str($a['event'] ?? '', 200),
                'headline' => $str($a['headline'] ?? '', 500),
                'nws_headline' => $str($a['nws_headline'] ?? '', 500),
                'severity' => $str($a['severity'] ?? '', 40),
                'urgency' => $str($a['urgency'] ?? '', 40),
                'certainty' => $str($a['certainty'] ?? '', 40),
                'response' => $str($a['response'] ?? '', 40),
                'message_type' => $str($a['message_type'] ?? '', 40),
                'status' => $str($a['status'] ?? '', 40),
                'sender' => $str($is_radio ? ($a['originator'] ?? '') : ($a['sender'] ?? ''), 200),
                'station' => $is_radio ? $str($a['sender'] ?? '', 40) : '',
                'area' => $str($is_radio ? ($a['areas'] ?? '') : ($a['area'] ?? ''), 1500),
                'county_codes' => array_slice($locations, 0, 31),
                'description' => $str($a['description'] ?? ''),
                'instruction' => $str($a['instruction'] ?? ''),
                // Unix times: the browser shows them in the viewer's local time.
                'sent' => $ts($is_radio ? 'issued' : 'sent'),
                'effective' => $ts('effective'),
                'onset' => $ts('onset'),
                'expires' => $ts('expires'),
                'ends' => $ts('ends'),
                'full_text' => !$is_radio,
            ];
        }
    }
    return null;
}

/** Inner HTML of #gb-active-alerts (map.php); map_script.php redraws it from the dashboard poll. */
function gb_active_weather_alerts_html($wx) {
    $alerts = $wx['alerts'] ?? [];
    if (!$alerts) {
        return '';
    }
    $h = function ($s) { return htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8'); };
    $out = '<div class="gb-wx-title">Active weather alerts (' . count($alerts) . ')';
    $age = $wx['nws_age_min'] ?? null;
    if ($age !== null && $age > 20) {
        $out .= ' <span class="gb-wx-stale">NWS list last updated ' . $h($age) . ' min ago</span>';
    }
    $out .= '</div><ul>';
    foreach ($alerts as $a) {
        $out .= '<li class="gb-wx gb-wx-' . $h($a['level']) . '" data-wx-alert="' . $h($a['key'] ?? '') . '" role="button" tabindex="0" title="Show the full alert">'
            . '<span class="gb-wx-event">' . $h($a['event'] !== '' ? $a['event'] : 'Alert') . '</span>'
            . ($a['until'] !== '' ? '<span class="gb-wx-until">' . $h($a['until']) . '</span>' : '')
            . '<span class="gb-wx-src">' . $h($a['source']) . '</span>'
            . '<span class="gb-wx-until">' . $h($a['times'] ?? '') . '</span>'
            . '<span class="gb-wx-headline">' . $h($a['headline']) . '</span>'
            . '</li>';
    }
    return $out . '</ul>';
}

}
