<?php
// GuardianBridge - NOAA Weather Radio channels and stations for MAP (Radio > NOAA Weather Radio receiver and
// the offline station listing, map.php?view=nwr_stations). The frequency rules match
// noaa_same_receiver.py; the station list is nwr_stations.py's (weather.gov station listing).

const GB_NWR_LISTING_URL = 'https://www.weather.gov/nwr/station_listing';
const GB_NWR_MAX_FINE_TUNE = 0.010;  // MHz; manual frequencies may be bumped in 0.001 steps up to this

function gb_nwr_channels() {
    return ['162.400' => 'WX2', '162.425' => 'WX4', '162.450' => 'WX5', '162.475' => 'WX3',
            '162.500' => 'WX6', '162.525' => 'WX7', '162.550' => 'WX1'];
}

/** The NOAA channel ('162.475') nearest to a frequency, or '' for nonsense. */
function gb_nwr_nearest_channel($freq) {
    if (!is_numeric($freq) || floatval($freq) <= 162.3 || floatval($freq) >= 162.65) {
        return '';
    }
    $best = '';
    foreach (array_keys(gb_nwr_channels()) as $ch) {
        if ($best === '' || abs(floatval($freq) - floatval($ch)) < abs(floatval($freq) - floatval($best))) {
            $best = $ch;
        }
    }
    return $best;
}

/** A manual frequency as saved ('162.476'), or '' if it is not on or near a NOAA channel.
 * Three decimals are taken exactly (fine-tuned); shorthand like '162.47' means the channel. */
function gb_nwr_parse_frequency($raw) {
    $raw = trim((string)$raw);
    if ($raw === '' || !is_numeric($raw)) {
        return '';
    }
    $freq = round(floatval($raw), 3);
    $ch = gb_nwr_nearest_channel($freq);
    if ($ch === '' || abs($freq - floatval($ch)) > GB_NWR_MAX_FINE_TUNE + 1e-9) {
        return '';
    }
    $decimals = strpos($raw, '.') === false ? 0 : strlen(substr($raw, strpos($raw, '.') + 1));
    if ($decimals < 3) {
        return abs($freq - floatval($ch)) < 0.0051 ? $ch : '';
    }
    return number_format($freq, 3, '.', '');
}

/** '162.475 MHz (WX3)' or '162.477 MHz (WX3 +0.002)'. */
function gb_nwr_channel_label($freq) {
    $ch = gb_nwr_nearest_channel($freq);
    if ($ch === '') {
        return (string)$freq . ' MHz';
    }
    $offset = round(floatval($freq) - floatval($ch), 3);
    return number_format(floatval($freq), 3, '.', '') . ' MHz (' . gb_nwr_channels()[$ch]
        . ($offset != 0 ? ' ' . sprintf('%+.3f', $offset) : '') . ')';
}

/** The station list (data/nwr_stations.json, else the copy shipped with GuardianBridge), or null. */
function gb_nwr_doc($base_dir) {
    static $cache = [];
    if (array_key_exists($base_dir, $cache)) {
        return $cache[$base_dir];
    }
    foreach ([$base_dir . '/data/nwr_stations.json', $base_dir . '/nwr_stations.json'] as $path) {
        $raw = @file_get_contents($path);
        $doc = is_string($raw) ? json_decode($raw, true) : null;
        if (is_array($doc) && is_array($doc['stations'] ?? null) && count($doc['stations']) >= 500) {
            return $cache[$base_dir] = $doc;
        }
    }
    return $cache[$base_dir] = null;
}

function gb_nwr_distance_miles($lat1, $lon1, $lat2, $lon2) {
    $p1 = deg2rad($lat1); $p2 = deg2rad($lat2);
    $a = sin(($p2 - $p1) / 2) ** 2 + cos($p1) * cos($p2) * sin(deg2rad($lon2 - $lon1) / 2) ** 2;
    return 2 * 3958.8 * asin(min(1.0, sqrt($a)));
}

function gb_nwr_bearing($lat1, $lon1, $lat2, $lon2) {
    $y = sin(deg2rad($lon2 - $lon1)) * cos(deg2rad($lat2));
    $x = cos(deg2rad($lat1)) * sin(deg2rad($lat2)) - sin(deg2rad($lat1)) * cos(deg2rad($lat2)) * cos(deg2rad($lon2 - $lon1));
    $deg = fmod(rad2deg(atan2($y, $x)) + 360, 360);
    return ['N', 'NE', 'E', 'SE', 'S', 'SW', 'W', 'NW'][intval(round($deg / 45)) % 8];
}

/** Stations nearest to a point: [['miles' => .., 'dir' => 'SW', 'station' => [...]], ...]. */
function gb_nwr_nearest($stations, $lat, $lon, $limit = 8, $freq = '') {
    $out = [];
    foreach ((array)$stations as $s) {
        if (!isset($s['lat'], $s['lon']) || $s['lat'] === null || ($freq !== '' && ($s['freq'] ?? '') !== $freq)) {
            continue;
        }
        $out[] = ['miles' => gb_nwr_distance_miles($lat, $lon, $s['lat'], $s['lon']),
                  'dir' => gb_nwr_bearing($lat, $lon, $s['lat'], $s['lon']), 'station' => $s];
    }
    usort($out, function ($a, $b) { return $a['miles'] <=> $b['miles']; });
    return array_slice($out, 0, $limit);
}

/** The two sections of the NWS station listing page. */
function gb_nwr_sections() {
    return [
        'U.S. States' => ['AL' => 'Alabama', 'AK' => 'Alaska', 'AZ' => 'Arizona', 'AR' => 'Arkansas', 'CA' => 'California',
            'CO' => 'Colorado', 'CT' => 'Connecticut', 'DE' => 'Delaware', 'FL' => 'Florida', 'GA' => 'Georgia', 'HI' => 'Hawaii',
            'ID' => 'Idaho', 'IL' => 'Illinois', 'IN' => 'Indiana', 'IA' => 'Iowa', 'KS' => 'Kansas', 'KY' => 'Kentucky',
            'LA' => 'Louisiana', 'ME' => 'Maine', 'MD' => 'Maryland', 'MA' => 'Massachusetts', 'MI' => 'Michigan',
            'MN' => 'Minnesota', 'MS' => 'Mississippi', 'MO' => 'Missouri', 'MT' => 'Montana', 'NE' => 'Nebraska',
            'NV' => 'Nevada', 'NH' => 'New Hampshire', 'NJ' => 'New Jersey', 'NM' => 'New Mexico', 'NY' => 'New York',
            'NC' => 'North Carolina', 'ND' => 'North Dakota', 'OH' => 'Ohio', 'OK' => 'Oklahoma', 'OR' => 'Oregon',
            'PA' => 'Pennsylvania', 'RI' => 'Rhode Island', 'SC' => 'South Carolina', 'SD' => 'South Dakota',
            'TN' => 'Tennessee', 'TX' => 'Texas', 'UT' => 'Utah', 'VT' => 'Vermont', 'VA' => 'Virginia',
            'WA' => 'Washington', 'WV' => 'West Virginia', 'WI' => 'Wisconsin', 'WY' => 'Wyoming'],
        'U.S. Districts and Territories' => ['DC' => 'District of Columbia', 'GU' => 'Guam', 'MP' => 'Northern Mariana Islands',
            'PR' => 'Puerto Rico', 'VI' => 'Virgin Islands', 'AS' => 'American Samoa'],
    ];
}

/** 'Howell MO 029091', 'Arapahoe (western) CO 408005' (the NWS remark 'ALL' adds nothing). */
function gb_nwr_county_label($c, $with_code = true) {
    $remark = strtolower(trim((string)($c['remarks'] ?? '')));
    return ($c['county'] ?? '') . ($remark !== '' && $remark !== 'all' ? ' (' . $remark . ')' : '') . ' ' . ($c['st'] ?? '')
        . ($with_code ? ' ' . ($c['same'] ?? '') : '');
}

function gb_nwr_status_class($status) {
    $status = strtoupper((string)$status);
    return $status === 'NORMAL' ? 'ok' : ($status === 'DEGRADED' ? 'warn' : 'bad');
}
