<?php
// Sunrise/sunset and moonrise/moonset for MAP and MOP, from data/sun_moon.json (the U.S. Naval
// Observatory yearly tables in Universal Time that weather_fetcher.py keeps; see sun_moon.py).
require_once __DIR__ . '/weather_alerts.php';   // gb_wx_local_tz(): the computer's time zone

/**
 * The day's events in local time: [['Sunrise', '7:20 AM'], ['Sunset', '4:35 PM'],
 * ['Moonrise', '12:30 PM'], ['Moonset', '1:50 AM']] (always rise, then set), or [] when the
 * tables do not cover the day. A missing moon event means the moon does not rise or set that day.
 */
function gb_sun_moon_items($data_dir, $day = null) {
    $raw = @file_get_contents($data_dir . '/sun_moon.json');
    $cache = $raw !== false ? json_decode($raw, true) : null;
    $years = is_array($cache) && is_array($cache['years'] ?? null) ? $cache['years'] : [];
    $tz = gb_wx_local_tz();
    $day = $day ?: (new DateTime('now', $tz))->format('Y-m-d');
    $local = DateTime::createFromFormat('!Y-m-d', $day, $tz);
    if (!$local) {
        return [];
    }
    $utc = new DateTimeZone('UTC');
    $found = ['Sunrise' => null, 'Sunset' => null, 'Moonrise' => null, 'Moonset' => null];
    foreach ([-1, 0, 1] as $shift) {   // a local day spans parts of up to three UT days
        $d = DateTime::createFromFormat('!Y-m-d', $day, $utc)->modify("$shift day");
        $table = $years[$d->format('Y')] ?? null;
        if (!is_array($table)) {
            return [];   // not downloaded (yet): show nothing rather than half
        }
        foreach (['sun' => ['Sunrise', 'Sunset'], 'moon' => ['Moonrise', 'Moonset']] as $kind => $names) {
            $pair = $table[$kind][$d->format('m-d')] ?? null;
            if (!is_array($pair)) {
                continue;
            }
            foreach ($names as $i => $name) {
                $t = $pair[$i] ?? null;
                if (!is_string($t) || !preg_match('/^([01]\d|2[0-3])([0-5]\d)$/', $t, $m)) {
                    continue;
                }
                $at = (clone $d)->setTime((int)$m[1], (int)$m[2])->setTimezone($tz);
                if ($at->format('Y-m-d') === $day && ($found[$name] === null || $at < $found[$name])) {
                    $found[$name] = $at;
                }
            }
        }
    }
    $items = [];
    foreach (['Sunrise', 'Sunset', 'Moonrise', 'Moonset'] as $name) {
        if ($found[$name]) {
            $items[] = [$name, $found[$name]->format('g:i A')];
        }
    }
    return $items;
}

/** One line for the panels: "Sunrise 7:20 AM · Sunset 4:35 PM · Moonrise 12:30 PM · Moonset 1:50 AM". */
function gb_sun_moon_line($items) {
    return implode(' · ', array_map(fn($i) => $i[0] . ' ' . $i[1], $items));
}
