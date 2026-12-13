<?php
// Upload size limits for MAP forms (backup restore), in words an operator can act on.
// Library only: defines functions, outputs nothing.

/** A php.ini size such as "2M", "512K", "1G" or "8388608" in bytes; 0 means no limit. */
function gb_ini_bytes($value) {
    $value = trim((string)$value);
    if ($value === '') {
        return 0;
    }
    $number = (float)$value;
    switch (strtolower(substr($value, -1))) {
        case 'g': $number *= 1024;  // fall through
        case 'm': $number *= 1024;  // fall through
        case 'k': $number *= 1024;
    }
    return max(0, (int)$number);
}

/** The largest file one upload can carry: the smaller of upload_max_filesize and post_max_size. */
function gb_upload_limit_bytes($upload_max = null, $post_max = null) {
    $limits = array_filter([
        gb_ini_bytes($upload_max ?? ini_get('upload_max_filesize')),
        gb_ini_bytes($post_max ?? ini_get('post_max_size')),
    ]);
    return $limits ? min($limits) : 0;
}

function gb_format_bytes($bytes) {
    $bytes = (int)$bytes;
    if ($bytes >= 1048576) {
        return rtrim(rtrim(number_format($bytes / 1048576, 1, '.', ''), '0'), '.') . ' MB';
    }
    if ($bytes >= 1024) {
        return round($bytes / 1024) . ' KB';
    }
    return $bytes . ' bytes';
}

/** Plain-text reason for a failed upload (PHP's UPLOAD_ERR_* code). */
function gb_upload_error_text($code, $limit_bytes = null) {
    $limit = gb_format_bytes($limit_bytes ?? gb_upload_limit_bytes());
    switch ((int)$code) {
        case UPLOAD_ERR_INI_SIZE:
        case UPLOAD_ERR_FORM_SIZE:
            return "The file is larger than the {$limit} upload limit. Copy it into /opt/GuardianBridge/AutoBackUp on the gateway and pick it from the list instead.";
        case UPLOAD_ERR_PARTIAL:
            return "The file only partly arrived. Please try the upload again.";
        case UPLOAD_ERR_NO_TMP_DIR:
        case UPLOAD_ERR_CANT_WRITE:
        case UPLOAD_ERR_EXTENSION:
            return "The gateway could not store the uploaded file (upload error {$code}). Check free disk space, then try again.";
        default:
            return "The file failed to upload (upload error {$code}).";
    }
}

/** True when a POST was thrown away by PHP because it is larger than post_max_size. */
function gb_post_too_large($server, $post, $files, $post_max = null) {
    $limit = gb_ini_bytes($post_max ?? ini_get('post_max_size'));
    $length = (int)($server['CONTENT_LENGTH'] ?? 0);
    return ($server['REQUEST_METHOD'] ?? '') === 'POST' && empty($post) && empty($files)
        && $limit > 0 && $length > $limit;
}
