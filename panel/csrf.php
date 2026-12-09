<?php
declare(strict_types=1);

function reseller_for_hestia_valid_csrf_token($expected, $supplied): bool {
    return is_string($expected) && $expected !== '' &&
        is_string($supplied) && $supplied !== '' &&
        hash_equals($expected, $supplied);
}
