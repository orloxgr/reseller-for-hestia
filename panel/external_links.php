<?php
declare(strict_types=1);

function reseller_for_hestia_valid_domain(mixed $domain): bool {
    return is_string($domain) &&
        preg_match('/^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/D',
                   $domain) === 1;
}

function reseller_for_hestia_site_url(mixed $domain): ?string {
    return reseller_for_hestia_valid_domain($domain) ? 'http://' . $domain . '/' : null;
}

function reseller_for_hestia_stats_url(mixed $domain, mixed $stats, mixed $ssl): ?string {
    if (!reseller_for_hestia_valid_domain($domain) || !is_string($stats) || $stats === '' ||
        $stats === 'no') return null;
    return ($ssl === 'yes' ? 'https://' : 'http://') . $domain . '/vstats/';
}

function reseller_for_hestia_webmail_url(mixed $domain, mixed $client, mixed $alias): ?string {
    if (!reseller_for_hestia_valid_domain($domain) || !is_string($client) ||
        in_array($client, ['', 'no', 'none'], true)) return null;
    if ($alias === '') $alias = 'webmail';
    if (!is_string($alias) ||
        preg_match('/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/D', $alias) !== 1) return null;
    return 'https://' . $alias . '.' . $domain . '/';
}

function reseller_for_hestia_webmail_account_url(
    mixed $domain, mixed $account, mixed $client, mixed $alias
): ?string {
    $base = reseller_for_hestia_webmail_url($domain, $client, $alias);
    if ($base === null || !is_string($account) ||
        preg_match('/^[A-Za-z0-9](?:[A-Za-z0-9._+-]{0,62}[A-Za-z0-9])?$/D', $account) !== 1) {
        return null;
    }
    return $base . '?_user=' . rawurlencode($account . '@' . $domain);
}
