<?php
declare(strict_types=1);

/** Prepare an explicitly requested credential email without sending it. */
function reseller_credential_email(array $request, $recipient): ?array {
    if ($recipient === null || $recipient === '') return null;
    if (!is_string($recipient) || strlen($recipient) > 254 ||
        $recipient !== trim($recipient) ||
        !filter_var($recipient, FILTER_VALIDATE_EMAIL)) {
        throw new InvalidArgumentException('Enter a valid recipient email address.');
    }
    if (($request['action'] ?? null) !== 'resource-change') {
        throw new InvalidArgumentException('Credential email is not available for this operation.');
    }
    $kind = $request['kind'] ?? null;
    $operation = $request['operation'] ?? null;
    $customer = $request['customer'] ?? null;
    $password = $request['password'] ?? null;
    if (!is_string($customer) || !is_string($password) || $password === '') {
        throw new InvalidArgumentException('Credential email requires a new password.');
    }
    if ($kind === 'mail-accounts' && in_array($operation, ['add', 'password'], true)) {
        $account = $request['account'] ?? null;
        $domain = $request['domain'] ?? null;
        if (!is_string($account) || !is_string($domain)) {
            throw new InvalidArgumentException('Mail account details are missing.');
        }
        $label = 'Mail account';
        $name = $account . '@' . $domain;
    } elseif ($kind === 'web' && in_array($operation, ['ftp-add', 'ftp-password'], true)) {
        $domain = $request['domain'] ?? null;
        $suffix = $operation === 'ftp-add' ? ($request['ftp_suffix'] ?? null) : null;
        $name = $operation === 'ftp-add' ? $customer . '_' . $suffix : ($request['ftp_user'] ?? null);
        if (!is_string($domain) || !is_string($name) ||
            ($operation === 'ftp-add' && !is_string($suffix))) {
            throw new InvalidArgumentException('FTP account details are missing.');
        }
        $label = 'FTP account for ' . $domain;
    } elseif ($kind === 'db' && $operation === 'add') {
        $database = $request['database'] ?? null;
        $dbuser = $request['dbuser'] ?? null;
        if (!is_string($database) || !is_string($dbuser)) {
            throw new InvalidArgumentException('Database details are missing.');
        }
        $label = 'Database ' . $customer . '_' . $database;
        $name = $customer . '_' . $dbuser;
    } else {
        throw new InvalidArgumentException('Credential email is not available for this operation.');
    }
    $html = static fn(string $value): string => htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    $body = $html($label) . " credentials\n" .
        'Username: ' . $html($name) . "\n" .
        'Password: ' . $html($password);
    return ['to' => $recipient, 'subject' => 'Hestia account credentials', 'body' => $body];
}
