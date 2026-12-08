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
    $action = $request['action'] ?? null;
    if ($action === 'create-customer' || $action === 'create-reseller') {
        $username = $request[$action === 'create-customer' ? 'customer' : 'reseller'] ?? null;
        $password = $request['password'] ?? null;
        if (!is_string($username) || !is_string($password) || $password === '') {
            throw new InvalidArgumentException('Credential email requires a new account and password.');
        }
        $html = static fn(string $value): string => htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        return ['to' => $recipient, 'subject' => 'Hestia account credentials',
            'body' => "Hestia panel credentials\n" .
                'Username: ' . $html($username) . "\n" .
                'Password: ' . $html($password)];
    }
    if ($action !== 'resource-change') {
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

/** Refuse to email a password when the backend did not confirm the intended account. */
function reseller_credential_email_matches(array $request, array $result): bool {
    $action = $request['action'] ?? null;
    if ($action === 'create-customer' || $action === 'create-reseller') {
        $field = $action === 'create-customer' ? 'customer' : 'reseller';
        return is_string($request[$field] ?? null) &&
            ($result[$field] ?? null) === $request[$field];
    }
    return $action === 'resource-change' &&
        ($result['customer'] ?? null) === ($request['customer'] ?? null) &&
        ($result['kind'] ?? null) === ($request['kind'] ?? null);
}
