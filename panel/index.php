<?php
declare(strict_types=1);

// Additional addon route. Hestia files are included for authentication only.
$root = '/usr/local/hestia';
chdir($root . '/web');
$TAB = 'USER';
$panel = new class implements ArrayAccess {
    public function offsetExists(mixed $offset): bool { return true; }
    public function offsetGet(mixed $offset): mixed {
        $name = trim((string) $offset, "'");
        if (!preg_match('/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/D', $name)) {
            return ['SUSPENDED' => 'yes'];
        }
        return get_user_data($name)[$name] ?? ['SUSPENDED' => 'yes'];
    }
    public function offsetSet(mixed $offset, mixed $value): void { throw new LogicException('Read only'); }
    public function offsetUnset(mixed $offset): void { throw new LogicException('Read only'); }
};
require $root . '/web/inc/main.php';
require __DIR__ . '/credential_email.php';
require __DIR__ . '/csrf.php';
require_once __DIR__ . '/external_links.php';
require __DIR__ . '/bulk_resources.php';
header('Cache-Control: no-store, private');
header('X-Robots-Tag: noindex, nofollow');
header('Referrer-Policy: same-origin');

$actor = $_SESSION['user'] ?? '';
if (!is_string($actor) || !preg_match('/^[A-Za-z](?:[A-Za-z0-9_-]{0,28}[A-Za-z0-9])?$/D', $actor) || !empty($_SESSION['look'])) {
    http_response_code(403);
    exit('Reseller access unavailable in this session.');
}
$readOnly = !empty($read_only);
$escape = static fn(mixed $value): string => htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
$validToken = static fn(mixed $supplied): bool =>
    reseller_for_hestia_valid_csrf_token($_SESSION['token'] ?? null, $supplied);

$bridge = static function (array $request) use ($root): array {
    $pipes = [];
    $process = proc_open(
        ['/usr/bin/sudo', '-n', $root . '/bin/v-reseller-hestia'],
        [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
        $pipes,
        null,
        ['PATH' => '/usr/bin:/bin'],
    );
    if (!is_resource($process)) return ['ok' => false, 'error' => 'Addon backend is unavailable.'];
    $input = json_encode($request, JSON_THROW_ON_ERROR);
    for ($offset = 0, $length = strlen($input); $offset < $length;) {
        $written = fwrite($pipes[0], substr($input, $offset));
        if ($written === false || $written === 0) break;
        $offset += $written;
    }
    fclose($pipes[0]);
    $output = '';
    $error = '';
    $open = [1 => $pipes[1], 2 => $pipes[2]];
    foreach ($open as $pipe) stream_set_blocking($pipe, false);
    while ($open) {
        $ready = array_values($open);
        $write = null;
        $except = null;
        if (stream_select($ready, $write, $except, 10) === false) break;
        foreach ($open as $index => $pipe) {
            if (!in_array($pipe, $ready, true)) continue;
            $chunk = fread($pipe, 8192);
            if ($chunk !== false) {
                if ($index === 1) $output .= $chunk;
                else $error .= $chunk;
            }
            if (feof($pipe)) {
                fclose($pipe);
                unset($open[$index]);
            }
        }
        if (strlen($output) > 1024 * 1024 || strlen($error) > 16384) break;
    }
    foreach ($open as $pipe) fclose($pipe);
    proc_close($process);
    $data = json_decode($output, true);
    if (is_array($data) && isset($data['ok']) && is_bool($data['ok'])) return $data;
    return ['ok' => false, 'error' => 'Operation failed. Check Hestia action log.'];
};

$routePath = parse_url((string) ($_SERVER['REQUEST_URI'] ?? ''), PHP_URL_PATH);
if (is_string($routePath) &&
    preg_match('#^/plugins/reseller/fm/([A-Za-z](?:[A-Za-z0-9_-]{0,28}[A-Za-z0-9])?)/$#D',
               $routePath, $filegatorMatch)) {
    $filegatorCustomer = $filegatorMatch[1];
    require __DIR__ . '/filegator.php';
    exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'GET' && ($_GET['format'] ?? '') === 'status') {
    $status = $bridge(['actor' => $actor, 'action' => 'status']);
    if (empty($status['ok'])) {
        http_response_code(403);
        exit;
    }
    header('Content-Type: application/json; charset=utf-8');
    header('X-Content-Type-Options: nosniff');
    echo json_encode(['ok' => true, 'role' => $status['role']], JSON_THROW_ON_ERROR);
    exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'GET' && ($_GET['format'] ?? '') === 'archive-jobs') {
    http_response_code(410);
    exit('The old Files endpoint has been retired.');
}

if ($_SERVER['REQUEST_METHOD'] === 'GET' && ($_GET['format'] ?? '') === 'database-exports') {
    $customer = $_GET['customer'] ?? null;
    $result = is_string($customer)
        ? $bridge(['actor' => $actor, 'action' => 'database-exports', 'customer' => $customer])
        : ['ok' => false, 'error' => 'Invalid customer.'];
    if (empty($result['ok'])) http_response_code(403);
    header('Content-Type: application/json; charset=utf-8');
    header('X-Content-Type-Options: nosniff');
    echo json_encode($result, JSON_THROW_ON_ERROR);
    exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['format'] ?? '') === 'terminal') {
    header('Content-Type: application/json; charset=utf-8');
    header('X-Content-Type-Options: nosniff');
    if ($readOnly || !$validToken($_POST['token'] ?? null)) {
        http_response_code(403);
        exit(json_encode(['ok' => false, 'error' => 'Request token invalid or account is read only.']));
    }
    $action = $_POST['action'] ?? null;
    $customer = $_POST['customer'] ?? null;
    if (!is_string($action) || !in_array($action, ['terminal-status', 'terminal-open',
        'terminal-read', 'terminal-write', 'terminal-resize', 'terminal-close'], true) ||
        !is_string($customer)) {
        http_response_code(400);
        exit(json_encode(['ok' => false, 'error' => 'Invalid terminal request.']));
    }
    $request = ['actor' => $actor, 'action' => $action, 'customer' => $customer];
    if (isset($_POST['terminal_id']) && is_string($_POST['terminal_id']))
        $request['terminal_id'] = $_POST['terminal_id'];
    if (isset($_POST['data']) && is_string($_POST['data']))
        $request['data'] = $_POST['data'];
    foreach (['cursor', 'rows', 'cols'] as $field) {
        if (isset($_POST[$field]) && is_string($_POST[$field]) &&
            strlen($_POST[$field]) <= 12 && ctype_digit($_POST[$field]))
            $request[$field] = (int) $_POST[$field];
    }
    session_write_close();
    $result = $bridge($request);
    echo json_encode($result, JSON_THROW_ON_ERROR);
    exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'fs-download-selected') {
    http_response_code(410);
    exit('The old Files endpoint has been retired.');
}

if ($_SERVER['REQUEST_METHOD'] === 'GET' &&
    (isset($_GET['download']) || isset($_GET['preview']) || isset($_GET['backup_download']) || isset($_GET['database_download']) || isset($_GET['web_log_download']) || isset($_GET['site_download']))) {
    $customer = $_GET['customer'] ?? null;
    $selected = array_intersect_key($_GET, array_flip(['download', 'preview', 'backup_download', 'database_download', 'web_log_download', 'site_download']));
    $mode = array_key_first($selected);
    if ($mode === 'download' || $mode === 'preview') {
        http_response_code(410);
        exit('The old Files endpoint has been retired.');
    }
    $path = $mode !== null ? $selected[$mode] : null;
    if (!is_string($customer) || !is_string($path) || count($selected) !== 1) {
        http_response_code(400);
        exit('Invalid download request.');
    }
    $range = $_SERVER['HTTP_RANGE'] ?? null;
    if ($range !== null && (!is_string($range) || strlen($range) > 80)) {
        http_response_code(416);
        exit('Invalid download range.');
    }
    if ($mode === 'site_download' && $range !== null) {
        http_response_code(416);
        exit('Site downloads do not support byte ranges.');
    }
    if (in_array($mode, ['database_download', 'site_download'], true) &&
        ($readOnly || !$validToken($_GET['token'] ?? null))) {
        http_response_code(403);
        exit('Request token invalid or account is read only.');
    }
    $logType = $_GET['log_type'] ?? null;
    if ($mode === 'web_log_download' && (!is_string($logType) ||
        !in_array($logType, ['access', 'error'], true))) {
        http_response_code(400);
        exit('Invalid web log type.');
    }
    $actions = ['backup_download' => ['--backup-download', 'backup-download', 'backup'],
                'database_download' => ['--database-download', 'database-download', 'database'],
                'web_log_download' => ['--web-log-download', 'web-log-download', 'domain'],
                'site_download' => ['--site-download', 'site-download', 'domain']];
    [$commandMode, $action, $field] = $actions[$mode];
    $pipes = [];
    $process = proc_open(
        ['/usr/bin/sudo', '-n', $root . '/bin/v-reseller-hestia', $commandMode],
        [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
        $pipes, null, ['PATH' => '/usr/bin:/bin'],
    );
    if (!is_resource($process)) {
        http_response_code(503);
        exit('Download service is unavailable.');
    }
    $downloadRequest = ['actor' => $actor, 'action' => $action,
                        'customer' => $customer,
                        $mode === 'database_download' ? 'job_id' : $field => $path];
    if ($mode === 'web_log_download') $downloadRequest['log_type'] = $logType;
    if ($range !== null) $downloadRequest['range'] = $range;
    fwrite($pipes[0], json_encode($downloadRequest, JSON_THROW_ON_ERROR));
    fclose($pipes[0]);
    $head = fgets($pipes[1], 4096);
    $meta = is_string($head) ? json_decode($head, true) : null;
    if (!is_array($meta) || empty($meta['ok']) || !is_int($meta['size'] ?? null) ||
        !is_int($meta['offset'] ?? null) || !is_int($meta['total_size'] ?? null) ||
        $meta['size'] < 0 || $meta['offset'] < 0 || $meta['total_size'] < 0 ||
        $meta['offset'] + $meta['size'] > $meta['total_size']) {
        fclose($pipes[1]);
        fclose($pipes[2]);
        proc_close($process);
        http_response_code(($range !== null && ($meta['error'] ?? '') === 'Invalid download range.') ? 416 : 403);
        exit($escape($meta['error'] ?? 'Download refused.'));
    }
    $filename = in_array($mode, ['database_download', 'web_log_download', 'site_download'], true)
        ? ($meta['filename'] ?? '') : basename($path);
    if ($mode === 'database_download' && (!is_string($filename) ||
        !preg_match('/^[A-Za-z0-9_]{1,63}\.sql\.gz$/D', $filename))) {
        fclose($pipes[1]);
        fclose($pipes[2]);
        proc_close($process);
        exit;
    }
    if ($mode === 'web_log_download' && (!is_string($filename) ||
        $filename !== $path . '.' . $logType . '.log')) {
        fclose($pipes[1]);
        fclose($pipes[2]);
        proc_close($process);
        http_response_code(403);
        exit('Invalid web log download metadata.');
    }
    if ($mode === 'site_download' && (!is_string($filename) ||
        !preg_match('/^' . preg_quote($customer . '_' . $path . '_', '/') .
                    '[0-9]{4}-[0-9]{2}-[0-9]{2}_[0-9]{2}-[0-9]{2}-[0-9]{2}\\.zip$/D', $filename))) {
        fclose($pipes[1]);
        fclose($pipes[2]);
        proc_close($process);
        http_response_code(403);
        exit('Invalid site download metadata.');
    }
    header('Content-Type: ' . ($mode === 'database_download' ? 'application/gzip' :
        ($mode === 'site_download' ? 'application/zip' : 'application/octet-stream')));
    header('X-Content-Type-Options: nosniff');
    if ($mode !== 'site_download') header('Accept-Ranges: bytes');
    if ($range !== null) {
        http_response_code(206);
        header('Content-Range: bytes ' . $meta['offset'] . '-' .
               ($meta['offset'] + $meta['size'] - 1) . '/' . $meta['total_size']);
    }
    header('Content-Length: ' . $meta['size']);
    header('Content-Disposition: attachment; filename="download"; filename*=UTF-8\'\'' . rawurlencode($filename));
    while (!feof($pipes[1])) {
        $chunk = fread($pipes[1], 65536);
        if ($chunk === false) break;
        echo $chunk;
        flush();
    }
    fclose($pipes[1]);
    fclose($pipes[2]);
    proc_close($process);
    exit;
}

$message = '';
$failure = '';
$twofaSetup = null;
$apiSecret = null;
$certificateSecret = null;
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if ($readOnly || !$validToken($_POST['token'] ?? null)) {
        http_response_code(403);
        exit('Request token invalid or account is read only.');
    }
    $action = $_POST['action'] ?? '';
    if (!is_string($action)) {
        http_response_code(400);
        exit('Invalid operation.');
    }
    if (str_starts_with($action, 'fs-')) {
        http_response_code(410);
        exit('The old Files endpoint has been retired.');
    }
    $request = ['actor' => $actor, 'action' => $action];
    foreach (['reseller', 'customer', 'username', 'resolution', 'password', 'email', 'panel_package', 'name', 'package', 'language', 'theme', 'confirm', 'target_folder', 'create_dns', 'create_mail', 'sync_dns', 'dnssec', 'antispam', 'antivirus', 'dkim', 'reject', 'relay_enabled',
              'job', 'minute', 'hour', 'day', 'month', 'weekday', 'command', 'kind', 'operation',
              'domain', 'app', 'ip', 'ns1', 'ns2', 'ns3', 'ns4', 'ns5', 'ns6', 'ns7', 'ns8', 'template', 'ttl', 'soa', 'exp', 'status', 'alias', 'forward', 'redirect', 'http_code', 'log_type', 'record', 'record_type', 'value', 'priority', 'record_id', 'new_record_id', 'target_domain', 'subdirectory',
              'account', 'quota', 'aliases', 'forwards', 'discard_all', 'forward_only', 'database', 'dbuser', 'backup', 'snapshot', 'component', 'object', 'notification_id', 'exclude_web', 'exclude_dns', 'exclude_mail', 'exclude_db', 'exclude_cron', 'exclude_user', 'ftp_suffix', 'ftp_user', 'ftp_path', 'stats_user', 'ssh_key', 'key_id',
              'destination', 'path', 'content', 'mode', 'message', 'certificate', 'private_key', 'ca_certificate', 'webmail', 'key_algo', 'relay_host', 'relay_port', 'relay_user', 'relay_password', 'db_target', 'charset', 'stats_system', 'fastcgi_duration', 'enabled', 'login_ips', 'access_key', 'api_comment', 'proxy_extensions', 'selector', 'sort_order'] as $field) {
        if (isset($_POST[$field]) && is_string($_POST[$field])) $request[$field] = $_POST[$field];
    }
    if (isset($_POST['allowed_packages']) && is_array($_POST['allowed_packages'])) {
        $request['allowed_packages'] = array_values(array_filter($_POST['allowed_packages'], 'is_string'));
    }
    if (isset($_POST['le_aliases']) && is_array($_POST['le_aliases'])) {
        $request['le_aliases'] = array_values($_POST['le_aliases']);
    }
    if (isset($_POST['api_permissions']) && is_array($_POST['api_permissions'])) {
        $request['api_permissions'] = array_values($_POST['api_permissions']);
    }
    if ($action === 'resource-change' && ($request['kind'] ?? '') === 'backup' &&
        ($request['operation'] ?? '') === 'restore-selected') {
        $selected = $_POST['selected'] ?? null;
        if (!is_array($selected) || count($selected) < 1 || count($selected) > 100 ||
            count(array_filter($selected, 'is_string')) !== count($selected)) {
            $failure = 'Select between 1 and 100 backup components.';
        } else {
            $request['selected'] = array_values($selected);
        }
    }
    if ($action === 'resource-change' && ($request['kind'] ?? '') === 'quick-app') {
        $options = $_POST['app_options'] ?? null;
        if (!is_array($options) || count($options) > 50 ||
            count(array_filter($options, 'is_string')) !== count($options)) {
            $failure = 'Invalid application options.';
        } else {
            $request['app_options'] = json_encode($options, JSON_THROW_ON_ERROR);
        }
    }
    if (isset($_POST['max_users']) && is_string($_POST['max_users']) && ctype_digit($_POST['max_users'])) {
        $request['max_users'] = (int) $_POST['max_users'];
    }
    $credentialEmail = null;
    try {
        $credentialEmail = reseller_credential_email($request, $_POST['credential_email'] ?? null);
    } catch (InvalidArgumentException $exception) {
        $failure = $exception->getMessage();
    }
    if ($action === 'database-sso') {
        $request['client_ip'] = (string) ($_SESSION['user_combined_ip'] ?? '');
    }
    $bulkCustomerHandled = $action === 'bulk-customer-state';
    $bulkResourceHandled = $action === 'bulk-resource-state';
    $bulkHandled = $bulkCustomerHandled || $bulkResourceHandled;
    if ($bulkCustomerHandled && $failure === '') {
        $selected = $_POST['selected_customers'] ?? null;
        $operation = $_POST['bulk_operation'] ?? null;
        if (!is_array($selected) || !array_is_list($selected) ||
            count($selected) < 1 || count($selected) > 20 ||
            count(array_filter($selected, 'is_string')) !== count($selected) ||
            count(array_unique($selected)) !== count($selected) ||
            !in_array($operation, ['suspend', 'unsuspend'], true)) {
            $failure = 'Select 1–20 distinct customers and an action.';
        } else {
            $inventory = $bridge(['actor' => $actor, 'action' => 'inventory']);
            $owned = [];
            if (!empty($inventory['ok']) && ($inventory['role'] ?? null) === 'reseller') {
                foreach (($inventory['customers'] ?? []) as $row) {
                    if (is_array($row) && ($row['status'] ?? null) === 'active' &&
                        is_string($row['username'] ?? null)) $owned[$row['username']] = true;
                }
            }
            if (!$owned || count(array_diff($selected, array_keys($owned))) > 0) {
                $failure = 'Selected customer access changed. Refresh the list.';
            } else {
                $succeeded = [];
                $failed = [];
                foreach ($selected as $username) {
                    $changed = $bridge(['actor' => $actor, 'action' => $operation,
                                        'customer' => $username]);
                    if (!empty($changed['ok']) && ($changed['customer'] ?? null) === $username) {
                        $succeeded[] = $username;
                    } else {
                        $failed[] = $username;
                    }
                }
                $message = count($succeeded) . (count($succeeded) === 1
                    ? ' customer account updated.' : ' customer accounts updated.');
                if ($failed) $failure = 'Could not update: ' . implode(', ', $failed) . '. Refresh the list.';
            }
        }
    }
    if ($bulkResourceHandled && $failure === '') {
        $bulkResult = reseller_bulk_resources($_GET, $_POST, $actor, $bridge);
        $message = $bulkResult['message'];
        $failure = $bulkResult['failure'];
    }
    if ($failure === '' && !$bulkHandled) {
        $result = $bridge($request);
        if (!empty($result['ok'])) {
            if ($action === 'database-sso') {
                $alias = (string) ($_SESSION['DB_PMA_ALIAS'] ?? 'phpmyadmin');
                if (!preg_match('/^[A-Za-z0-9_-]{1,64}$/D', $alias)) $alias = 'phpmyadmin';
                $panelHost = $_SERVER['HTTP_HOST'] ?? '';
                $panelHost = is_string($panelHost) ? preg_replace('/:[0-9]{1,5}$/D', '', $panelHost) : '';
                if (($result['customer'] ?? null) !== ($request['customer'] ?? null) ||
                    ($result['database'] ?? null) !== ($request['database'] ?? null) ||
                    !is_string($panelHost) || !filter_var($panelHost, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME) ||
                    !str_contains($panelHost, '.') || filter_var($panelHost, FILTER_VALIDATE_IP) ||
                    !is_string($result['host'] ?? null) ||
                    !preg_match('/^[A-Za-z0-9._:-]{1,253}$/D', $result['host']) ||
                    !is_int($result['exp'] ?? null) ||
                    !is_string($result['hestia_token'] ?? null) ||
                    !preg_match('/^[a-f0-9]{64}$/D', $result['hestia_token'])) {
                    http_response_code(502);
                    exit('Invalid phpMyAdmin sign-in response.');
                }
                $query = http_build_query(['host' => $result['host'],
                    'database' => $result['database'], 'user' => $result['customer'],
                    'exp' => $result['exp'], 'hestia_token' => $result['hestia_token']],
                    '', '&', PHP_QUERY_RFC3986);
                header('Location: https://' . $panelHost . '/' . $alias . '/hestia-sso.php?' . $query, true, 303);
                exit;
            }
            $message = isset($result['job_id'])
                ? 'Database export started. Its status appears below.' : 'Operation completed.';
            if ($credentialEmail !== null) {
                if (!reseller_credential_email_matches($request, $result)) {
                    http_response_code(502);
                    exit('Invalid credential email operation response.');
                }
                $hostname = get_hostname();
                $from = (string) ($_SESSION['FROM_EMAIL'] ?? '');
                if (!filter_var($from, FILTER_VALIDATE_EMAIL)) $from = 'noreply@' . $hostname;
                $fromName = (string) ($_SESSION['FROM_NAME'] ?? $_SESSION['APP_NAME'] ?? 'Hestia');
                try {
                    send_email($credentialEmail['to'], $credentialEmail['subject'],
                               $credentialEmail['body'], $from, $fromName);
                    $message = 'Operation completed. Credential email requested; check the recipient inbox.';
                } catch (Throwable $exception) {
                    $message = 'Operation completed, but the credential email could not be submitted.';
                }
            }
            if ($action === 'resource-change' && ($request['kind'] ?? '') === 'backup-incremental' &&
                in_array($request['operation'] ?? '', ['create', 'restore', 'restore-item', 'restore-file'], true)) {
                $message = 'Restic task scheduled in Hestia\'s backup queue. Check the result after the queue runs.';
            }
            if ($action === 'resource-change' && ($request['kind'] ?? '') === 'backup' &&
                in_array($request['operation'] ?? '', ['create', 'restore', 'restore-item', 'restore-selected', 'fetch'], true)) {
                $message = 'Backup task scheduled in Hestia\'s queue. Check its result after the queue runs.';
            }
            if ($action === 'account-change' &&
                in_array($request['operation'] ?? '', ['twofa-enable', 'twofa-show'], true) &&
                ($result['customer'] ?? null) === ($_GET['customer'] ?? null) &&
                is_array($result['twofa_setup'] ?? null)) {
                $twofaSetup = $result['twofa_setup'];
            }
            if (in_array($action, ['api-create', 'api-show'], true) &&
                ($result['customer'] ?? null) === ($_GET['customer'] ?? null) &&
                is_array($result['api_secret'] ?? null)) {
                $apiSecret = $result['api_secret'];
            }
            if ($action === 'certificate-show' &&
                ($result['customer'] ?? null) === ($_GET['customer'] ?? null) &&
                ($result['domain'] ?? null) === ($_GET['domain'] ?? null) &&
                ($result['kind'] ?? null) === ($request['kind'] ?? null) &&
                ($_GET['view'] ?? null) === (($request['kind'] ?? '') === 'web' ? 'web-domain' : 'mail-domain') &&
                is_array($result['certificate_secret'] ?? null)) {
                $certificateSecret = $result['certificate_secret'];
            }
        }
        else $failure = (string) ($result['error'] ?? 'Operation refused.');
    }
} elseif ($_SERVER['REQUEST_METHOD'] !== 'GET') {
    http_response_code(405);
    exit('Method not supported.');
}

$state = $bridge(['actor' => $actor, 'action' => 'inventory']);
if (empty($state['ok'])) {
    http_response_code(403);
    exit($escape($state['error'] ?? 'Reseller access unavailable.'));
}
$token = (string) ($_SESSION['token'] ?? '');
$role = $state['role'] ?? '';
$packages = $state['packages'] ?? [];
$services = $state['services'] ?? [];
$allowed = $state['allowed_packages'] ?? [];
$selectedCustomer = is_string($_GET['customer'] ?? null) ? $_GET['customer'] : '';
$selectedCustomerSuspended = false;
$selectedCustomerVisible = false;
$selectedCustomerRow = [];
foreach (($state['customers'] ?? []) as $customer) {
    if (($customer['username'] ?? '') === $selectedCustomer) {
        $selectedCustomerVisible = true;
        $selectedCustomerSuspended = !empty($customer['suspended']);
        $selectedCustomerRow = $customer;
        break;
    }
}
if ($role === 'reseller' && $selectedCustomer !== '' && !$selectedCustomerVisible) {
    http_response_code(404);
    exit('Customer unavailable.');
}
$view = is_string($_GET['view'] ?? null) ? $_GET['view'] : ($selectedCustomer === '' ? 'user' : 'web');
if ($role === 'reseller' && $selectedCustomer !== '' && $view === 'account' &&
    ($_GET['fm_error'] ?? null) === 'sftp') {
    $failure = 'Hestia File Manager cannot connect to local SFTP. Ask the administrator to check File Manager and SSH host-key compatibility.';
}
if ($role === 'reseller' && $selectedCustomer === '' &&
    !in_array($view, ['user', 'web', 'dns', 'mail', 'db', 'cron', 'backup'], true)) {
    http_response_code(404);
    exit('Customer service unavailable.');
}
if ($role === 'reseller' && $selectedCustomer !== '' && $view === 'files') {
    if (empty($services['files']) || ($_SESSION['FILE_MANAGER'] ?? null) !== 'true') {
        http_response_code(404);
        exit('File Manager unavailable.');
    }
    $opened = $bridge(['actor' => $actor, 'action' => 'file-manager-open',
                       'customer' => $selectedCustomer]);
    $expectedUrl = '/plugins/reseller/fm/' . rawurlencode($selectedCustomer) . '/';
    if (!empty($opened['ok']) && ($opened['url'] ?? null) === $expectedUrl) {
        header('Location: ' . $expectedUrl, true, 303);
        exit;
    }
    $failure = (string) ($opened['error'] ?? 'Native File Manager is unavailable.');
}
$activeTab = $view;
foreach ([
    'web' => ['web-domain', 'web-logs', 'quick-apps', 'quick-app'],
    'dns' => ['dns-domain', 'dns-records'],
    'mail' => ['mail-domain', 'mail-dns', 'mail-accounts'],
    'backup' => ['backup-detail', 'backup-exclusions', 'backup-incremental',
                 'backup-incremental-detail', 'backup-incremental-files'],
] as $tab => $subviews) {
    if (in_array($view, $subviews, true)) {
        $activeTab = $tab;
        break;
    }
}
$domain = is_string($_GET['domain'] ?? null) ? $_GET['domain'] : '';
$backupName = is_string($_GET['backup'] ?? null) ? $_GET['backup'] : '';
$snapshotName = is_string($_GET['snapshot'] ?? null) ? $_GET['snapshot'] : '';
$resticFolder = is_string($_GET['folder'] ?? null) ? $_GET['folder'] : '';
$filePageRaw = $_GET['page'] ?? '0';
$filePage = is_string($filePageRaw) && strlen($filePageRaw) <= 7 && ctype_digit($filePageRaw)
    ? (int) $filePageRaw : 0;
$searchQuery = is_string($_GET['q'] ?? null) ? $_GET['q'] : '';
$cron = null;
$resources = null;
$databaseExports = null;
$profile = null;
$sshKeys = null;
$apiKeys = null;
$terminal = null;
$aggregateResources = null;
$serviceTotals = ['web_count' => 0, 'dns_count' => 0, 'mail_count' => 0,
                  'db_count' => 0, 'cron_count' => 0, 'backup_count' => 0];
foreach (($state['customers'] ?? []) as $customer) {
    if (($customer['status'] ?? '') !== 'active') continue;
    foreach ($serviceTotals as $counter => $_) {
        $value = $customer[$counter] ?? '0';
        if (is_scalar($value) && ctype_digit((string) $value)) $serviceTotals[$counter] += (int) $value;
    }
}
if ($role === 'reseller' && $selectedCustomer === '' && $view !== 'user') {
    $aggregateResources = $bridge(['actor' => $actor, 'action' => 'resource-list-all',
                                   'kind' => $view, 'page' => $filePage,
                                   'query' => $searchQuery]);
}
if ($role === 'reseller' && $selectedCustomer !== '') {
    if ($view === 'cron') {
        $cron = $bridge(['actor' => $actor, 'action' => 'cron-list', 'customer' => $selectedCustomer]);
    } elseif (in_array($view, ['web', 'web-domain', 'web-logs', 'quick-apps', 'quick-app', 'dns', 'dns-domain', 'mail', 'mail-domain', 'mail-dns', 'db', 'backup', 'backup-detail', 'backup-exclusions', 'backup-incremental', 'backup-incremental-detail', 'backup-incremental-files', 'dns-records', 'mail-accounts', 'stats', 'history', 'logins', 'notifications'], true)) {
        $resources = $bridge(['actor' => $actor, 'action' => 'resource-list', 'customer' => $selectedCustomer,
                              'kind' => $view, 'domain' => $domain, 'app' => is_string($_GET['app'] ?? null) ? $_GET['app'] : '', 'backup' => $backupName, 'snapshot' => $snapshotName,
                              'account' => is_string($_GET['account'] ?? null) ? $_GET['account'] : '',
                              'folder' => $resticFolder, 'page' => $filePage,
                              'log_type' => is_string($_GET['log_type'] ?? null) ? $_GET['log_type'] : 'access']);
        if ($view === 'db' && !empty($resources['ok'])) {
            $databaseExports = $bridge(['actor' => $actor, 'action' => 'database-exports',
                                        'customer' => $selectedCustomer]);
        }
    } elseif ($view === 'account') {
        $profile = $bridge(['actor' => $actor, 'action' => 'account-view', 'customer' => $selectedCustomer]);
        $sshKeys = $bridge(['actor' => $actor, 'action' => 'ssh-list', 'customer' => $selectedCustomer]);
        $apiKeys = $bridge(['actor' => $actor, 'action' => 'api-list', 'customer' => $selectedCustomer]);
    } elseif ($view === 'terminal') {
        $terminal = $bridge(['actor' => $actor, 'action' => 'terminal-status', 'customer' => $selectedCustomer]);
    }
}
?><!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Reseller for Hestia</title>
<?php require $root . '/web/templates/includes/css.php'; ?>
<script src="/plugins/reseller/native-tables.js" defer></script>
<style>
.reseller-page{--rp-border:color-mix(in srgb,var(--color-text,#777) 25%,transparent);font-family:var(--font-family,system-ui);font-size:.85rem;line-height:1.5;color:var(--color-text,#555);background:var(--color-background,#fff);margin:0;min-height:100vh}
.reseller-page .top-bar-usage{display:flex}.reseller-page .top-bar-right{min-width:0}.reseller-page .top-bar-right>.top-bar-menu-link{display:flex;align-items:center;min-height:40px;padding:0 .8rem;color:#fff}.reseller-page .top-bar-right>.top-bar-menu-link:hover{color:#fff}
.reseller-tools-nav{min-width:0}.reseller-tools-list{display:flex;align-items:center;gap:2px}.reseller-tools-nav .top-bar-menu-link{display:flex;align-items:center;justify-content:center;width:36px;height:36px;padding:0;border-radius:50%}.reseller-tools-nav .top-bar-menu-link:focus-visible{outline:2px solid currentColor;outline-offset:2px}
.reseller-main{width:100%;max-width:1024px;margin:2rem auto;padding:0 1rem 3rem}.reseller-main h1{margin:0 0 1.5rem;color:var(--color-text-heading,#444);font-size:1.4rem}.reseller-main h2{margin:0 0 1rem;color:var(--color-text-heading,#444);font-size:1.2rem}
.reseller-main section{border-bottom:1px solid var(--rp-border);padding:1.25rem 0;margin:1.25rem 0;min-width:0;overflow-x:auto}
.reseller-main form{display:flex;flex-wrap:wrap;gap:.65rem;align-items:end;margin:.6rem 0}.reseller-main label{display:flex;flex-direction:column;gap:.3rem;font-size:.9rem;min-width:0}
.reseller-main label:has(> input[type="checkbox"]),.reseller-main label:has(> input[type="radio"]){flex-direction:row;align-items:center;align-self:center;gap:.45rem}.reseller-main label>input[type="checkbox"],.reseller-main label>input[type="radio"]{margin:0}
.reseller-main .reseller-create-form,.reseller-main .reseller-resource-create form{display:block}.reseller-create-form label,.reseller-resource-create form>label{display:block;margin-bottom:10px}.reseller-create-form .form-control,.reseller-create-form .form-select,.reseller-resource-create form>label>.form-control,.reseller-resource-create form>label>.form-select{width:100%}
.reseller-main .form-control,.reseller-main .form-select{max-width:100%;box-sizing:border-box}.reseller-main button:disabled{opacity:.55;cursor:not-allowed}
.reseller-main .units-table-cell{overflow-wrap:anywhere}.reseller-main .reseller-cell-label{font-weight:600;margin-right:.25rem}.reseller-main .units-table-heading-cell{font-weight:600}.reseller-main .actions{display:flex;flex-wrap:wrap;gap:.4rem;align-items:center}.reseller-main .units-table-row-actions{visibility:visible}.reseller-main .units-table-row-action form{margin:0}.reseller-main .units-table-row-action button.units-table-row-action-link{font:inherit;color:inherit;cursor:pointer}.reseller-main .units-table-row-action summary.units-table-row-action-link{cursor:pointer;list-style:none}.reseller-main .units-table-row-action summary.units-table-row-action-link::-webkit-details-marker{display:none}.reseller-main .units-table-row-action details[open] form{display:flex;position:absolute;z-index:1;align-items:end;padding:1rem;background:var(--color-background,#fff);border:1px solid var(--rp-border);box-shadow:0 2px 10px rgb(0 0 0 / 20%)}.reseller-main .units-table-row-action details[open] .form-select{min-width:140px}
.reseller-main .notice{padding:.75rem 1rem;border-left:4px solid var(--alert-success-color,#5ea64c);background:color-mix(in srgb,var(--alert-success-color,#5ea64c) 12%,var(--color-background,#fff));border-radius:var(--border-radius-base,4px)}.reseller-main .notice.error{border-left-color:var(--alert-danger-color,#ec6c6c);background:color-mix(in srgb,var(--alert-danger-color,#ec6c6c) 12%,var(--color-background,#fff))}.reseller-main .muted{color:var(--color-text,#777)}.reseller-main details{margin:.5rem 0}.reseller-main summary{cursor:pointer}
.reseller-main > .notice + .toolbar{margin-top:1.5rem}
.reseller-primary-nav .main-menu-list{display:flex;flex-wrap:nowrap;justify-content:space-between;overflow-x:auto}.reseller-primary-nav .main-menu-item{flex:1 0 0;min-width:130px}.reseller-primary-nav .main-menu-item-link{box-sizing:border-box;min-height:112px}.reseller-primary-nav .main-menu-stats{margin-top:.5rem}
.reseller-main .reseller-customer-header{border:0;padding:0;margin:.5rem 0 1rem}.reseller-customer-header h2{margin-bottom:1rem}
.reseller-user-list .reseller-main{max-width:1440px}.reseller-user-list .reseller-customer-list{border:0;padding-top:0}.reseller-customer-list .units-table-heading-cell{min-width:160px}.reseller-customer-list .units-table-heading-cell p{margin:.15rem 0 0;font-weight:400}.reseller-customer-list .reseller-customer-status{display:block;color:var(--color-text,#777)}.reseller-customer-list .units-table-cell.compact{text-align:center}.reseller-customer-list .units-table-badge{display:inline-block}.reseller-user-list .toolbar-sorting form{display:flex;align-items:center;gap:.45rem}.reseller-user-list .toolbar-sorting label{white-space:nowrap}.reseller-user-list .toolbar-sorting .form-select{min-width:110px}
.reseller-customer-toolbar .toolbar-inner{display:flex;align-items:center;gap:1rem;flex-wrap:wrap}.reseller-customer-toolbar .toolbar-right{display:flex;align-items:center;gap:1rem;margin-left:auto;flex-wrap:wrap}.reseller-customer-toolbar .toolbar-sorting,.reseller-customer-toolbar .toolbar-search{display:block;float:none;width:auto;margin:0}.reseller-customer-toolbar .toolbar-sorting form,.reseller-customer-toolbar .toolbar-search form{display:flex;align-items:center;gap:.4rem;margin:0}.reseller-customer-toolbar .toolbar-sorting .form-select{width:125px;min-width:125px}.reseller-customer-toolbar .toolbar-search .form-control{width:190px;min-width:150px}.reseller-customer-toolbar .toolbar-input-submit{position:static;display:inline-flex;align-items:center;justify-content:center;min-width:32px;height:32px}.reseller-customer-list .units-table-heading-cell{line-height:1.35}.reseller-customer-list .units-table-heading-cell p{display:block;margin-top:.3rem}.reseller-customer-list .units-table-row-actions,.reseller-aggregate-list .units-table-row-actions{align-items:center}.reseller-customer-list .units-table-row-action details{margin:0}
.reseller-customer-list .units-table-row-action button.units-table-row-action-link,.reseller-aggregate-list .units-table-row-action button.units-table-row-action-link{appearance:none;padding:0 10px 0 0}
.reseller-customer-list .reseller-bulk-select,.reseller-aggregate-list .reseller-bulk-select{flex:0 0 38px;min-width:38px;width:38px;display:flex;align-items:center;justify-content:center}.reseller-customer-toolbar .reseller-bulk-customers{display:flex;align-items:center;flex-wrap:nowrap;gap:.35rem;margin:0}.reseller-customer-toolbar .reseller-bulk-customers .form-select{width:170px;min-width:170px}.reseller-customer-toolbar .reseller-bulk-customers .button{min-width:32px;padding:.4rem}
.reseller-bulk-delete-confirm[hidden]{display:none}.reseller-main .reseller-bulk-delete-confirm{margin:.7rem 0;max-width:320px}.reseller-main .reseller-bulk-delete-confirm .form-control{width:130px}
.reseller-customer-toolbar .reseller-aggregate-add form{display:flex;align-items:center;flex-wrap:nowrap;gap:.35rem;margin:0}.reseller-customer-toolbar .reseller-aggregate-add .form-select{width:140px;min-width:140px}.reseller-customer-toolbar .reseller-aggregate-add .button{white-space:nowrap}
@media(min-width:1024px){.reseller-customer-list .units-table-row-action button.units-table-row-action-link,.reseller-aggregate-list .units-table-row-action button.units-table-row-action-link{padding:0}}
@media(max-width:640px){.reseller-main{margin:1rem auto}.reseller-page .top-bar-usage{display:none}.reseller-tools-nav{overflow-x:auto;scrollbar-width:thin}.reseller-tools-list{width:max-content}.reseller-tools-nav .top-bar-menu-link{width:32px;height:32px}.reseller-primary-nav .main-menu-item{min-width:92px}.reseller-primary-nav .main-menu-item-link{min-height:80px}.reseller-primary-nav .main-menu-stats{display:none}}
.terminal-screen{height:420px;background:#10151d;padding:.5rem;overflow:hidden}.terminal-screen .xterm{height:100%;position:relative;cursor:text;user-select:none}.terminal-screen .xterm-helpers{position:absolute;top:0;z-index:5}.terminal-screen .xterm-helper-textarea{position:absolute;left:-9999em;top:0;width:0;height:0;margin:0;padding:0;border:0;opacity:0;resize:none;overflow:hidden}.terminal-screen .xterm-viewport{position:absolute;inset:0;overflow-y:scroll;background:#10151d}.terminal-screen .xterm-screen{position:relative}.terminal-screen .xterm-screen canvas{position:absolute;top:0;left:0}.terminal-screen .xterm-char-measure-element{position:absolute;left:-9999em;top:0;visibility:hidden}.terminal-screen .xterm-accessibility:not(.debug),.terminal-screen .xterm-message{position:absolute;inset:0;z-index:10;color:transparent;pointer-events:none}.terminal-screen .live-region{position:absolute;left:-9999px;width:1px;height:1px;overflow:hidden}
</style>
</head>
<body class="app reseller-page <?= $role === 'reseller' && $selectedCustomer === '' && $view === 'user' ? 'reseller-user-list' : '' ?> <?= (!empty($_SESSION['userTheme']) ? $_SESSION['userTheme'] : ($_SESSION['THEME'] ?? '')) === 'dark' ? 'reseller-theme-dark' : '' ?>">
<header class="app-header"><div class="top-bar"><div class="container top-bar-inner"><div class="top-bar-left"><a href="/" class="top-bar-logo" aria-label="Hestia Control Panel"><img src="/images/logo-header.svg" alt="Hestia" width="54" height="29"></a><div class="top-bar-usage"><div class="top-bar-usage-inner"><span class="top-bar-usage-item"><i class="fas fa-user" aria-hidden="true"></i> <span class="u-text-bold"><?= $escape($actor) ?></span></span><?php if ($selectedCustomer !== ''): ?><span class="top-bar-usage-item">/ <?= $escape($selectedCustomer) ?></span><?php endif; ?></div></div></div><div class="top-bar-right">
<?php if ($role === 'reseller' && $selectedCustomer !== ''): ?>
<nav class="top-bar-menu reseller-tools-nav" aria-label="Customer tools"><ul class="top-bar-menu-list reseller-tools-list">
<?php foreach (['notifications' => ['Notices', 'fa-bell'], 'files' => ['Files', 'fa-folder'], 'account' => ['Account', 'fa-circle-user'], 'stats' => ['Statistics', 'fa-chart-line'], 'terminal' => ['Terminal', 'fa-terminal'], 'history' => ['History', 'fa-clock-rotate-left'], 'logins' => ['Logins', 'fa-user-clock']] as $tab => [$label, $icon]): if ($tab === 'files' && (empty($services['files']) || ($_SESSION['FILE_MANAGER'] ?? null) !== 'true')) continue; ?>
<li class="top-bar-menu-item"><a class="top-bar-menu-link <?= $activeTab === $tab ? 'active' : '' ?>" href="?customer=<?= rawurlencode($selectedCustomer) ?>&amp;view=<?= rawurlencode($tab) ?>" title="<?= $escape($label) ?>" aria-label="<?= $escape($label) ?> for <?= $escape($selectedCustomer) ?>" <?= $activeTab === $tab ? 'aria-current="page"' : '' ?>><i class="fas <?= $escape($icon) ?>" aria-hidden="true"></i></a></li>
<?php endforeach; ?>
<?php if (($_SESSION['HIDE_DOCS'] ?? 'no') !== 'yes'): ?><li class="top-bar-menu-item"><a class="top-bar-menu-link" href="https://hestiacp.com/docs/" target="_blank" rel="noopener" title="Help" aria-label="Hestia help"><i class="fas fa-circle-question" aria-hidden="true"></i></a></li><?php endif; ?>
</ul></nav>
<?php elseif ($role === 'reseller'): ?>
<nav class="top-bar-menu reseller-tools-nav" aria-label="Reseller tools"><ul class="top-bar-menu-list reseller-tools-list">
<li class="top-bar-menu-item"><a class="top-bar-menu-link" href="/list/notifications/" title="My notices" aria-label="My notices"><i class="fas fa-bell" aria-hidden="true"></i></a></li>
<?php if (($_SESSION['FILE_MANAGER'] ?? null) === 'true'): ?><li class="top-bar-menu-item"><a class="top-bar-menu-link" href="/fm/" title="My files" aria-label="My files"><i class="fas fa-folder" aria-hidden="true"></i></a></li><?php endif; ?>
<li class="top-bar-menu-item"><a class="top-bar-menu-link" href="/edit/user/?user=<?= rawurlencode($actor) ?>&amp;token=<?= rawurlencode((string) ($_SESSION['token'] ?? '')) ?>" title="My account" aria-label="My account"><i class="fas fa-circle-user" aria-hidden="true"></i></a></li>
<li class="top-bar-menu-item"><a class="top-bar-menu-link" href="/list/stats/" title="My statistics" aria-label="My statistics"><i class="fas fa-chart-line" aria-hidden="true"></i></a></li>
<?php if (($_SESSION['HIDE_DOCS'] ?? 'no') !== 'yes'): ?><li class="top-bar-menu-item"><a class="top-bar-menu-link" href="https://hestiacp.com/docs/" target="_blank" rel="noopener" title="Help" aria-label="Hestia help"><i class="fas fa-circle-question" aria-hidden="true"></i></a></li><?php endif; ?>
</ul></nav>
<?php endif; ?>
<a class="top-bar-menu-link" href="/" title="Back to Hestia"><i class="fas fa-arrow-right-from-bracket" aria-hidden="true"></i><span class="u-hidden">Back to Hestia</span></a></div></div></div>
<?php if ($role === 'reseller'): ?>
<nav class="main-menu reseller-primary-nav" aria-label="Customer services"><div class="container"><ul class="main-menu-list">
<li class="main-menu-item"><a class="main-menu-item-link <?= $activeTab === 'user' ? 'active' : '' ?>" href="/plugins/reseller/" <?= $activeTab === 'user' ? 'aria-current="page"' : '' ?>><p class="main-menu-item-label">USER<i class="fas fa-users" aria-hidden="true"></i></p><ul class="main-menu-stats"><li>customers: <?= $escape(count($state['customers'] ?? [])) ?> / <?= $escape($state['max_users'] ?? '') ?></li></ul></a></li>
<?php foreach (['web' => ['WEB', 'fa-earth-americas', 'domains', 'web_count'], 'dns' => ['DNS', 'fa-book-atlas', 'zones', 'dns_count'], 'mail' => ['MAIL', 'fa-envelopes-bulk', 'domains', 'mail_count'], 'db' => ['DB', 'fa-database', 'databases', 'db_count'], 'cron' => ['CRON', 'fa-clock', 'jobs', 'cron_count'], 'backup' => ['BACKUP', 'fa-file-zipper', 'backups', 'backup_count']] as $tab => [$label, $icon, $caption, $counter]): if (empty($services[$tab])) continue; ?>
<li class="main-menu-item"><a class="main-menu-item-link <?= $activeTab === $tab ? 'active' : '' ?>" href="?<?= $selectedCustomer !== '' ? 'customer=' . rawurlencode($selectedCustomer) . '&amp;' : '' ?>view=<?= rawurlencode($tab) ?>" <?= $activeTab === $tab ? 'aria-current="page"' : '' ?>><p class="main-menu-item-label"><?= $escape($label) ?><i class="fas <?= $escape($icon) ?>" aria-hidden="true"></i></p><ul class="main-menu-stats"><li><?= $escape($caption) ?>: <?= $escape($selectedCustomer !== '' ? ($selectedCustomerRow[$counter] ?? '0') : $serviceTotals[$counter]) ?></li></ul></a></li>
<?php endforeach; ?>
</ul></div></nav>
<?php endif; ?>
</header>
<main class="app-content reseller-main">
<h1 class="u-text-center u-hide-desktop u-mt20 u-mb20">Reseller for Hestia</h1>
<?php if ($message): ?><p class="notice"><?= $escape($message) ?></p><?php endif; ?>
<?php if ($failure): ?><p class="notice error"><?= $escape($failure) ?></p><?php endif; ?>
<?php if (!empty($state['pending_web_ip_changes'])): ?>
<section><h2>Pending WEB IP changes</h2><p>A WEB IP change stopped before its WEB, DNS and MAIL steps could be verified. Recover it before managing that customer or uninstalling the addon.</p>
<?php foreach ($state['pending_web_ip_changes'] as $pendingIp): ?><form method="post"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="recover-web-ip"><input type="hidden" name="customer" value="<?= $escape($pendingIp['customer'] ?? '') ?>"><label class="form-label">Customer<input class="form-control" value="<?= $escape($pendingIp['customer'] ?? '') ?>" disabled></label><label class="form-label">WEB domain<input class="form-control" value="<?= $escape($pendingIp['domain'] ?? '') ?>" disabled></label><label class="form-label">Target IP<input class="form-control" value="<?= $escape($pendingIp['target'] ?? '') ?>" disabled></label><label class="form-label">Status<input class="form-control" value="<?= $escape($pendingIp['status'] ?? '') ?>" disabled></label><label class="form-label">Type <?= $escape($pendingIp['domain'] ?? '') ?><input class="form-control" name="confirm" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Recover WEB IP change</button></form><?php endforeach; ?>
</section>
<?php endif; ?>
<?php if (!empty($state['pending_dkim_changes'])): ?>
<section><h2>Pending DKIM selector changes</h2><p>Finish the saved selector change before managing that customer or uninstalling the addon. A recovered key may require updating external DNS.</p>
<?php foreach ($state['pending_dkim_changes'] as $pendingDkim): ?><form method="post"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="recover-dkim"><input type="hidden" name="customer" value="<?= $escape($pendingDkim['customer'] ?? '') ?>"><label class="form-label">Customer<input class="form-control" value="<?= $escape($pendingDkim['customer'] ?? '') ?>" disabled></label><label class="form-label">MAIL domain<input class="form-control" value="<?= $escape($pendingDkim['domain'] ?? '') ?>" disabled></label><label class="form-label">New selector<input class="form-control" value="<?= $escape($pendingDkim['target'] ?? '') ?>" disabled></label><label class="form-label">Status<input class="form-control" value="<?= $escape($pendingDkim['status'] ?? '') ?>" disabled></label><label class="form-label">Type <?= $escape($pendingDkim['domain'] ?? '') ?><input class="form-control" name="confirm" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Recover DKIM selector</button></form><?php endforeach; ?>
</section>
<?php endif; ?>
<?php if ($role === 'admin'): ?>
<?php if (!empty($state['stale_customers'])): ?>
<section><h2>Stale customer links</h2><p class="muted">A native account was removed or replaced outside the addon. Detaching removes only the old reseller ownership link; it does not change any Hestia account or content. Pending jobs and incomplete native accounts require administrator review.</p>
<?php foreach ($state['stale_customers'] as $stale): ?>
<p><?= $escape($stale['username'] ?? '') ?> · <?= $escape($stale['reseller'] ?? '') ?> · <?= $escape($stale['status'] ?? '') ?></p>
<?php if (in_array(($stale['status'] ?? ''), ['missing', 'replaced'], true)): ?>
<form method="post"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="detach-stale-customer"><input type="hidden" name="customer" value="<?= $escape($stale['username']) ?>"><label class="form-label">Type <?= $escape($stale['username']) ?><input class="form-control" name="confirm" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Detach old link</button></form>
<?php endif; ?>
<?php endforeach; ?></section>
<?php endif; ?>
<section><h2>Create reseller</h2>
<form method="post"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="create-reseller">
<label class="form-label">Username<input class="form-control" name="reseller" required pattern="[A-Za-z](?:[A-Za-z0-9_-]{0,28}[A-Za-z0-9])?"></label>
<label class="form-label">Password<input class="form-control" name="password" type="password" required minlength="12" autocomplete="new-password"></label>
<label class="form-label">Email<input class="form-control" name="email" type="email" required></label>
<label class="form-label">Name<input class="form-control" name="name" required></label>
<label class="form-label">Reseller account package<select class="form-select" name="panel_package" required><?php foreach ($packages as $package): ?><option value="<?= $escape($package) ?>"><?= $escape($package) ?></option><?php endforeach; ?></select></label>
<label class="form-label">Email credentials to (optional)<input class="form-control" name="credential_email" type="email" maxlength="254" autocomplete="off"></label><p class="muted">The email contains the password in plain text.</p>
<label class="form-label">Customer limit<input class="form-control" name="max_users" type="number" min="1" max="100000" value="10" required></label>
<fieldset><legend>Packages available to customers</legend><?php foreach ($packages as $package): ?><label class="form-label"><input type="checkbox" name="allowed_packages[]" value="<?= $escape($package) ?>"> <?= $escape($package) ?></label><?php endforeach; ?></fieldset>
<button class="button" <?= $readOnly ? 'disabled' : '' ?>>Create</button></form></section>
<section><h2>Resellers</h2><div class="units-table" role="table"><div class="units-table-header" role="row"><div class="units-table-cell" role="columnheader">Username</div><div class="units-table-cell" role="columnheader">Customers</div><div class="units-table-cell" role="columnheader">Packages</div><div class="units-table-cell" role="columnheader">Status</div></div>
<?php foreach (($state['resellers'] ?? []) as $reseller): ?><div class="units-table-row" role="row"><div class="units-table-cell" role="cell"><?= $escape($reseller['username'] ?? '') ?></div><div class="units-table-cell" role="cell"><?= $escape($reseller['customer_count'] ?? '') ?> / <?= $escape($reseller['max_users'] ?? '') ?></div><div class="units-table-cell" role="cell"><?= $escape(implode(', ', $reseller['allowed_packages'] ?? [])) ?></div><div class="units-table-cell" role="cell"><?= $escape($reseller['status'] ?? '') ?>
<?php if (($reseller['status'] ?? '') === 'active'): ?><details><summary>Edit access</summary><form method="post"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="update-reseller"><input type="hidden" name="reseller" value="<?= $escape($reseller['username']) ?>"><label class="form-label">Customer limit<input class="form-control" name="max_users" type="number" min="1" max="100000" value="<?= $escape($reseller['max_users']) ?>" required></label><fieldset><legend>Allowed packages</legend><?php foreach ($packages as $package): ?><label class="form-label"><input type="checkbox" name="allowed_packages[]" value="<?= $escape($package) ?>" <?= in_array($package, $reseller['allowed_packages'] ?? [], true) ? 'checked' : '' ?>> <?= $escape($package) ?></label><?php endforeach; ?></fieldset><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Save</button></form></details><?php endif; ?>
<?php foreach (($reseller['customers'] ?? []) as $client): ?>
<details><summary>Transfer <?= $escape($client) ?></summary><form method="post"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="transfer-customer"><input type="hidden" name="reseller" value="<?= $escape($reseller['username']) ?>"><input type="hidden" name="customer" value="<?= $escape($client) ?>"><label class="form-label">Destination<select class="form-select" name="destination" required><?php foreach (($state['resellers'] ?? []) as $target): if ($target['username'] === $reseller['username'] || $target['status'] !== 'active') continue; ?><option value="<?= $escape($target['username']) ?>"><?= $escape($target['username']) ?></option><?php endforeach; ?></select></label><p class="muted">Wait for pending backups. Transfer does not rotate customer passwords, SSH or API keys, FTP, mailbox or database credentials known to the previous reseller.</p><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Transfer</button></form></details>
<?php endforeach; ?>
<?php if (empty($reseller['customers'])): ?><details><summary>Remove reseller access</summary><p class="muted">The native Hestia account remains.</p><form method="post"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="remove-reseller"><input type="hidden" name="reseller" value="<?= $escape($reseller['username']) ?>"><label class="form-label">Type <?= $escape($reseller['username']) ?><input class="form-control" name="confirm" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Remove access</button></form></details><?php endif; ?>
</div></div><?php endforeach; ?>
</div></section>
<?php if (!empty($state['pending_operations'])): ?>
<section><h2>Pending account operations</h2><p class="muted">A Hestia command or the following database update did not finish. Check the native account before resolving.</p>
<div class="units-table" role="table"><div class="units-table-header" role="row"><div class="units-table-cell" role="columnheader">Username</div><div class="units-table-cell" role="columnheader">Type / owner</div><div class="units-table-cell" role="columnheader">Expected package</div><div class="units-table-cell" role="columnheader">Native account</div><div class="units-table-cell" role="columnheader">Resolution</div></div>
<?php foreach ($state['pending_operations'] as $pending): $pendingName = $pending['username'] ?? ''; ?>
<div class="units-table-row" role="row"><div class="units-table-cell" role="cell"><?= $escape($pendingName) ?></div><div class="units-table-cell" role="cell"><?= $escape($pending['kind'] ?? '') ?> / <?= $escape($pending['reseller'] ?? '') ?></div><div class="units-table-cell" role="cell"><?= $escape($pending['package'] ?? '') ?></div><div class="units-table-cell" role="cell"><?= $escape($pending['native'] ?? '') ?></div><div class="units-table-cell" role="cell">
<?php if (($pending['kind'] ?? '') === 'delete-customer'): ?>
<?php if (($pending['native'] ?? '') === 'missing'): ?><form method="post"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="recover-deletion"><input type="hidden" name="username" value="<?= $escape($pendingName) ?>"><input type="hidden" name="resolution" value="finish"><label class="form-label">Type <?= $escape($pendingName) ?><input class="form-control" name="confirm" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Finish deletion</button></form><?php endif; ?>
<?php if (($pending['native'] ?? '') === 'matching'): ?><form method="post"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="recover-deletion"><input type="hidden" name="username" value="<?= $escape($pendingName) ?>"><input type="hidden" name="resolution" value="cancel"><label class="form-label">Type <?= $escape($pendingName) ?><input class="form-control" name="confirm" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Cancel pending deletion</button></form><?php endif; ?>
<?php else: ?>
<?php if (($pending['native'] ?? '') === 'matching'): ?><form method="post"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="recover-creation"><input type="hidden" name="username" value="<?= $escape($pendingName) ?>"><input type="hidden" name="resolution" value="link"><label class="form-label">Type <?= $escape($pendingName) ?><input class="form-control" name="confirm" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Link native account</button></form><?php endif; ?>
<?php if (($pending['native'] ?? '') === 'missing'): ?><form method="post"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="recover-creation"><input type="hidden" name="username" value="<?= $escape($pendingName) ?>"><input type="hidden" name="resolution" value="clear"><label class="form-label">Type <?= $escape($pendingName) ?><input class="form-control" name="confirm" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Clear after checking Hestia</button></form><?php endif; ?>
<?php endif; ?>
</div></div><?php endforeach; ?></div></section>
<?php endif; ?>
<?php else: ?>
<?php if ($selectedCustomer === ''): ?>
<?php if ($view === 'user'): ?>
<?php if (($_GET['add'] ?? '') === 'customer'): ?>
<div class="toolbar"><div class="toolbar-inner"><div class="toolbar-buttons"><a class="button button-secondary button-back" href="/plugins/reseller/"><i class="fas fa-arrow-left icon-blue" aria-hidden="true"></i> Back</a></div></div></div>
<section class="reseller-resource-create"><div class="form-container"><h2>Create customer</h2><p class="muted">Allowed packages: <?= $escape(implode(', ', $allowed)) ?></p>
<form class="reseller-create-form" method="post" action="/plugins/reseller/"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="create-customer">
<label class="form-label">Username<input class="form-control" name="customer" required pattern="[A-Za-z](?:[A-Za-z0-9_-]{0,28}[A-Za-z0-9])?"></label>
<label class="form-label">Password<input class="form-control" name="password" type="password" required minlength="12" autocomplete="new-password"></label>
<label class="form-label">Email<input class="form-control" name="email" type="email" required></label>
<label class="form-label">Name<input class="form-control" name="name" required></label>
<label class="form-label">Package<select class="form-select" name="package" required><?php foreach ($allowed as $package): ?><option value="<?= $escape($package) ?>"><?= $escape($package) ?></option><?php endforeach; ?></select></label>
<label class="form-label">Email credentials to (optional)<input class="form-control" name="credential_email" type="email" maxlength="254" autocomplete="off"></label><p class="muted">The email contains the password in plain text.</p>
<button class="button" <?= $readOnly ? 'disabled' : '' ?>>Create</button></form></div></section>
<?php else: ?>
<?php require __DIR__ . '/customer_list.php'; ?>
<?php endif; ?>
<?php else: ?>
<?php require __DIR__ . '/aggregate_resources.php'; ?>
<?php endif; ?>
<?php endif; ?>
<?php if ($selectedCustomer !== ''): ?>
<section class="reseller-customer-header"><h2 class="u-hide-desktop"><?= $escape($selectedCustomer) ?></h2></section>
<?php if ($resources !== null):
    $resourceTemplates = [
        'web-domain' => '/web_domain.php', 'web-logs' => '/web_logs.php',
        'quick-apps' => '/quick_apps.php', 'quick-app' => '/quick_apps.php',
        'dns-domain' => '/dns_domain.php', 'mail-domain' => '/mail_domain.php',
        'mail-dns' => '/mail_dns.php', 'backup-detail' => '/backup_detail.php',
        'backup-exclusions' => '/backup_exclusions.php',
        'backup-incremental' => '/backup_incremental.php',
        'backup-incremental-detail' => '/backup_incremental_detail.php',
        'backup-incremental-files' => '/backup_incremental_files.php',
        'stats' => '/customer_feeds.php', 'history' => '/customer_feeds.php',
        'logins' => '/customer_feeds.php', 'notifications' => '/customer_feeds.php',
    ];
    require __DIR__ . ($resourceTemplates[$view] ?? '/resources.php');
endif; ?>
<?php if ($profile !== null) require __DIR__ . '/account.php'; ?>
<?php if ($terminal !== null) require __DIR__ . '/terminal.php'; ?>
<?php if ($view === 'cron'): ?>
<?php if (empty($cron['ok'])): ?><p class="notice error"><?= $escape($cron['error'] ?? 'Customer resources are unavailable.') ?></p>
<?php else: ?>
<section><h2><?= $escape($selectedCustomer) ?> / CRON</h2>
<p>Job notifications: <?= !empty($cron['notifications_enabled']) ? 'enabled' : 'disabled' ?></p>
<form method="post" action="?customer=<?= rawurlencode($selectedCustomer) ?>&amp;view=cron"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="action" value="cron-notifications-<?= !empty($cron['notifications_enabled']) ? 'disable' : 'enable' ?>"><button class="button" <?= $readOnly ? 'disabled' : '' ?>><?= !empty($cron['notifications_enabled']) ? 'Disable' : 'Enable' ?> job notifications</button></form>
<form method="post" action="?customer=<?= rawurlencode($selectedCustomer) ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="cron-add"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>">
<label class="form-label">Minute<input class="form-control" name="minute" value="*" required></label><label class="form-label">Hour<input class="form-control" name="hour" value="*" required></label><label class="form-label">Day<input class="form-control" name="day" value="*" required></label><label class="form-label">Month<input class="form-control" name="month" value="*" required></label><label class="form-label">Weekday<input class="form-control" name="weekday" value="*" required></label><label class="form-label">Command<input class="form-control" name="command" required size="40"></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Add job</button></form>
<div class="units-table" role="table"><div class="units-table-header" role="row"><div class="units-table-cell" role="columnheader">Job</div><div class="units-table-cell" role="columnheader">Schedule</div><div class="units-table-cell" role="columnheader">Command</div><div class="units-table-cell" role="columnheader">Status/actions</div></div>
<?php foreach (($cron['jobs'] ?? []) as $jobId => $job): if (!is_array($job)) continue; ?>
<div class="units-table-row" role="row"><div class="units-table-cell" role="cell"><?= $escape($jobId) ?></div><div class="units-table-cell" role="cell"><?= $escape(implode(' ', [$job['MIN'] ?? '', $job['HOUR'] ?? '', $job['DAY'] ?? '', $job['MONTH'] ?? '', $job['WDAY'] ?? ''])) ?></div><div class="units-table-cell" role="cell"><?= $escape($job['CMD'] ?? '') ?></div><div class="units-table-cell" role="cell">
<form method="post" action="?customer=<?= rawurlencode($selectedCustomer) ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="job" value="<?= $escape($jobId) ?>"><input type="hidden" name="action" value="<?= ($job['SUSPENDED'] ?? '') === 'yes' ? 'cron-unsuspend' : 'cron-suspend' ?>"><button class="button" <?= $readOnly ? 'disabled' : '' ?>><?= ($job['SUSPENDED'] ?? '') === 'yes' ? 'Enable' : 'Pause' ?></button></form>
<details><summary>Edit job</summary><form method="post" action="?customer=<?= rawurlencode($selectedCustomer) ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="job" value="<?= $escape($jobId) ?>"><input type="hidden" name="action" value="cron-change"><label class="form-label">Minute<input class="form-control" name="minute" value="<?= $escape($job['MIN'] ?? '') ?>" required></label><label class="form-label">Hour<input class="form-control" name="hour" value="<?= $escape($job['HOUR'] ?? '') ?>" required></label><label class="form-label">Day<input class="form-control" name="day" value="<?= $escape($job['DAY'] ?? '') ?>" required></label><label class="form-label">Month<input class="form-control" name="month" value="<?= $escape($job['MONTH'] ?? '') ?>" required></label><label class="form-label">Weekday<input class="form-control" name="weekday" value="<?= $escape($job['WDAY'] ?? '') ?>" required></label><label class="form-label">Command<input class="form-control" name="command" value="<?= $escape($job['CMD'] ?? '') ?>" required size="40"></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Save</button></form></details>
<details><summary>Delete job</summary><form method="post" action="?customer=<?= rawurlencode($selectedCustomer) ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="job" value="<?= $escape($jobId) ?>"><input type="hidden" name="action" value="cron-delete"><label class="form-label">Type job number <?= $escape($jobId) ?><input class="form-control" name="confirm" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Delete</button></form></details>
</div></div>
<?php endforeach; ?>
</div></section>
<?php endif; ?>
<?php endif; ?>
<?php endif; ?>
<?php endif; ?>
</main>
<?php require $root . '/web/templates/includes/app-footer.php'; ?>
</body></html>
