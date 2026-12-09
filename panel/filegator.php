<?php
declare(strict_types=1);

// Loaded by the addon route after Hestia has authenticated the reseller.
if (!isset($filegatorCustomer, $actor, $bridge, $root) ||
    !is_string($filegatorCustomer) || !is_string($actor) ||
    !preg_match('/^[A-Za-z](?:[A-Za-z0-9_-]{0,28}[A-Za-z0-9])?$/D', $filegatorCustomer) ||
    ($_SESSION['userContext'] ?? null) !== 'user' || !empty($_SESSION['look'])) {
    http_response_code(403);
    exit('File Manager access unavailable.');
}
if (($_SESSION['FILE_MANAGER'] ?? null) !== 'true') {
    http_response_code(404);
    exit('File Manager unavailable.');
}

// Hold this shared lock through FileGator's whole HTTP request. Account
// transfer, deletion, suspension and addon removal take the exclusive lock.
$filegatorGatePath = '/var/cache/reseller-for-hestia-fm/.requests.lock';
$filegatorGate = is_link($filegatorGatePath) ? false : @fopen($filegatorGatePath, 'rb');
$filegatorGateInfo = is_resource($filegatorGate) ? fstat($filegatorGate) : false;
if (!is_array($filegatorGateInfo) ||
    ($filegatorGateInfo['mode'] & 0170000) !== 0100000 ||
    ($filegatorGateInfo['mode'] & 0777) !== 0640 ||
    $filegatorGateInfo['uid'] !== 0 || $filegatorGateInfo['nlink'] !== 1 ||
    stream_get_contents($filegatorGate) !== "# Managed by reseller-for-hestia\n" ||
    !flock($filegatorGate, LOCK_SH | LOCK_NB)) {
    http_response_code(503);
    exit('File Manager request lock is unavailable.');
}

// Every FileGator API request repeats the native-account ownership check.
$access = $bridge(['actor' => $actor, 'action' => 'file-manager-access',
                   'customer' => $filegatorCustomer]);
if (empty($access['ok']) || ($access['customer'] ?? null) !== $filegatorCustomer) {
    http_response_code(404);
    exit('Customer unavailable.');
}
$filegatorTmp = $access['tmp_path'] ?? null;
if (!is_string($filegatorTmp) ||
    !preg_match('#^/var/cache/reseller-for-hestia-fm/[a-f0-9]{64}/$#D', $filegatorTmp) ||
    !is_dir($filegatorTmp) || is_link(rtrim($filegatorTmp, '/'))) {
    http_response_code(503);
    exit('File Manager temporary storage is unavailable.');
}

$filegatorRoot = $root . '/web/fm';
$filegatorKey = '/home/' . $filegatorCustomer . '/.ssh/hst-filemanager-key';
if (!is_file($filegatorRoot . '/dist/index.php') ||
    !is_file($filegatorRoot . '/vendor/autoload.php') ||
    !is_file($filegatorRoot . '/configuration.php')) {
    http_response_code(503);
    exit('Hestia File Manager is unavailable.');
}
if (!is_readable($filegatorKey)) {
    $output = [];
    $status = 1;
    exec('/usr/bin/sudo -n /usr/local/hestia/bin/v-add-user-sftp-key ' .
         escapeshellarg($filegatorCustomer) . ' 30', $output, $status);
    if ($status !== 0 || !is_readable($filegatorKey)) {
        http_response_code(503);
        exit('Hestia could not prepare the customer File Manager key.');
    }
}
$portOutput = [];
$portStatus = 1;
exec('/usr/bin/sudo -n /usr/local/hestia/bin/v-list-sys-sshd-port json',
     $portOutput, $portStatus);
$ports = $portStatus === 0 ? json_decode(implode('', $portOutput), true) : null;
$filegatorPort = is_array($ports) && count($ports) === 1 &&
    (is_int($ports[0]) || is_string($ports[0])) && ctype_digit((string) $ports[0])
        ? (int) $ports[0] : 0;
if ($filegatorPort < 1 || $filegatorPort > 65535) {
    http_response_code(503);
    exit('Hestia SSH port is unavailable.');
}

$distIndex = file_get_contents($filegatorRoot . '/dist/index.php');
if (!is_string($distIndex) ||
    !preg_match('/define\([\'\"]APP_VERSION[\'\"],\s*[\'\"]([0-9.]+)[\'\"]\)/',
                $distIndex, $versionMatch)) {
    http_response_code(503);
    exit('Hestia File Manager version is unavailable.');
}
session_write_close();
define('APP_ENV', 'production');
define('APP_PUBLIC_PATH', '/fm/');
define('APP_PUBLIC_DIR', $filegatorRoot . '/dist');
define('APP_VERSION', $versionMatch[1]);
require $filegatorRoot . '/vendor/autoload.php';

class ResellerFilegatorAuth extends \Filegator\Services\Auth\Adapters\HestiaAuth {
    public function init(array $config = []) {
        parent::init($config);
        $this->hestia_user = $GLOBALS['filegatorCustomer'];
    }
}

$config = require $filegatorRoot . '/configuration.php';
$config['public_path'] = APP_PUBLIC_PATH;
$config['public_dir'] = APP_PUBLIC_DIR;
$config['services']['Filegator\\Services\\Tmpfs\\TmpfsInterface']['config']['path'] =
    $filegatorTmp;
$config['services']['Filegator\\Services\\Security\\Security']['config']['csrf_key'] =
    'reseller-' . basename(rtrim($filegatorTmp, '/'));
$config['frontend_config']['app_name'] = 'File Manager - Hestia Control Panel';
$config['frontend_config']['logo'] = '/images/logo.svg';
$config['frontend_config']['guest_redirection'] =
    '/plugins/reseller/?customer=' . rawurlencode($filegatorCustomer);
$resellerReturnUrl = $config['frontend_config']['guest_redirection'];
// Render a direct return link in FileGator's navbar. Its Vue logout action
// ends the Hestia session, so it must not be used for this customer context.
$viewConfig =& $config['services']['Filegator\\Services\\View\\ViewInterface']['config'];
$viewConfig['add_to_head'] = (string) ($viewConfig['add_to_head'] ?? '') . '
<style>
nav.navbar .navbar-burger { display: none !important; }
nav.navbar .navbar-item.logout { display: none !important; }
nav.navbar .navbar-item.profile { display: none !important; }
nav.navbar .reseller-file-manager-exit { white-space: nowrap; }
@media screen and (max-width: 1087px) {
    nav.navbar { display: flex; align-items: center; }
    nav.navbar .navbar-brand { flex: 0 0 auto; }
    nav.navbar .navbar-menu,
    nav.navbar .navbar-menu.is-active {
        display: flex !important;
        flex: 1 1 auto;
        min-width: 0;
        padding: 0;
        background: transparent !important;
        box-shadow: none !important;
    }
    nav.navbar .navbar-end { display: flex; margin-left: auto; }
}
</style>';
$viewConfig['add_to_body'] = (string) ($viewConfig['add_to_body'] ?? '') .
    '<script>
(function () {
    "use strict";
    var destination = ' . json_encode($resellerReturnUrl,
        JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_THROW_ON_ERROR) . ';
    function showExit() {
        var navbarEnd = document.querySelector("nav.navbar .navbar-end");
        if (!navbarEnd || navbarEnd.querySelector(".reseller-file-manager-exit")) return;
        var link = document.createElement("a");
        link.className = "navbar-item reseller-file-manager-exit";
        link.href = destination;
        link.textContent = "Exit to Control Panel »";
        link.setAttribute("aria-label", "Exit to Control Panel");
        navbarEnd.appendChild(link);
    }
    new MutationObserver(showExit).observe(document.body, { childList: true, subtree: true });
    showExit();
}());
</script>';
$config['services']['Filegator\\Services\\Auth\\AuthInterface'] = [
    'handler' => '\\ResellerFilegatorAuth',
    'config' => [
        'permissions' => !empty($readOnly) ? ['read', 'download'] :
            ['read', 'write', 'upload', 'download', 'batchdownload', 'zip', 'chmod'],
        'private_repos' => false,
    ],
];
$adapterFactory = static function () use ($filegatorCustomer, $filegatorKey, $filegatorPort) {
    return new \League\Flysystem\Sftp\SftpAdapter([
        'host' => '127.0.0.1',
        'port' => $filegatorPort,
        'username' => $filegatorCustomer,
        'privateKey' => $filegatorKey,
        'root' => '/home/' . $filegatorCustomer,
        'timeout' => 10,
        'directoryPerm' => 0755,
    ]);
};
$config['services']['Filegator\\Services\\Storage\\Filesystem']['config']['adapter'] =
    $adapterFactory;

// FileGator connects only after its page loads, leaving a generic HTTP 500
// when local SFTP is unavailable. Check the same native adapter on first entry.
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'GET' && !array_key_exists('r', $_GET)) {
    try {
        $adapterFactory()->connect();
    } catch (\Throwable $failure) {
        error_log('Reseller File Manager SFTP preflight failed: ' . $failure->getMessage());
        header('Location: /plugins/reseller/?customer=' . rawurlencode($filegatorCustomer) .
               '&view=account&fm_error=sftp', true, 303);
        exit;
    }
}

new \Filegator\App(new \Filegator\Config\Config($config),
    \Filegator\Kernel\Request::createFromGlobals(), new \Filegator\Kernel\Response(),
    new \Filegator\Kernel\StreamedResponse(), new \Filegator\Container\Container());
