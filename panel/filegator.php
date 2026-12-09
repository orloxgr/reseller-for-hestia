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
// Keep the native FileGator Exit link visible on the right at narrow widths.
// FileGator's mobile burger puts it in a dropdown that can appear empty when
// the panel is shown in a narrow side window.
$viewConfig =& $config['services']['Filegator\\Services\\View\\ViewInterface']['config'];
$viewConfig['add_to_head'] = (string) ($viewConfig['add_to_head'] ?? '') . '
<style>
@media screen and (max-width: 1023.99px) {
    nav.navbar { display: flex; align-items: center; }
    nav.navbar .navbar-burger { display: none !important; }
    nav.navbar .navbar-menu {
        display: flex !important;
        flex-grow: 1;
        align-items: stretch;
        padding: 0 !important;
        background: transparent !important;
        box-shadow: none !important;
    }
    nav.navbar .navbar-end { display: flex !important; margin-left: auto; }
    nav.navbar .navbar-end .navbar-item { display: flex; align-items: center; white-space: nowrap; }
}
@media screen and (max-width: 600px) {
    nav.navbar .navbar-end .navbar-item.profile { display: none !important; }
}
</style>';
// FileGator's built-in Exit invokes its logout API before navigating. That
// can leave the reseller on Hestia's login page, and the Vue link has no href.
// Turn only this addon route's Exit into a direct, keyboard-accessible link.
$viewConfig['add_to_body'] = (string) ($viewConfig['add_to_body'] ?? '') .
    '<script>
(function () {
    "use strict";
    var destination = ' . json_encode($resellerReturnUrl,
        JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_THROW_ON_ERROR) . ';
    function wireExit() {
        var link = document.querySelector("nav.navbar .navbar-item.logout");
        if (link && link.getAttribute("href") !== destination) {
            link.setAttribute("href", destination);
            link.setAttribute("aria-label", "Exit to Control Panel");
        }
    }
    document.addEventListener("click", function (event) {
        var link = event.target.closest("nav.navbar .navbar-item.logout");
        if (!link) return;
        event.preventDefault();
        event.stopImmediatePropagation();
        window.location.assign(destination);
    }, true);
    var observer = new MutationObserver(wireExit);
    observer.observe(document.body, { childList: true, subtree: true });
    wireExit();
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
