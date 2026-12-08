<?php
declare(strict_types=1);

// Invoke Hestia's own AppWizard from the addon backend. Input and output use
// JSON on pipes so installer credentials never appear in the process arguments.
define('HESTIA_DIR_BIN', '/usr/local/hestia/bin/');
require_once '/usr/local/hestia/web/src/init.php';

use Hestia\System\HestiaApp;
use Hestia\WebApp\AppWizard;

function reply(array $data): never {
    while (ob_get_level() > 0) ob_end_clean();
    echo json_encode($data, JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE), "\n";
    exit(empty($data['ok']) ? 1 : 0);
}

function installer(string $app, HestiaApp $context): object {
    if (!preg_match('/^[A-Za-z][A-Za-z0-9]{0,40}$/D', $app)) {
        throw new RuntimeException('Invalid application.');
    }
    $folder = '/usr/local/hestia/web/src/app/WebApp/Installers/' . $app;
    if (!is_file($folder . '/' . $app . 'Setup.php')) {
        throw new RuntimeException('Application is unavailable.');
    }
    $class = 'Hestia\\WebApp\\Installers\\' . $app . '\\' . $app . 'Setup';
    if (!class_exists($class)) {
        throw new RuntimeException('Application is unavailable.');
    }
    return new $class($context);
}

function publicFields(array $raw): array {
    $fields = [];
    foreach ($raw as $name => $definition) {
        if (!is_string($name) || !preg_match('/^[A-Za-z][A-Za-z0-9_]{0,63}$/D', $name)) continue;
        $type = is_array($definition) ? ($definition['type'] ?? 'text') : $definition;
        if (!in_array($type, ['text', 'password', 'select', 'boolean'], true)) continue;
        $choices = [];
        foreach (is_array($definition) ? ($definition['options'] ?? []) : [] as $key => $label) {
            if (!is_scalar($label)) continue;
            $value = is_int($key) ? (string) $label : (string) $key;
            $choices[] = ['value' => $value, 'label' => (string) $label];
        }
        $default = is_array($definition) ? ($definition['value'] ?? '') : '';
        $fields[$name] = [
            'type' => $type,
            'default' => $type === 'password' ? '' : (is_bool($default) ? $default : (string) $default),
            'choices' => $choices,
            'label' => is_array($definition) && is_string($definition['label'] ?? null)
                ? $definition['label'] : ucwords(str_replace('_', ' ', $name)),
        ];
    }
    return $fields;
}

ob_start();
try {
    $input = json_decode(stream_get_contents(STDIN), true, 32, JSON_THROW_ON_ERROR);
    if (!is_array($input)) throw new RuntimeException('Invalid request.');
    $mode = $input['mode'] ?? null;
    $user = $input['customer'] ?? null;
    $domain = $input['domain'] ?? null;
    $app = $input['app'] ?? null;
    if (!is_string($user) || !preg_match('/^[a-z][a-z0-9]{0,31}$/D', $user) ||
        !is_string($domain) || !preg_match('/^[a-z0-9.-]{4,253}$/D', $domain)) {
        throw new RuntimeException('Invalid customer domain.');
    }
    $_SESSION['user'] = $user;
    $_SESSION['userContext'] = 'user';
    $context = new HestiaApp();
    if (!$context->userOwnsDomain($domain)) throw new RuntimeException('Domain is unavailable.');

    if ($mode === 'list') {
        $apps = [];
        foreach (glob('/usr/local/hestia/web/src/app/WebApp/Installers/*/*Setup.php') ?: [] as $path) {
            $id = basename(dirname($path));
            if (basename($path) !== $id . 'Setup.php') continue;
            try {
                $info = installer($id, $context)->getInfo();
                if ($info->isInstallable()) {
                    $apps[] = ['id' => $id, 'name' => $info->name,
                               'version' => $info->version, 'group' => $info->group];
                }
            } catch (Throwable $ignored) {
                continue;
            }
        }
        reply(['ok' => true, 'apps' => $apps]);
    }
    if (!is_string($app)) throw new RuntimeException('Application is missing.');
    $setup = installer($app, $context);
    if (!$setup->getInfo()->isInstallable()) throw new RuntimeException('Application is unavailable.');
    $wizard = new AppWizard($setup, $domain, $context);
    if ($mode === 'options') {
        reply(['ok' => true, 'app' => $app, 'fields' => publicFields($wizard->getOptions()),
               'clean' => $wizard->isDomainRootClean()]);
    }
    if ($mode !== 'install' || !is_array($input['options'] ?? null)) {
        throw new RuntimeException('Invalid installer request.');
    }
    if (!$wizard->isDomainRootClean()) {
        throw new RuntimeException('Web root contains files.');
    }
    $system = shell_exec('/usr/local/hestia/bin/v-list-sys-config json');
    $settings = is_string($system) ? json_decode($system, true) : null;
    if (!is_array($settings['config'] ?? null)) throw new RuntimeException('System configuration unavailable.');
    foreach (['WEB_SYSTEM', 'WEB_BACKEND'] as $name) {
        $_SESSION[$name] = $settings['config'][$name] ?? '';
    }
    $options = [];
    foreach ($input['options'] as $name => $value) {
        if (!is_string($name) || !preg_match('/^[A-Za-z][A-Za-z0-9_]{0,63}$/D', $name) ||
            !(is_string($value) || is_bool($value))) {
            throw new RuntimeException('Invalid installer option.');
        }
        $options['webapp_' . $name] = $value;
    }
    $options['webapp_install_directory'] = '/';
    $wizard->execute($options);
    reply(['ok' => true]);
} catch (Throwable $ignored) {
    reply(['ok' => false, 'error' => 'Hestia application operation failed.']);
}
