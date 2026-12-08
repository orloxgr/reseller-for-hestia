<?php
declare(strict_types=1);

if (empty($resources['ok'])): ?>
<p class="notice error"><?= $escape($resources['error'] ?? 'Applications are unavailable.') ?></p>
<?php return; endif;
$base = '?customer=' . rawurlencode($selectedCustomer) . '&amp;domain=' . rawurlencode($domain);
?>
<section><p><a href="?customer=<?= rawurlencode($selectedCustomer) ?>&amp;view=web-domain&amp;domain=<?= rawurlencode($domain) ?>">Back to WEB domain</a></p>
<h2>Install application / <?= $escape($domain) ?></h2>
<?php if ($view === 'quick-apps'): ?>
<ul><?php foreach (($resources['apps'] ?? []) as $entry): if (!is_array($entry)) continue; ?>
<li><a href="<?= $base ?>&amp;view=quick-app&amp;app=<?= rawurlencode((string) ($entry['id'] ?? '')) ?>"><?= $escape($entry['name'] ?? '') ?></a> <?= $escape($entry['version'] ?? '') ?></li>
<?php endforeach; ?></ul>
<?php else:
    $app = (string) ($resources['app'] ?? '');
    $fields = $resources['fields'] ?? [];
    if (!is_array($fields)) $fields = [];
?>
<p><a href="<?= $base ?>&amp;view=quick-apps">All applications</a></p>
<?php if (empty($resources['clean'])): ?><p class="notice">The WEB root contains files. Remove them before installing an application.</p><?php endif; ?>
<?php if (!empty($resources['databases'])): ?><p>To reuse a database, clear “Database create” and enter its existing password. Available customer databases:</p><ul><?php foreach ($resources['databases'] as $database): if (!is_array($database)) continue; ?><li><?= $escape($database['name'] ?? '') ?> · <?= $escape($database['user'] ?? '') ?> · <?= $escape($database['host'] ?? '') ?></li><?php endforeach; ?></ul><?php endif; ?>
<form method="post" action="<?= $base ?>&amp;view=quick-app&amp;app=<?= rawurlencode($app) ?>">
<input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="quick-app"><input type="hidden" name="operation" value="install"><input type="hidden" name="domain" value="<?= $escape($domain) ?>"><input type="hidden" name="app" value="<?= $escape($app) ?>">
<?php foreach ($fields as $key => $field):
    if (!is_string($key) || !is_array($field)) continue;
    $type = $field['type'] ?? 'text';
    $name = 'app_options[' . $key . ']';
    $default = $field['default'] ?? '';
    $label = (string) ($field['label'] ?? $key);
?>
<?php if ($type === 'boolean'): ?>
<input type="hidden" name="<?= $escape($name) ?>" value="false"><label class="form-label"><input type="checkbox" name="<?= $escape($name) ?>" value="true" <?= $default ? 'checked' : '' ?>><?= $escape($label) ?></label>
<?php elseif ($type === 'select'): ?>
<label class="form-label"><?= $escape($label) ?><select class="form-select" name="<?= $escape($name) ?>"><?php foreach (($field['choices'] ?? []) as $choice): if (!is_array($choice)) continue; $value = (string) ($choice['value'] ?? ''); ?><option value="<?= $escape($value) ?>" <?= (string) $default === $value ? 'selected' : '' ?>><?= $escape($choice['label'] ?? $value) ?></option><?php endforeach; ?></select></label>
<?php elseif ($type === 'text' || $type === 'password'): ?>
<label class="form-label"><?= $escape($label) ?><input class="form-control" name="<?= $escape($name) ?>" type="<?= $type ?>" value="<?= $type === 'password' ? '' : $escape((string) $default) ?>" maxlength="512" <?= $type === 'password' ? 'autocomplete="new-password"' : '' ?>></label>
<?php endif; ?>
<?php endforeach; ?>
<button class="button" <?= ($readOnly || empty($resources['clean'])) ? 'disabled' : '' ?>>Install <?= $escape($app) ?></button>
</form>
<?php endif; ?></section>
