<?php
declare(strict_types=1);

if (empty($resources['ok']) || !is_array($resources['exclusions'] ?? null)):
?>
<p class="notice error"><?= $escape($resources['error'] ?? 'Backup exclusions are unavailable.') ?></p>
<?php return; endif;
$exclusions = $resources['exclusions'];
$labels = ['web' => 'WEB', 'dns' => 'DNS', 'mail' => 'MAIL',
           'db' => 'DB', 'cron' => 'CRON', 'user' => 'User files'];
$hints = ['web' => 'domain or domain:path1:path2', 'dns' => 'domain',
          'mail' => 'domain or domain:mailbox1:mailbox2', 'db' => 'database',
          'cron' => '* for all jobs', 'user' => 'directory or path'];
?>
<section><p><a href="?customer=<?= rawurlencode($selectedCustomer) ?>&amp;view=backup">Back to backups</a></p>
<h2>Backup exclusions</h2>
<p>Comma separated entries. Use * to exclude an entire category. Empty fields include everything in that category.</p>
<form method="post" action="?customer=<?= rawurlencode($selectedCustomer) ?>&amp;view=backup-exclusions">
<input type="hidden" name="token" value="<?= $escape($token) ?>">
<input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>">
<input type="hidden" name="action" value="resource-change">
<input type="hidden" name="kind" value="backup">
<input type="hidden" name="operation" value="exclusions">
<?php foreach ($labels as $key => $label):
    $values = $exclusions[$key] ?? [];
    if (!is_array($values)) $values = [];
    $values = array_filter($values, 'is_string');
?>
<label class="form-label"><?= $escape($label) ?> (<?= $escape($hints[$key]) ?>)
<input class="form-control" name="exclude_<?= $escape($key) ?>" value="<?= $escape(implode(', ', $values)) ?>" maxlength="4096"></label>
<?php endforeach; ?>
<button class="button" <?= $readOnly ? 'disabled' : '' ?>>Save exclusions</button>
</form></section>
