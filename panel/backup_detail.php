<?php
declare(strict_types=1);

if (empty($resources['ok']) || !is_array($resources['components'] ?? null)):
?>
<p class="notice error"><?= $escape($resources['error'] ?? 'Backup contents are unavailable.') ?></p>
<?php return; endif;
$backup = (string) ($resources['backup'] ?? '');
$url = '?customer=' . rawurlencode($selectedCustomer) . '&amp;view=backup-detail&amp;backup=' . rawurlencode($backup);
$labels = ['web' => 'WEB domain', 'dns' => 'DNS zone', 'mail' => 'MAIL domain',
           'db' => 'Database', 'cron' => 'CRON jobs', 'udir' => 'User directory'];
?>
<section><p><a href="?customer=<?= rawurlencode($selectedCustomer) ?>&amp;view=backup">Back to backups</a></p>
<h2><?= $escape($backup) ?></h2>
<?php if (!empty($resources['fetch_required'])): ?><p class="notice">Fetch this remote archive from the Backups page before restoring a component.</p><?php endif; ?>
<p>Select one or more components to schedule a restore. Existing data in those components may be replaced.</p>
<form id="backup-selected-restore" method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="backup"><input type="hidden" name="operation" value="restore-selected"><input type="hidden" name="backup" value="<?= $escape($backup) ?>"><label>Type <?= $escape($backup) ?> to confirm<input name="confirm" required></label><button class="button" <?= ($readOnly || !empty($resources['fetch_required'])) ? 'disabled' : '' ?>>Schedule selected restore</button></form>
<table><thead><tr><th>Select</th><th>Type</th><th>Object</th><th>Restore</th></tr></thead><tbody>
<?php foreach (($resources['components'] ?? []) as $component => $objects):
    if (!isset($labels[$component]) || !is_array($objects)) continue;
    foreach ($objects as $object): if (!is_string($object)) continue;
    $confirmation = $component . ':' . $object;
?>
<tr><td><input type="checkbox" name="selected[]" value="<?= $escape($confirmation) ?>" form="backup-selected-restore" aria-label="Select <?= $escape($confirmation) ?>" <?= ($readOnly || !empty($resources['fetch_required'])) ? 'disabled' : '' ?>></td><td><?= $escape($labels[$component]) ?></td><td><?= $escape($object) ?></td><td>
<form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="backup"><input type="hidden" name="operation" value="restore-item"><input type="hidden" name="backup" value="<?= $escape($backup) ?>"><input type="hidden" name="component" value="<?= $escape($component) ?>"><input type="hidden" name="object" value="<?= $escape($object) ?>"><label>Type <?= $escape($confirmation) ?><input name="confirm" required></label><button class="button" <?= ($readOnly || !empty($resources['fetch_required'])) ? 'disabled' : '' ?>>Schedule restore</button></form>
</td></tr>
<?php endforeach; endforeach; ?>
</tbody></table></section>
