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
<?php if (!empty($resources['fetch_required'])): ?><p class="notice">Hestia 1.10.10 cannot fetch this legacy Google archive. Ask the administrator to provide a local copy before restoring a component.</p><?php endif; ?>
<p>Select one or more components to schedule a restore. Existing data in those components may be replaced.</p>
<form id="backup-selected-restore" method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="backup"><input type="hidden" name="operation" value="restore-selected"><input type="hidden" name="backup" value="<?= $escape($backup) ?>"><label class="form-label">Type <?= $escape($backup) ?> to confirm<input class="form-control" name="confirm" required></label><button class="button" <?= ($readOnly || !empty($resources['fetch_required'])) ? 'disabled' : '' ?>>Schedule selected restore</button></form>
<div class="units-table" role="table"><div class="units-table-header" role="row"><div class="units-table-cell" role="columnheader">Select</div><div class="units-table-cell" role="columnheader">Type</div><div class="units-table-cell" role="columnheader">Object</div><div class="units-table-cell" role="columnheader">Restore</div></div>
<?php foreach (($resources['components'] ?? []) as $component => $objects):
    if (!isset($labels[$component]) || !is_array($objects)) continue;
    foreach ($objects as $object): if (!is_string($object)) continue;
    $confirmation = $component . ':' . $object;
?>
<div class="units-table-row" role="row"><div class="units-table-cell" role="cell"><input type="checkbox" name="selected[]" value="<?= $escape($confirmation) ?>" form="backup-selected-restore" aria-label="Select <?= $escape($confirmation) ?>" <?= ($readOnly || !empty($resources['fetch_required'])) ? 'disabled' : '' ?>></div><div class="units-table-cell" role="cell"><?= $escape($labels[$component]) ?></div><div class="units-table-cell" role="cell"><?= $escape($object) ?></div><div class="units-table-cell" role="cell">
<form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="backup"><input type="hidden" name="operation" value="restore-item"><input type="hidden" name="backup" value="<?= $escape($backup) ?>"><input type="hidden" name="component" value="<?= $escape($component) ?>"><input type="hidden" name="object" value="<?= $escape($object) ?>"><label class="form-label">Type <?= $escape($confirmation) ?><input class="form-control" name="confirm" required></label><button class="button" <?= ($readOnly || !empty($resources['fetch_required'])) ? 'disabled' : '' ?>>Schedule restore</button></form>
</div></div>
<?php endforeach; endforeach; ?>
</div></section>
