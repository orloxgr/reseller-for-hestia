<?php
declare(strict_types=1);

if (empty($resources['ok']) || !is_array($resources['components'] ?? null)):
?>
<p class="notice error"><?= $escape($resources['error'] ?? 'Snapshot contents are unavailable.') ?></p>
<?php return; endif;
$snapshot = (string) ($resources['snapshot'] ?? '');
if (!preg_match('/^[a-f0-9]{64}$/D', $snapshot)) return;
$url = '?customer=' . rawurlencode($selectedCustomer) . '&amp;view=backup-incremental-detail&amp;snapshot=' . rawurlencode($snapshot);
$labels = ['web' => 'WEB domain', 'dns' => 'DNS domain', 'mail' => 'MAIL domain',
           'db' => 'Database', 'cron' => 'Cron jobs', 'udir' => 'User directory'];
?>
<section>
<p><a href="?customer=<?= rawurlencode($selectedCustomer) ?>&amp;view=backup-incremental">Back to snapshots</a></p>
<h2>Snapshot <?= $escape(substr($snapshot, 0, 8)) ?></h2>
<p><a href="?customer=<?= rawurlencode($selectedCustomer) ?>&amp;view=backup-incremental-files&amp;snapshot=<?= rawurlencode($snapshot) ?>">Browse snapshot files</a></p>
<details><summary>Restore whole snapshot</summary><form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="backup-incremental"><input type="hidden" name="operation" value="restore"><input type="hidden" name="snapshot" value="<?= $escape($snapshot) ?>"><label class="form-label">Type <?= $escape($snapshot) ?><input class="form-control" name="confirm" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Schedule full restore</button></form></details>
<div class="units-table" role="table"><div class="units-table-header" role="row"><div class="units-table-cell" role="columnheader">Type</div><div class="units-table-cell" role="columnheader">Contents</div><div class="units-table-cell" role="columnheader">Action</div></div>
<?php foreach ($labels as $component => $label): foreach (($resources['components'][$component] ?? []) as $object):
    if (!is_string($object)) continue; ?>
<div class="units-table-row" role="row"><div class="units-table-cell" role="cell"><?= $escape($label) ?></div><div class="units-table-cell" role="cell"><?= $escape($object) ?></div><div class="units-table-cell" role="cell">
<?php if ($component !== 'udir'): ?>
<details><summary>Restore</summary><form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="backup-incremental"><input type="hidden" name="operation" value="restore-item"><input type="hidden" name="snapshot" value="<?= $escape($snapshot) ?>"><input type="hidden" name="component" value="<?= $escape($component) ?>"><input type="hidden" name="object" value="<?= $escape($object) ?>"><label class="form-label">Type <?= $escape($component . ':' . $object) ?><input class="form-control" name="confirm" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Schedule restore</button></form></details>
<?php endif; ?>
</div></div>
<?php endforeach; endforeach; ?>
</div>
</section>
