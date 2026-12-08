<?php
declare(strict_types=1);

if (empty($resources['ok']) || !is_array($resources['nodes'] ?? null)):
?>
<p class="notice error"><?= $escape($resources['error'] ?? 'Snapshot files are unavailable.') ?></p>
<?php return; endif;
$snapshot = (string) ($resources['snapshot'] ?? '');
$folder = (string) ($resources['folder'] ?? '');
if (!preg_match('/^[a-f0-9]{64}$/D', $snapshot)) return;
$base = '?customer=' . rawurlencode($selectedCustomer) . '&amp;view=backup-incremental-files&amp;snapshot=' . rawurlencode($snapshot);
$url = $base . '&amp;folder=' . rawurlencode($folder);
$page = (int) ($resources['page'] ?? 0);
$total = (int) ($resources['total'] ?? 0);
?>
<section>
<p><a href="?customer=<?= rawurlencode($selectedCustomer) ?>&amp;view=backup-incremental">Back to snapshots</a><?php if ($folder !== '/home/' . $selectedCustomer): ?> · <a href="<?= $base ?>&amp;folder=<?= rawurlencode(dirname($folder)) ?>">Parent folder</a><?php endif; ?></p>
<h2>Snapshot files</h2><p><?= $escape($folder) ?></p>
<div class="units-table" role="table"><div class="units-table-header" role="row"><div class="units-table-cell" role="columnheader">Name</div><div class="units-table-cell" role="columnheader">Type</div><div class="units-table-cell" role="columnheader">Size</div><div class="units-table-cell" role="columnheader">Action</div></div>
<?php foreach ($resources['nodes'] as $node): if (!is_array($node)) continue;
    $path = (string) ($node['path'] ?? '');
    $type = (string) ($node['type'] ?? ''); ?>
<div class="units-table-row" role="row"><div class="units-table-cell" role="cell"><?php if ($type === 'dir'): ?><a href="<?= $base ?>&amp;folder=<?= rawurlencode($path) ?>"><?= $escape($node['name'] ?? '') ?></a><?php else: ?><?= $escape($node['name'] ?? '') ?><?php endif; ?></div><div class="units-table-cell" role="cell"><?= $escape($type) ?></div><div class="units-table-cell" role="cell"><?= $escape($node['size'] ?? '') ?></div><div class="units-table-cell" role="cell">
<?php if (!empty($node['restorable'])): ?><details><summary>Restore</summary><form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="backup-incremental"><input type="hidden" name="operation" value="restore-file"><input type="hidden" name="snapshot" value="<?= $escape($snapshot) ?>"><input type="hidden" name="path" value="<?= $escape($path) ?>"><label class="form-label">Type <?= $escape($path) ?><input class="form-control" name="confirm" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Schedule restore</button></form></details><?php endif; ?>
</div></div>
<?php endforeach; ?></div>
<?php if ($page > 0): ?><a href="<?= $url ?>&amp;page=<?= $page - 1 ?>">Previous</a><?php endif; ?>
<?php if (($page + 1) * 200 < $total): ?> <a href="<?= $url ?>&amp;page=<?= $page + 1 ?>">Next</a><?php endif; ?>
<p><?= $escape($total) ?> entries</p>
</section>
