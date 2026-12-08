<?php
declare(strict_types=1);

if (empty($resources['ok']) || !is_array($resources['snapshots'] ?? null)):
?>
<p class="notice error"><?= $escape($resources['error'] ?? 'Incremental backups are unavailable.') ?></p>
<?php return; endif;
$url = '?customer=' . rawurlencode($selectedCustomer) . '&amp;view=backup-incremental';
?>
<section>
<p><a href="?customer=<?= rawurlencode($selectedCustomer) ?>&amp;view=backup">Back to backups</a></p>
<h2>Incremental snapshots</h2>
<?php $nativeQueue = is_array($resources['native_queue'] ?? null) ? $resources['native_queue'] : []; ?>
<?php if (!empty($nativeQueue['backup']) || !empty($nativeQueue['restore'])): ?>
<p class="notice">Hestia has a <?= !empty($nativeQueue['backup']) ? 'snapshot' : '' ?><?= !empty($nativeQueue['backup']) && !empty($nativeQueue['restore']) ? ' and ' : '' ?><?= !empty($nativeQueue['restore']) ? 'restore' : '' ?> task for this customer in its backup queue. It may be waiting, running or awaiting retry after a failure. Refresh to check the queue; verify the snapshot or restored content when the task leaves it.</p>
<?php endif; ?>
<?php if (!empty($resources['snapshot_error'])): ?><p class="notice error">Snapshots are unavailable. Ask the administrator to inspect Hestia's backup log.</p><?php endif; ?>
<form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="backup-incremental"><input type="hidden" name="operation" value="create"><button class="button" <?= $readOnly || !empty($resources['snapshot_error']) ? 'disabled' : '' ?>>Schedule snapshot</button></form>
<table><thead><tr><th>Snapshot</th><th>Date</th><th>Host</th><th>Action</th></tr></thead><tbody>
<?php foreach ($resources['snapshots'] as $snapshot):
    if (!is_array($snapshot) || !is_string($snapshot['id'] ?? null) ||
        !preg_match('/^[a-f0-9]{64}$/D', $snapshot['id'])) continue; ?>
<tr><td><a href="?customer=<?= rawurlencode($selectedCustomer) ?>&amp;view=backup-incremental-detail&amp;snapshot=<?= rawurlencode($snapshot['id']) ?>"><?= $escape($snapshot['short_id'] ?? '') ?></a></td><td><?= $escape($snapshot['time'] ?? '') ?></td><td><?= $escape($snapshot['hostname'] ?? '') ?></td><td><a href="?customer=<?= rawurlencode($selectedCustomer) ?>&amp;view=backup-incremental-files&amp;snapshot=<?= rawurlencode($snapshot['id']) ?>">Browse files</a>
<details><summary>Delete snapshot</summary><form method="post" action="<?= $url ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="kind" value="backup-incremental"><input type="hidden" name="operation" value="delete"><input type="hidden" name="snapshot" value="<?= $escape($snapshot['id']) ?>"><label>Type <?= $escape($snapshot['id']) ?><input name="confirm" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Delete permanently</button></form></details>
</td></tr>
<?php endforeach; ?>
</tbody></table>
</section>
