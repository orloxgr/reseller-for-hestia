<?php
declare(strict_types=1);

// Rendered inside the owned aggregate BACKUP row by aggregate_resources.php.
?>
<?php if ($backupCached): ?>
<li class="units-table-row-action"><a class="units-table-row-action-link" href="?customer=<?= rawurlencode($customerName) ?>&amp;backup_download=<?= rawurlencode($name) ?>" title="Download <?= $escape($name) ?>" aria-label="Download <?= $escape($name) ?> for <?= $escape($customerName) ?>"><i class="fas fa-file-arrow-down icon-lightblue" aria-hidden="true"></i><span class="u-hide-desktop">Download</span></a></li>
<?php endif; ?>
<?php if (!$readOnly): ?>
<?php if ($backupRemote): ?>
<li class="units-table-row-action"><form method="post" action="<?= $actionUrl ?>">
<input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="resource-change">
<input type="hidden" name="customer" value="<?= $escape($customerName) ?>"><input type="hidden" name="kind" value="backup">
<input type="hidden" name="operation" value="fetch"><input type="hidden" name="backup" value="<?= $escape($name) ?>">
<button class="units-table-row-action-link" title="Fetch <?= $escape($name) ?>" aria-label="Fetch <?= $escape($name) ?> for <?= $escape($customerName) ?>"><i class="fas fa-cloud-arrow-down icon-blue" aria-hidden="true"></i><span class="u-hide-desktop">Fetch remote</span></button>
</form></li>
<?php endif; ?>
<?php if (!$backupNeedsFetch): ?>
<li class="units-table-row-action"><details><summary class="units-table-row-action-link" title="Restore <?= $escape($name) ?>" aria-label="Restore <?= $escape($name) ?> for <?= $escape($customerName) ?>"><i class="fas fa-arrow-rotate-left icon-green" aria-hidden="true"></i><span class="u-hide-desktop">Restore</span></summary>
<form method="post" action="<?= $actionUrl ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="customer" value="<?= $escape($customerName) ?>"><input type="hidden" name="kind" value="backup"><input type="hidden" name="operation" value="restore"><input type="hidden" name="backup" value="<?= $escape($name) ?>">
<label class="form-label">Type <?= $escape($name) ?> to restore<input class="form-control" name="confirm" maxlength="255" autocomplete="off" required></label><button class="button">Schedule restore</button></form></details></li>
<?php endif; ?>
<?php if (!$backupLegacyGoogle): ?>
<li class="units-table-row-action"><details><summary class="units-table-row-action-link" title="Delete <?= $escape($name) ?>" aria-label="Delete <?= $escape($name) ?> for <?= $escape($customerName) ?>"><i class="fas fa-trash icon-red" aria-hidden="true"></i><span class="u-hide-desktop">Delete</span></summary>
<form method="post" action="<?= $actionUrl ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="resource-change"><input type="hidden" name="customer" value="<?= $escape($customerName) ?>"><input type="hidden" name="kind" value="backup"><input type="hidden" name="operation" value="delete"><input type="hidden" name="backup" value="<?= $escape($name) ?>">
<label class="form-label">Type <?= $escape($name) ?> to delete<input class="form-control" name="confirm" maxlength="255" autocomplete="off" required></label><button class="button">Delete permanently</button></form></details></li>
<?php endif; ?>
<?php endif; ?>
