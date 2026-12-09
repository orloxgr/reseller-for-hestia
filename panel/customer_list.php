<?php
declare(strict_types=1);

$customerQuery = is_string($_GET['q'] ?? null) ? trim($_GET['q']) : '';
$customerQuery = substr($customerQuery, 0, 100);
$customerSort = is_string($_GET['sort'] ?? null) ? $_GET['sort'] : 'name';
if (!in_array($customerSort, ['name', 'package', 'status'], true)) $customerSort = 'name';
$customerRows = array_values(array_filter($state['customers'] ?? [], 'is_array'));
if ($customerQuery !== '') {
    $customerRows = array_values(array_filter($customerRows, static function (array $row) use ($customerQuery): bool {
        foreach (['username', 'name', 'email', 'package'] as $field) {
            if (stripos((string) ($row[$field] ?? ''), $customerQuery) !== false) return true;
        }
        return false;
    }));
}
usort($customerRows, static function (array $left, array $right) use ($customerSort): int {
    $field = $customerSort === 'name' ? 'username' : $customerSort;
    return strcasecmp((string) ($left[$field] ?? ''), (string) ($right[$field] ?? ''))
        ?: strcasecmp((string) ($left['username'] ?? ''), (string) ($right['username'] ?? ''));
});
$selectAllCustomers = count($customerRows) <= 20;
$statusLabels = ['active' => 'Active', 'deletion_pending' => 'Deletion pending review',
                 'web_ip_pending' => 'WEB IP recovery needed',
                 'dkim_pending' => 'DKIM recovery needed', 'identity_changed' => 'Account changed'];
$serviceColumns = [
    'web' => ['Web domains', 'fa-earth-americas', 'web_count'],
    'dns' => ['DNS zones', 'fa-book-atlas', 'dns_count'],
    'mail' => ['Mail domains', 'fa-envelopes-bulk', 'mail_count'],
    'db' => ['Databases', 'fa-database', 'db_count'],
    'backup' => ['Backups', 'fa-file-zipper', 'backup_count'],
];
?>
<div class="toolbar reseller-customer-toolbar"><div class="toolbar-inner">
<div class="toolbar-buttons"><a class="button button-secondary" href="?add=customer"><i class="fas fa-circle-plus icon-green" aria-hidden="true"></i> Add User</a></div>
<div class="toolbar-right">
<?php if (!$readOnly && $customerRows): ?><form id="reseller-bulk-customers" class="reseller-bulk-customers" method="post"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="bulk-customer-state"><label class="u-hidden-visually" for="reseller-bulk-operation">Apply to selected customers</label><select class="form-select" id="reseller-bulk-operation" name="bulk_operation" required><option value="">Apply to selected</option><option value="suspend">Suspend</option><option value="unsuspend">Restore</option></select><button class="button button-secondary" title="Apply to selected customers" aria-label="Apply to selected customers"><i class="fas fa-arrow-right" aria-hidden="true"></i></button></form><?php endif; ?>
<div class="toolbar-sorting"><form method="get" action="/plugins/reseller/"><input type="hidden" name="q" value="<?= $escape($customerQuery) ?>"><label for="reseller-customer-sort">Sort by:</label><select class="form-select" id="reseller-customer-sort" name="sort"><option value="name" <?= $customerSort === 'name' ? 'selected' : '' ?>>Name</option><option value="package" <?= $customerSort === 'package' ? 'selected' : '' ?>>Package</option><option value="status" <?= $customerSort === 'status' ? 'selected' : '' ?>>Status</option></select><button class="toolbar-input-submit" title="Sort customers" aria-label="Sort customers"><i class="fas fa-arrow-right" aria-hidden="true"></i></button></form></div>
<div class="toolbar-search"><form method="get" action="/plugins/reseller/"><input type="hidden" name="sort" value="<?= $escape($customerSort) ?>"><input class="form-control" type="search" name="q" value="<?= $escape($customerQuery) ?>" placeholder="Search customers" aria-label="Search customers"><button class="toolbar-input-submit" title="Search customers" aria-label="Search customers"><i class="fas fa-magnifying-glass" aria-hidden="true"></i></button></form></div>
</div></div></div>
<?php if (!$readOnly && !$selectAllCustomers): ?><p class="muted">Select up to 20 customer accounts at a time.</p><?php endif; ?>
<?php if (!empty($state['pending_operations'])): ?><section><h2>Pending customer operations</h2><p class="muted">An administrator must review these Hestia accounts before the customer can be used again.</p><ul><?php foreach ($state['pending_operations'] as $pending): ?><li><?= $escape($pending['username'] ?? '') ?> — <?= $escape($pending['kind'] ?? '') ?> — <?= $escape($pending['native'] ?? '') ?></li><?php endforeach; ?></ul></section><?php endif; ?>
<section class="reseller-customer-list"><h2 class="u-hide-desktop">Users</h2>
<div class="units-table" role="table"><div class="units-table-header" role="row">
<div class="units-table-cell reseller-bulk-select" role="columnheader"><?php if ($selectAllCustomers): ?><input type="checkbox" id="reseller-select-all-customers" aria-label="Select all visible customers" <?= $readOnly ? 'disabled' : '' ?>><?php endif; ?></div><div class="units-table-cell" role="columnheader">Name</div><div class="units-table-cell" role="columnheader"><span class="u-hidden-visually">Actions</span></div><div class="units-table-cell" role="columnheader">Package</div><div class="units-table-cell" role="columnheader">IPs</div><div class="units-table-cell" role="columnheader">Disk</div><div class="units-table-cell" role="columnheader">Bandwidth</div>
<?php foreach ($serviceColumns as $column): ?><div class="units-table-cell compact" role="columnheader"><i class="fas <?= $escape($column[1]) ?>" title="<?= $escape($column[0]) ?>" aria-hidden="true"></i><span class="u-hidden-visually"><?= $escape($column[0]) ?></span></div><?php endforeach; ?>
</div>
<?php foreach ($customerRows as $customer):
    $username = (string) ($customer['username'] ?? '');
    $active = ($customer['status'] ?? '') === 'active';
    $suspended = !empty($customer['suspended']);
    $status = $suspended ? 'Suspended' : ($statusLabels[$customer['status'] ?? ''] ?? 'Account changed');
    $customerUrl = '?customer=' . rawurlencode($username);
?><div class="units-table-row <?= $suspended ? 'disabled' : '' ?>" role="row">
<div class="units-table-cell reseller-bulk-select" role="cell"><?php if ($active && !$readOnly): ?><input type="checkbox" form="reseller-bulk-customers" name="selected_customers[]" value="<?= $escape($username) ?>" aria-label="Select <?= $escape($username) ?>"><?php endif; ?></div>
<div class="units-table-cell units-table-heading-cell" role="cell"><span class="u-text-bold"><?php if ($active): ?><a href="<?= $customerUrl ?>" title="Manage <?= $escape($username) ?>"><?= $escape($username) ?></a><?php else: ?><?= $escape($username) ?><?php endif; ?></span><?php if (!empty($customer['name'])): ?> (<?= $escape($customer['name']) ?>)<?php endif; ?><?php if (!empty($customer['email'])): ?><p class="u-text-truncate" title="<?= $escape($customer['email']) ?>"><?= $escape($customer['email']) ?></p><?php endif; ?><?php if ($status !== 'Active'): ?><small class="reseller-customer-status"><?= $escape($status) ?></small><?php endif; ?></div>
<div class="units-table-cell" role="cell"><ul class="units-table-row-actions">
<?php if ($active): ?><li class="units-table-row-action"><a class="units-table-row-action-link" href="<?= $customerUrl ?>" title="Manage <?= $escape($username) ?>" aria-label="Manage <?= $escape($username) ?>"><i class="fas fa-right-to-bracket icon-green" aria-hidden="true"></i><span class="u-hide-desktop">Manage</span></a></li>
<li class="units-table-row-action"><form method="post"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($username) ?>"><input type="hidden" name="action" value="<?= $suspended ? 'unsuspend' : 'suspend' ?>"><button class="units-table-row-action-link" title="<?= $suspended ? 'Restore' : 'Suspend' ?> <?= $escape($username) ?>" <?= $readOnly ? 'disabled' : '' ?>><i class="fas <?= $suspended ? 'fa-play icon-green' : 'fa-pause icon-highlight' ?>" aria-hidden="true"></i><span class="u-hide-desktop"><?= $suspended ? 'Restore' : 'Suspend' ?></span></button></form></li>
<li class="units-table-row-action"><details><summary class="units-table-row-action-link" title="Change package"><i class="fas fa-box icon-orange" aria-hidden="true"></i><span class="u-hide-desktop">Change package</span></summary><form method="post"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($username) ?>"><input type="hidden" name="action" value="change-package"><select class="form-select" name="package" aria-label="Package for <?= $escape($username) ?>"><?php foreach ($allowed as $package): ?><option value="<?= $escape($package) ?>" <?= ($customer['package'] ?? '') === $package ? 'selected' : '' ?>><?= $escape($package) ?></option><?php endforeach; ?></select><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Change</button></form></details></li>
<li class="units-table-row-action"><details><summary class="units-table-row-action-link" title="Delete customer"><i class="fas fa-trash icon-red" aria-hidden="true"></i><span class="u-hide-desktop">Delete</span></summary><form method="post"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="customer" value="<?= $escape($username) ?>"><input type="hidden" name="action" value="delete-customer"><label class="form-label">Type <?= $escape($username) ?><input class="form-control" name="confirm" required></label><button class="button" <?= $readOnly ? 'disabled' : '' ?>>Delete permanently</button></form></details></li><?php endif; ?>
</ul></div>
<div class="units-table-cell u-text-bold" role="cell"><?= $escape($customer['package'] ?? '—') ?></div><div class="units-table-cell" role="cell"><?= $escape($customer['ips'] ?? '—') ?></div>
<div class="units-table-cell u-text-no-wrap" role="cell"><?php if ($active): ?><?= $escape(humanize_usage_size($customer['disk_used'] ?? '0', 1)) ?> <?= $escape(humanize_usage_measure($customer['disk_used'] ?? '0')) ?> / <?= $escape(humanize_usage_size($customer['disk_limit'] ?? 'unlimited', 1)) ?> <?= $escape(humanize_usage_measure($customer['disk_limit'] ?? 'unlimited')) ?><?php else: ?>—<?php endif; ?></div>
<div class="units-table-cell u-text-no-wrap" role="cell"><?php if ($active): ?><?= $escape(humanize_usage_size($customer['bandwidth_used'] ?? '0', 1)) ?> <?= $escape(humanize_usage_measure($customer['bandwidth_used'] ?? '0')) ?> / <?= $escape(humanize_usage_size($customer['bandwidth_limit'] ?? 'unlimited', 1)) ?> <?= $escape(humanize_usage_measure($customer['bandwidth_limit'] ?? 'unlimited')) ?><?php else: ?>—<?php endif; ?></div>
<?php foreach ($serviceColumns as $service => $column): ?><div class="units-table-cell compact" role="cell"><?php if ($active && !empty($services[$service])): ?><a href="<?= $customerUrl ?>&amp;view=<?= rawurlencode($service) ?>" title="<?= $escape($column[0]) ?> for <?= $escape($username) ?>" aria-label="<?= $escape($column[0]) ?> for <?= $escape($username) ?>"><span class="units-table-badge"><?= $escape($customer[$column[2]] ?? '0') ?></span></a><?php else: ?>—<?php endif; ?></div><?php endforeach; ?>
</div><?php endforeach; ?>
</div><div class="units-table-footer"><p><?= $escape(count($customerRows)) ?> of <?= $escape(count($state['customers'] ?? [])) ?> customer accounts</p></div></section>
