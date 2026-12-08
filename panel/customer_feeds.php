<?php
declare(strict_types=1);

if (empty($resources['ok']) || !is_array($resources['rows'] ?? null)):
?>
<p class="notice error"><?= $escape($resources['error'] ?? 'Customer information is unavailable.') ?></p>
<?php return; endif;
$rows = array_reverse($resources['rows'], true);
$page = max(0, (int) ($resources['page'] ?? 0));
$pageSize = max(1, (int) ($resources['page_size'] ?? 100));
$total = max(0, (int) ($resources['total'] ?? count($rows)));
$lastPage = max(0, (int) ceil($total / $pageSize) - 1);
$pageLink = '?customer=' . rawurlencode($selectedCustomer) . '&amp;view=' . rawurlencode($view) . '&amp;page=';
$titles = ['stats' => 'Monthly statistics', 'history' => 'Activity history',
           'logins' => 'Login history', 'notifications' => 'Notifications'];
$columns = [
    'history' => ['DATE' => 'Date', 'TIME' => 'Time', 'LEVEL' => 'Level',
                  'CATEGORY' => 'Category', 'MESSAGE' => 'Message'],
    'logins' => ['DATE' => 'Date', 'TIME' => 'Time', 'IP' => 'IP',
                'ACTION' => 'Action', 'STATUS' => 'Status',
                'USER_AGENT' => 'Browser', 'ACTIVE' => 'Active'],
    'notifications' => ['DATE' => 'Date', 'TIME' => 'Time', 'TOPIC' => 'Topic',
                        'NOTICE' => 'Message', 'TYPE' => 'Type', 'ACK' => 'Read'],
];
$metrics = ['PACKAGE' => 'Package', 'IP_OWNED' => 'Assigned IPs',
            'DISK_QUOTA' => 'Disk quota', 'U_DISK' => 'Disk used',
            'U_DISK_DIRS' => 'Files disk', 'U_DISK_WEB' => 'WEB disk',
            'U_DISK_MAIL' => 'MAIL disk', 'U_DISK_DB' => 'DB disk',
            'BANDWIDTH' => 'Bandwidth limit', 'U_BANDWIDTH' => 'Bandwidth used',
            'U_WEB_DOMAINS' => 'WEB domains', 'U_WEB_SSL' => 'WEB SSL',
            'U_WEB_ALIASES' => 'WEB aliases', 'U_DNS_DOMAINS' => 'DNS zones',
            'U_DNS_RECORDS' => 'DNS records', 'U_MAIL_DOMAINS' => 'MAIL domains',
            'U_MAIL_DKIM' => 'MAIL DKIM', 'U_MAIL_ACCOUNTS' => 'Mailboxes',
            'U_DATABASES' => 'Databases', 'U_CRON_JOBS' => 'CRON jobs',
            'U_BACKUPS' => 'Backups'];
?>
<section><h2><?= $escape($titles[$view] ?? 'Customer information') ?></h2>
<?php if (!$rows): ?><p>No records yet.</p>
<?php elseif ($view === 'stats'): ?>
<?php foreach ($rows as $period => $row): if (!is_array($row)) continue; ?>
<details><summary><?= $escape((string) $period) ?></summary>
<div class="units-table" role="table"><div class="units-table-header" role="row"><div class="units-table-cell" role="columnheader">Metric</div><div class="units-table-cell" role="columnheader">Value</div></div>
<?php foreach ($metrics as $field => $label): ?>
<div class="units-table-row" role="row"><div class="units-table-cell" role="cell"><?= $escape($label) ?></div><div class="units-table-cell" role="cell"><?= $escape((string) ($row[$field] ?? '')) ?></div></div>
<?php endforeach; ?>
</div></details>
<?php endforeach; ?>
<?php else: $selected = $columns[$view] ?? []; ?>
<div class="units-table" role="table"><div class="units-table-header" role="row"><?php foreach ($selected as $label): ?><div class="units-table-cell" role="columnheader"><?= $escape($label) ?></div><?php endforeach; ?><?php if ($view === 'notifications'): ?><div class="units-table-cell" role="columnheader">Actions</div><?php endif; ?></div>
<?php foreach ($rows as $rowId => $row): if (!is_array($row)) continue; ?><div class="units-table-row" role="row">
<?php foreach ($selected as $field => $label): ?><div class="units-table-cell" role="cell"><?= $escape((string) ($row[$field] ?? '')) ?></div><?php endforeach; ?>
<?php if ($view === 'notifications' && preg_match('/^[1-9][0-9]{0,8}$/D', (string) $rowId)): ?>
<div class="units-table-cell" role="cell"><?php foreach (['ack' => 'Mark read', 'delete' => 'Delete'] as $operation => $label):
    if ($operation === 'ack' && ($row['ACK'] ?? '') === 'yes') continue; ?>
<form method="post" action="?customer=<?= rawurlencode($selectedCustomer) ?>&amp;view=notifications">
<input type="hidden" name="token" value="<?= $escape($token) ?>">
<input type="hidden" name="customer" value="<?= $escape($selectedCustomer) ?>">
<input type="hidden" name="action" value="resource-change">
<input type="hidden" name="kind" value="notification">
<input type="hidden" name="operation" value="<?= $escape($operation) ?>">
<input type="hidden" name="notification_id" value="<?= $escape((string) $rowId) ?>">
<?php if ($operation === 'delete'): ?><label class="form-label">Type <?= $escape((string) $rowId) ?><input class="form-control" name="confirm" required></label><?php endif; ?>
<button class="button" <?= $readOnly ? 'disabled' : '' ?>><?= $escape($label) ?></button></form>
<?php endforeach; ?></div>
<?php endif; ?>
</div><?php endforeach; ?>
</div>
<?php endif; ?>
<?php if ($total > $pageSize): ?>
<nav aria-label="Customer information pages"><p><?= $escape($total) ?> records · page <?= $escape($page + 1) ?> of <?= $escape($lastPage + 1) ?></p>
<?php if ($page > 0): ?><a href="<?= $pageLink . ($page - 1) ?>">Newer</a><?php endif; ?>
<?php if ($page < $lastPage): ?><a href="<?= $pageLink . ($page + 1) ?>">Older</a><?php endif; ?>
</nav>
<?php endif; ?>
</section>
