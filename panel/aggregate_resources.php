<?php
declare(strict_types=1);
require_once __DIR__ . '/external_links.php';

if (empty($aggregateResources['ok'])): ?>
<p class="notice error"><?= $escape($aggregateResources['error'] ?? 'Customer services are unavailable.') ?></p>
<?php return; endif;
$aggregateLabels = ['web' => 'WEB domains', 'dns' => 'DNS zones', 'mail' => 'MAIL domains',
                    'db' => 'Databases', 'cron' => 'CRON jobs', 'backup' => 'Backups'];
$detailViews = ['web' => 'web-domain', 'dns' => 'dns-domain', 'mail' => 'mail-domain',
                'db' => 'db', 'cron' => 'cron', 'backup' => 'backup-detail'];
$page = (int) ($aggregateResources['page'] ?? 0);
$pageSize = (int) ($aggregateResources['page_size'] ?? 50);
$total = (int) ($aggregateResources['total'] ?? 0);
$aggregateQuery = is_string($_GET['q'] ?? null) ? $_GET['q'] : '';
$pageQuery = $aggregateQuery !== '' ? '&amp;q=' . rawurlencode($aggregateQuery) : '';
$bulkAvailable = !$readOnly && !empty($aggregateResources['rows']) &&
    in_array($view, ['web', 'dns', 'mail', 'db', 'cron', 'backup'], true) &&
    ($view !== 'backup' || array_filter($aggregateResources['rows'], static fn($row): bool =>
        is_array($row) && is_array($row['item'] ?? null) &&
        !in_array('google', explode(',', (string) ($row['item']['TYPE'] ?? '')), true)));
$selectAllAvailable = $bulkAvailable && count($aggregateResources['rows']) <= 20;
$addCustomers = array_values(array_filter($state['customers'] ?? [], static fn($row): bool =>
    is_array($row) && ($row['status'] ?? '') === 'active' && empty($row['suspended']) &&
    is_string($row['username'] ?? null)));
$addLabels = ['web' => 'Add WEB domain', 'dns' => 'Add DNS zone',
              'mail' => 'Add MAIL domain', 'db' => 'Add database',
              'cron' => 'Add CRON job', 'backup' => 'Schedule backup'];
$addLabel = $addLabels[$view] ?? 'Add resource';
?>
<div class="toolbar reseller-customer-toolbar"><div class="toolbar-inner">
<?php if (!$readOnly && $addCustomers): ?><div class="toolbar-buttons reseller-aggregate-add"><form method="get" action="/plugins/reseller/"><input type="hidden" name="view" value="<?= $escape($view) ?>"><?php if ($view !== 'cron'): ?><input type="hidden" name="add" value="1"><?php endif; ?><label class="u-hidden-visually" for="reseller-add-customer">Customer for new resource</label><select class="form-select" id="reseller-add-customer" name="customer" required><option value="">Customer</option><?php foreach ($addCustomers as $row): ?><option value="<?= $escape($row['username']) ?>"><?= $escape($row['username']) ?></option><?php endforeach; ?></select><button class="button button-secondary"><i class="fas fa-circle-plus icon-green" aria-hidden="true"></i> <?= $escape($addLabel) ?></button></form></div><?php endif; ?>
<?php if ($bulkAvailable): ?><form id="reseller-bulk-resources" class="reseller-bulk-customers" method="post" action="?view=<?= rawurlencode($view) ?>&amp;page=<?= $escape($page) ?><?= $pageQuery ?>"><input type="hidden" name="token" value="<?= $escape($token) ?>"><input type="hidden" name="action" value="bulk-resource-state"><label class="u-hidden-visually" for="reseller-bulk-resource-operation">Apply to selected resources</label><select class="form-select" id="reseller-bulk-resource-operation" name="bulk_operation" required><option value="">Apply to selected</option><?php if ($view !== 'backup'): ?><option value="suspend">Suspend</option><option value="unsuspend">Restore</option><?php endif; ?><option value="delete">Delete permanently</option></select><button class="button button-secondary" title="Apply to selected resources" aria-label="Apply to selected resources"><i class="fas fa-arrow-right" aria-hidden="true"></i></button></form><?php endif; ?>
<div class="toolbar-right"><div class="toolbar-search"><form method="get" action="/plugins/reseller/"><input type="hidden" name="view" value="<?= $escape($view) ?>"><input class="form-control" type="search" name="q" maxlength="100" value="<?= $escape($aggregateQuery) ?>" placeholder="Search <?= $escape(strtolower($aggregateLabels[$view] ?? 'resources')) ?>" aria-label="Search <?= $escape($aggregateLabels[$view] ?? 'resources') ?>"><button class="toolbar-input-submit" title="Search" aria-label="Search"><i class="fas fa-magnifying-glass" aria-hidden="true"></i></button></form></div></div></div></div>
<?php if ($bulkAvailable): ?><label class="reseller-bulk-delete-confirm" hidden>Type DELETE followed by the number selected<input class="form-control" form="reseller-bulk-resources" name="confirm_bulk_delete" maxlength="9" autocomplete="off" disabled></label><?php endif; ?>
<section class="reseller-aggregate-list">
<h2><?= $escape($aggregateLabels[$view] ?? $view) ?> <small class="muted"><?= $escape($total) ?></small></h2>
<?php if ($bulkAvailable && !$selectAllAvailable): ?><p class="muted">Select up to 20 resources at a time.</p><?php endif; ?>
<?php if (!empty($aggregateResources['unavailable_customers'])): ?><p class="notice error">Some customer accounts require review: <?= $escape(implode(', ', $aggregateResources['unavailable_customers'])) ?></p><?php endif; ?>
<?php if (!$total): ?><p class="muted"><?= $aggregateQuery !== '' ? 'No matching' : 'No' ?> <?= $escape(strtolower($aggregateLabels[$view] ?? 'resources')) ?> for your customers.</p><?php else: ?>
<div class="units-table" role="table"><div class="units-table-header" role="row"><?php if ($bulkAvailable): ?><div class="units-table-cell reseller-bulk-select" role="columnheader"><?php if ($selectAllAvailable): ?><input type="checkbox" id="reseller-select-all-resources" aria-label="Select all visible resources"><?php endif; ?></div><?php endif; ?><div class="units-table-cell" role="columnheader">Name</div><div class="units-table-cell" role="columnheader">Customer</div><div class="units-table-cell" role="columnheader">Details</div><div class="units-table-cell" role="columnheader"><span class="u-hidden-visually">Actions</span></div></div>
<?php foreach (($aggregateResources['rows'] ?? []) as $row):
    if (!is_array($row) || !is_array($row['item'] ?? null)) continue;
    $customerName = (string) ($row['customer'] ?? '');
    $name = (string) ($row['name'] ?? '');
    $item = $row['item'];
    $detailUrl = '?customer=' . rawurlencode($customerName) . '&amp;view=' . rawurlencode($detailViews[$view]);
    if (in_array($view, ['web', 'dns', 'mail'], true)) $detailUrl .= '&amp;domain=' . rawurlencode($name);
    if ($view === 'backup') $detailUrl .= '&amp;backup=' . rawurlencode($name);
    $parts = [];
    if ($view === 'web') $parts = ['IP: ' . ($item['IP'] ?? ''), 'PHP: ' . ($item['BACKEND'] ?? ''), 'SSL: ' . ($item['SSL'] ?? '')];
    elseif ($view === 'dns') $parts = ['IP: ' . ($item['IP'] ?? ''), 'Records: ' . ($item['RECORDS'] ?? '')];
    elseif ($view === 'mail') $parts = ['Accounts: ' . ($item['ACCOUNTS'] ?? ''), 'Disk: ' . ($item['U_DISK'] ?? '') . ' MB'];
    elseif ($view === 'db') $parts = ['Type: ' . ($item['TYPE'] ?? ''), 'Host: ' . ($item['HOST'] ?? '')];
    elseif ($view === 'cron') {
        $command = (string) ($item['CMD'] ?? '');
        $parts = [($item['MIN'] ?? '') . ' ' . ($item['HOUR'] ?? '') . ' ' . ($item['DAY'] ?? '') . ' ' . ($item['MONTH'] ?? '') . ' ' . ($item['WDAY'] ?? ''),
                  strlen($command) > 120 ? substr($command, 0, 120) . '…' : $command];
    }
    elseif ($view === 'backup') $parts = ['Date: ' . ($item['DATE'] ?? ''),
                                         'Size: ' . ($item['SIZE'] ?? ''),
                                         'Type: ' . ($item['TYPE'] ?? ''),
                                         'Local copy: ' . (!empty($item['CACHED']) ? 'ready' : 'not present')];
    if (($item['SUSPENDED'] ?? '') === 'yes') $parts[] = 'Suspended';
    $suspended = ($item['SUSPENDED'] ?? '') === 'yes';
    $changeAction = $view === 'cron' ? 'cron-' . ($suspended ? 'unsuspend' : 'suspend') : 'resource-change';
    $siteUrl = $view === 'web' ? reseller_for_hestia_site_url($name) : null;
    $statsUrl = $view === 'web' ? reseller_for_hestia_stats_url(
        $name, $item['STATS'] ?? '', $item['SSL'] ?? '') : null;
    $webmailUrl = $view === 'mail' && !$suspended ? reseller_for_hestia_webmail_url(
        $name, $item['WEBMAIL'] ?? '', $_SESSION['WEBMAIL_ALIAS'] ?? '') : null;
    $backupCached = $view === 'backup' && !empty($item['CACHED']);
    $backupTypes = $view === 'backup' ? explode(',', (string) ($item['TYPE'] ?? '')) : [];
    $backupLegacyGoogle = in_array('google', $backupTypes, true);
    $backupRemote = !$backupLegacyGoogle && count(array_intersect($backupTypes, ['sftp', 'ftp', 'b2', 'rclone'])) > 0;
    $backupNeedsFetch = $backupLegacyGoogle && !$backupCached;
    if ($backupLegacyGoogle) $parts[] = 'Legacy Google archive: administrator action required';
    $actionUrl = '?view=' . rawurlencode($view) . '&amp;page=' . $escape($page) . $pageQuery;
?>
<div class="units-table-row <?= $suspended ? 'disabled' : '' ?>" role="row">
<?php if ($bulkAvailable): ?>
<div class="units-table-cell reseller-bulk-select" role="cell"><?php if ($view !== 'backup' || !$backupLegacyGoogle): ?><input type="checkbox" form="reseller-bulk-resources" name="selected_resources[]" value="<?= $escape(json_encode(['customer' => $customerName, 'name' => $name], JSON_THROW_ON_ERROR)) ?>" aria-label="Select <?= $escape($name) ?> for <?= $escape($customerName) ?>"><?php endif; ?></div>
<?php endif; ?>
<div class="units-table-cell units-table-heading-cell" role="cell"><a href="<?= $detailUrl ?>"><?= $escape($name) ?></a></div>
<div class="units-table-cell" role="cell"><a href="?customer=<?= rawurlencode($customerName) ?>"><?= $escape($customerName) ?></a></div>
<div class="units-table-cell" role="cell"><?= $escape(implode(' · ', $parts)) ?></div>
<div class="units-table-cell" role="cell"><ul class="units-table-row-actions">
<li class="units-table-row-action"><a class="units-table-row-action-link" href="<?= $detailUrl ?>" title="Manage <?= $escape($name) ?>" aria-label="Manage <?= $escape($name) ?> for <?= $escape($customerName) ?>"><i class="fas fa-pen-to-square icon-blue" aria-hidden="true"></i><span class="u-hide-desktop">Manage</span></a></li>
<?php if ($siteUrl !== null): ?><li class="units-table-row-action"><a class="units-table-row-action-link" href="<?= $escape($siteUrl) ?>" target="_blank" rel="noopener noreferrer" title="Visit <?= $escape($name) ?>" aria-label="Visit <?= $escape($name) ?> for <?= $escape($customerName) ?>"><i class="fas fa-square-up-right icon-lightblue" aria-hidden="true"></i><span class="u-hide-desktop">Visit</span></a></li><?php endif; ?>
<?php if ($statsUrl !== null): ?><li class="units-table-row-action"><a class="units-table-row-action-link" href="<?= $escape($statsUrl) ?>" target="_blank" rel="noopener noreferrer" title="Statistics for <?= $escape($name) ?>" aria-label="Statistics for <?= $escape($name) ?>, customer <?= $escape($customerName) ?>"><i class="fas fa-chart-bar icon-maroon" aria-hidden="true"></i><span class="u-hide-desktop">Statistics</span></a></li><?php endif; ?>
<?php if ($webmailUrl !== null): ?><li class="units-table-row-action"><a class="units-table-row-action-link" href="<?= $escape($webmailUrl) ?>" target="_blank" rel="noopener noreferrer" title="Open Webmail for <?= $escape($name) ?>" aria-label="Open Webmail for <?= $escape($name) ?>, customer <?= $escape($customerName) ?>"><i class="fas fa-paper-plane icon-lightblue" aria-hidden="true"></i><span class="u-hide-desktop">Webmail</span></a></li><?php endif; ?>
<?php if ($view === 'backup') require __DIR__ . '/aggregate_backup_actions.php'; ?>
<?php if (!$readOnly && $view === 'web'): ?>
<li class="units-table-row-action"><a class="units-table-row-action-link" href="?customer=<?= rawurlencode($customerName) ?>&amp;view=web&amp;site_download=<?= rawurlencode($name) ?>&amp;token=<?= rawurlencode($token) ?>" title="Download site ZIP for <?= $escape($name) ?>" aria-label="Download site ZIP for <?= $escape($name) ?>, customer <?= $escape($customerName) ?>"><i class="fas fa-download icon-blue" aria-hidden="true"></i><span class="u-hide-desktop">Download site</span></a></li>
<?php endif; ?>
<?php if (!$readOnly && $view !== 'backup'): ?>
<li class="units-table-row-action"><form method="post" action="?view=<?= rawurlencode($view) ?>&amp;page=<?= $escape($page) ?><?= $pageQuery ?>">
<input type="hidden" name="token" value="<?= $escape($token) ?>">
<input type="hidden" name="action" value="<?= $escape($changeAction) ?>">
<input type="hidden" name="customer" value="<?= $escape($customerName) ?>">
<?php if ($view === 'cron'): ?>
<input type="hidden" name="job" value="<?= $escape($name) ?>">
<?php else: ?>
<input type="hidden" name="kind" value="<?= $escape($view) ?>">
<input type="hidden" name="operation" value="<?= $suspended ? 'unsuspend' : 'suspend' ?>">
<input type="hidden" name="<?= $view === 'db' ? 'database' : 'domain' ?>" value="<?= $escape($name) ?>">
<?php endif; ?>
<button class="units-table-row-action-link" title="<?= $suspended ? 'Restore' : 'Suspend' ?> <?= $escape($name) ?>" aria-label="<?= $suspended ? 'Restore' : 'Suspend' ?> <?= $escape($name) ?> for <?= $escape($customerName) ?>"><i class="fas <?= $suspended ? 'fa-play icon-green' : 'fa-pause icon-highlight' ?>" aria-hidden="true"></i><span class="u-hide-desktop"><?= $suspended ? 'Restore' : 'Suspend' ?></span></button>
</form></li>
<li class="units-table-row-action"><details><summary class="units-table-row-action-link" title="Delete <?= $escape($name) ?>" aria-label="Delete <?= $escape($name) ?> for <?= $escape($customerName) ?>"><i class="fas fa-trash icon-red" aria-hidden="true"></i><span class="u-hide-desktop">Delete</span></summary><form method="post" action="?view=<?= rawurlencode($view) ?>&amp;page=<?= $escape($page) ?><?= $pageQuery ?>">
<input type="hidden" name="token" value="<?= $escape($token) ?>">
<input type="hidden" name="action" value="<?= $view === 'cron' ? 'cron-delete' : 'resource-change' ?>">
<input type="hidden" name="customer" value="<?= $escape($customerName) ?>">
<?php if ($view === 'cron'): ?><input type="hidden" name="job" value="<?= $escape($name) ?>"><?php else: ?>
<input type="hidden" name="kind" value="<?= $escape($view) ?>"><input type="hidden" name="operation" value="delete">
<input type="hidden" name="<?= $view === 'db' ? 'database' : 'domain' ?>" value="<?= $escape($name) ?>">
<?php endif; ?>
<label class="form-label">Type <?= $escape($name) ?> to delete<input class="form-control" name="confirm" maxlength="253" autocomplete="off" required></label><button class="button">Delete permanently</button>
</form></details></li>
<?php endif; ?>
</ul></div>
</div>
<?php endforeach; ?>
</div>
<div class="units-table-footer"><p><?= $escape(min($total, $page * $pageSize + 1)) ?>–<?= $escape(min($total, ($page + 1) * $pageSize)) ?> of <?= $escape($total) ?></p>
<?php if ($page > 0): ?><a href="?view=<?= rawurlencode($view) ?>&amp;page=<?= $escape($page - 1) ?><?= $pageQuery ?>">Previous</a><?php endif; ?>
<?php if (($page + 1) * $pageSize < $total): ?><a href="?view=<?= rawurlencode($view) ?>&amp;page=<?= $escape($page + 1) ?><?= $pageQuery ?>">Next</a><?php endif; ?></div>
<?php endif; ?></section>
