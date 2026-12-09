<?php
declare(strict_types=1);

require __DIR__ . '/../panel/bulk_resources.php';

function verify(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

function selection(string $customer, string $name): string
{
    return json_encode(['customer' => $customer, 'name' => $name], JSON_THROW_ON_ERROR);
}

$rows = [
    ['customer' => 'clienta', 'name' => 'a.example.test', 'item' => ['SUSPENDED' => 'no']],
    ['customer' => 'clientb', 'name' => 'b.example.test', 'item' => ['SUSPENDED' => 'no']],
];
$calls = [];
$bridge = static function (array $request) use (&$calls, &$rows): array {
    $calls[] = $request;
    if ($request['action'] === 'resource-list-all') {
        return ['ok' => true, 'kind' => $request['kind'], 'rows' => $rows];
    }
    return ['ok' => true, 'customer' => $request['customer'], 'kind' => $request['kind'] ?? null];
};
$form = ['bulk_operation' => 'suspend',
         'selected_resources' => [selection('clienta', 'a.example.test'),
                                  selection('clientb', 'b.example.test')]];
$query = ['view' => 'web', 'page' => '2', 'q' => 'example'];
$result = reseller_bulk_resources($query, $form, 'seller', $bridge);
verify($result['failure'] === '' && $result['message'] === '2 resources updated.', 'Owned WEB batch failed.');
verify(count($calls) === 3 && $calls[0] === ['actor' => 'seller', 'action' => 'resource-list-all',
    'kind' => 'web', 'page' => 2, 'query' => 'example'], 'WEB batch did not preflight its page.');
verify($calls[1]['action'] === 'resource-change' && $calls[1]['customer'] === 'clienta' &&
       $calls[1]['domain'] === 'a.example.test' && $calls[1]['operation'] === 'suspend',
       'WEB batch sent the wrong resource operation.');

$deleteForm = ['bulk_operation' => 'delete',
               'selected_resources' => $form['selected_resources']];
$calls = [];
$result = reseller_bulk_resources($query, $deleteForm, 'seller', $bridge);
verify($result['failure'] !== '' && !$calls, 'Unconfirmed delete reached the backend.');
$deleteForm['confirm_bulk_delete'] = 'DELETE 1';
$result = reseller_bulk_resources($query, $deleteForm, 'seller', $bridge);
verify($result['failure'] !== '' && !$calls, 'Wrong delete count reached the backend.');
$deleteForm['confirm_bulk_delete'] = 'DELETE 2';
$rows[1]['item']['SUSPENDED'] = 'yes';
$result = reseller_bulk_resources($query, $deleteForm, 'seller', $bridge);
verify($result['failure'] === '' && $result['message'] === '2 resources deleted.' &&
       count($calls) === 3 && $calls[1]['operation'] === 'delete' &&
       $calls[1]['confirm'] === 'a.example.test' && $calls[2]['confirm'] === 'b.example.test',
       'Confirmed delete did not route both owned WEB resources.');
$rows[1]['item']['SUSPENDED'] = 'no';
$calls = [];
$deleteForm['selected_resources'][] = selection('foreign', 'f.example.test');
$deleteForm['confirm_bulk_delete'] = 'DELETE 3';
$result = reseller_bulk_resources($query, $deleteForm, 'seller', $bridge);
verify($result['failure'] !== '' && count($calls) === 1,
       'Mixed foreign delete changed an owned resource.');

$calls = [];
$form['selected_resources'][] = selection('foreign', 'f.example.test');
$result = reseller_bulk_resources($query, $form, 'seller', $bridge);
verify($result['failure'] !== '' && count($calls) === 1 &&
       $calls[0]['action'] === 'resource-list-all', 'Foreign selection changed an owned resource.');

$calls = [];
$form['selected_resources'] = [selection('clienta', 'a.example.test'),
                               selection('clienta', 'a.example.test')];
$result = reseller_bulk_resources($query, $form, 'seller', $bridge);
verify($result['failure'] !== '' && !$calls, 'Duplicate selection reached the backend.');

$calls = [];
$badForm = ['bulk_operation' => 'suspend',
            'selected_resources' => ['unexpected-key' => selection('clienta', 'a.example.test')]];
$result = reseller_bulk_resources($query, $badForm, 'seller', $bridge);
verify($result['failure'] !== '' && !$calls, 'Associative selection reached the backend.');

$calls = [];
$form['selected_resources'] = [selection('clienta', 'a.example.test'),
                               selection('clientb', 'b.example.test')];
$rows[1]['item']['SUSPENDED'] = 'yes';
$result = reseller_bulk_resources($query, $form, 'seller', $bridge);
verify($result['failure'] !== '' && count($calls) === 1, 'Mixed suspension state mutated a resource.');

$calls = [];
$rows = [['customer' => 'clienta', 'name' => 'clienta_db', 'item' => ['SUSPENDED' => 'yes']]];
$result = reseller_bulk_resources(['view' => 'db'],
    ['bulk_operation' => 'unsuspend', 'selected_resources' => [selection('clienta', 'clienta_db')]],
    'seller', $bridge);
verify($result['failure'] === '' && ($calls[1]['database'] ?? null) === 'clienta_db' &&
       $calls[1]['operation'] === 'unsuspend', 'Database restore routed incorrectly.');
$calls = [];
$result = reseller_bulk_resources(['view' => 'db'],
    ['bulk_operation' => 'delete', 'confirm_bulk_delete' => 'DELETE 1',
     'selected_resources' => [selection('clienta', 'clienta_db')]], 'seller', $bridge);
verify($result['failure'] === '' && $calls[1]['operation'] === 'delete' &&
       $calls[1]['database'] === 'clienta_db' && $calls[1]['confirm'] === 'clienta_db',
       'Database delete routed incorrectly.');

$calls = [];
$rows = [['customer' => 'clienta', 'name' => '4', 'item' => ['SUSPENDED' => 'no']]];
$result = reseller_bulk_resources(['view' => 'cron'],
    ['bulk_operation' => 'suspend', 'selected_resources' => [selection('clienta', '4')]],
    'seller', $bridge);
verify($result['failure'] === '' && $calls[1] === ['actor' => 'seller', 'customer' => 'clienta',
       'action' => 'cron-suspend', 'job' => '4'], 'CRON suspend routed incorrectly.');
$calls = [];
$result = reseller_bulk_resources(['view' => 'cron'],
    ['bulk_operation' => 'delete', 'confirm_bulk_delete' => 'DELETE 1',
     'selected_resources' => [selection('clienta', '4')]], 'seller', $bridge);
verify($result['failure'] === '' && $calls[1] === ['actor' => 'seller', 'customer' => 'clienta',
       'action' => 'cron-delete', 'job' => '4', 'confirm' => '4'],
       'CRON delete routed incorrectly.');

$calls = [];
$rows = [
    ['customer' => 'clienta', 'name' => 'a.example.test', 'item' => ['SUSPENDED' => 'no']],
    ['customer' => 'clientb', 'name' => 'b.example.test', 'item' => ['SUSPENDED' => 'no']],
];
$partialBridge = static function (array $request) use (&$calls, &$rows): array {
    $calls[] = $request;
    if ($request['action'] === 'resource-list-all')
        return ['ok' => true, 'kind' => $request['kind'], 'rows' => $rows];
    if ($request['customer'] === 'clientb') return ['ok' => false, 'error' => 'Native action failed.'];
    return ['ok' => true, 'customer' => $request['customer'], 'kind' => $request['kind']];
};
$result = reseller_bulk_resources(['view' => 'mail'],
    ['bulk_operation' => 'suspend', 'selected_resources' => [
        selection('clienta', 'a.example.test'), selection('clientb', 'b.example.test')]],
    'seller', $partialBridge);
verify($result['message'] === '1 resource updated.' &&
       strpos($result['failure'], 'clientb/b.example.test') !== false && count($calls) === 3,
       'Partial native failure was hidden.');

$calls = [];
$result = reseller_bulk_resources(['view' => 'backup'], $form, 'seller', $bridge);
verify($result['failure'] !== '' && !$calls, 'Backup suspend reached the backend.');
$backupA = 'clienta.2026-12-09_12-00-00.tar';
$backupB = 'clientb.2026-12-09_12-00-01.tar';
$rows = [
    ['customer' => 'clienta', 'name' => $backupA, 'item' => ['TYPE' => 'local']],
    ['customer' => 'clientb', 'name' => $backupB, 'item' => ['TYPE' => 'b2']],
];
$backupForm = ['bulk_operation' => 'delete', 'confirm_bulk_delete' => 'DELETE 2',
               'selected_resources' => [selection('clienta', $backupA),
                                        selection('clientb', $backupB)]];
$result = reseller_bulk_resources(['view' => 'backup'], $backupForm, 'seller', $bridge);
verify($result['failure'] === '' && $result['message'] === '2 resources deleted.' &&
       count($calls) === 3 && $calls[1]['backup'] === $backupA &&
       $calls[2]['backup'] === $backupB && $calls[1]['confirm'] === $backupA &&
       $calls[2]['confirm'] === $backupB && !isset($calls[1]['domain']),
       'Confirmed backup deletion did not use the owned native backup route.');
$calls = [];
$backupForm['selected_resources'][] = selection('foreign', 'foreign.2026-12-09_12-00-02.tar');
$backupForm['confirm_bulk_delete'] = 'DELETE 3';
$result = reseller_bulk_resources(['view' => 'backup'], $backupForm, 'seller', $bridge);
verify($result['failure'] !== '' && count($calls) === 1,
       'Mixed foreign backup selection changed an owned backup.');
$calls = [];
$backupForm['selected_resources'] = [selection('clienta', $backupB)];
$backupForm['confirm_bulk_delete'] = 'DELETE 1';
$result = reseller_bulk_resources(['view' => 'backup'], $backupForm, 'seller', $bridge);
verify($result['failure'] !== '' && !$calls,
       'Backup name with another customer prefix reached the backend.');
$calls = [];
$rows[1]['item']['TYPE'] = 'google';
$backupForm['selected_resources'] = [selection('clienta', $backupA), selection('clientb', $backupB)];
$backupForm['confirm_bulk_delete'] = 'DELETE 2';
$result = reseller_bulk_resources(['view' => 'backup'], $backupForm, 'seller', $bridge);
verify(strpos($result['failure'], 'legacy Google') !== false && count($calls) === 1,
       'Legacy Google entry allowed a partial bulk backup deletion.');
$rows[1]['item']['TYPE'] = 'b2';

$calls = [];
$result = reseller_bulk_resources(['view' => 'web', 'q' => "bad\nquery"], $form, 'seller', $bridge);
verify($result['failure'] !== '' && !$calls, 'Invalid search reached the backend.');

$view = 'web';
$readOnly = false;
$token = 'test-token';
$state = ['customers' => [
    ['username' => 'clienta', 'status' => 'active', 'suspended' => false],
    ['username' => 'clientb', 'status' => 'active', 'suspended' => true],
]];
$escape = static fn($value): string => htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
$_GET = ['view' => 'web'];
$aggregateResources = ['ok' => true, 'kind' => 'web', 'page' => 0, 'page_size' => 50,
                       'total' => 1, 'rows' => [[
                           'customer' => 'clienta', 'name' => 'a.example.test',
                           'item' => ['SUSPENDED' => 'no', 'IP' => '127.0.0.1']]]];
ob_start();
require __DIR__ . '/../panel/aggregate_resources.php';
$markup = ob_get_clean();
verify(strpos($markup, 'id="reseller-bulk-resources"') !== false &&
       strpos($markup, 'name="selected_resources[]"') !== false &&
       strpos($markup, 'id="reseller-select-all-resources"') !== false &&
       strpos($markup, 'name="confirm_bulk_delete"') !== false &&
       strpos($markup, 'value="delete"') !== false,
       'Aggregate WEB list did not render bulk controls.');
verify(strpos($markup, 'id="reseller-add-customer"') !== false &&
       strpos($markup, 'value="clienta"') !== false &&
       strpos($markup, 'value="clientb"') === false &&
       strpos($markup, 'Add WEB domain') !== false,
       'Aggregate WEB add form did not restrict the customer selector.');
verify(strpos($markup, 'aria-label="Suspend a.example.test for clienta"') !== false &&
       strpos($markup, 'name="domain" value="a.example.test"') !== false,
       'Aggregate WEB row did not route its owned action.');
verify(strpos($markup, 'aria-label="Delete a.example.test for clienta"') !== false &&
       strpos($markup, 'name="operation" value="delete"') !== false &&
       strpos($markup, 'name="confirm"') !== false,
       'Aggregate WEB row lacked a confirmed delete action.');
$aggregateResources['rows'] = array_fill(0, 21, $aggregateResources['rows'][0]);
$aggregateResources['total'] = 21;
ob_start();
require __DIR__ . '/../panel/aggregate_resources.php';
$markup = ob_get_clean();
verify(strpos($markup, 'id="reseller-select-all-resources"') === false &&
       strpos($markup, 'Select up to 20 resources at a time.') !== false,
       'Over-limit aggregate page offered an unusable Select all control.');
$view = 'backup';
$aggregateResources['kind'] = 'backup';
$aggregateResources['total'] = 1;
$aggregateResources['rows'] = [[
    'customer' => 'clienta', 'name' => 'clienta.2026-12-09_12-00-00.tar',
    'item' => ['TYPE' => 'local', 'CACHED' => true, 'DATE' => '2026-12-09', 'SIZE' => '4'],
]];
ob_start();
require __DIR__ . '/../panel/aggregate_resources.php';
$markup = ob_get_clean();
verify(strpos($markup, 'id="reseller-bulk-resources"') !== false &&
       strpos($markup, 'name="selected_resources[]"') !== false &&
       strpos($markup, 'name="confirm_bulk_delete"') !== false &&
       strpos($markup, '<option value="delete">Delete permanently</option>') !== false &&
       strpos($markup, '<option value="suspend">') === false &&
       strpos($markup, '<option value="unsuspend">') === false,
       'Aggregate backup list did not offer deletion-only bulk controls.');
verify(strpos($markup, 'Schedule backup') !== false && strpos($markup, 'name="add"') !== false,
       'Aggregate backup list lacked a customer-scoped add route.');
verify(strpos($markup, 'aria-label="Suspend clienta.2026-12-09_12-00-00.tar for clienta"') === false,
       'Aggregate backup list exposed an unsupported suspend action.');
verify(strpos($markup, 'view=backup-detail&amp;backup=clienta.2026-12-09_12-00-00.tar') !== false &&
       strpos($markup, 'aria-label="Download clienta.2026-12-09_12-00-00.tar for clienta"') !== false &&
       strpos($markup, 'aria-label="Restore clienta.2026-12-09_12-00-00.tar for clienta"') !== false &&
       strpos($markup, 'aria-label="Delete clienta.2026-12-09_12-00-00.tar for clienta"') !== false &&
       strpos($markup, 'name="operation" value="fetch"') === false,
       'Local backup row lacked scoped detail/download/restore/delete actions.');
$aggregateResources['rows'][0]['item'] = ['TYPE' => 'b2', 'CACHED' => false];
ob_start();
require __DIR__ . '/../panel/aggregate_resources.php';
$markup = ob_get_clean();
verify(strpos($markup, 'name="operation" value="fetch"') !== false &&
       strpos($markup, 'name="operation" value="restore"') !== false &&
       strpos($markup, 'aria-label="Download clienta.2026-12-09_12-00-00.tar for clienta"') === false,
       'Remote B2 backup row did not offer native fetch/restore workflow.');
$aggregateResources['rows'][0]['item'] = ['TYPE' => 'google', 'CACHED' => false];
ob_start();
require __DIR__ . '/../panel/aggregate_resources.php';
$markup = ob_get_clean();
verify(strpos($markup, 'name="operation" value="fetch"') === false &&
       strpos($markup, 'name="operation" value="restore"') === false &&
       strpos($markup, 'name="operation" value="delete"') === false &&
       strpos($markup, 'name="selected_resources[]"') === false &&
       strpos($markup, 'Legacy Google archive: administrator action required') !== false,
       'Uncached Google backup row exposed unsupported actions.');
$aggregateResources['rows'][0]['item'] = ['TYPE' => 'local', 'CACHED' => true];
$readOnly = true;
ob_start();
require __DIR__ . '/../panel/aggregate_resources.php';
$markup = ob_get_clean();
verify(strpos($markup, 'aria-label="Download clienta.2026-12-09_12-00-00.tar for clienta"') !== false &&
       strpos($markup, 'id="reseller-bulk-resources"') === false &&
       strpos($markup, 'name="operation" value="restore"') === false &&
       strpos($markup, 'name="operation" value="delete"') === false,
       'Read-only backup row displayed a mutation or hid its download.');
$readOnly = false;
$view = 'cron';
$aggregateResources['kind'] = 'cron';
$aggregateResources['rows'] = [[
    'customer' => 'clienta', 'name' => 'a.example.test',
    'item' => ['SUSPENDED' => 'no', 'IP' => '127.0.0.1'],
]];
ob_start();
require __DIR__ . '/../panel/aggregate_resources.php';
$markup = ob_get_clean();
verify(strpos($markup, 'Add CRON job') !== false && strpos($markup, 'name="add"') === false,
       'Aggregate CRON add route did not open the customer cron page.');
verify(strpos($markup, 'name="action" value="cron-suspend"') !== false &&
       strpos($markup, 'name="job" value="a.example.test"') !== false,
       'Aggregate CRON row did not use the owned job route.');
verify(strpos($markup, 'name="action" value="cron-delete"') !== false,
       'Aggregate CRON row did not use the owned delete route.');
$view = 'db';
$aggregateResources['kind'] = 'db';
ob_start();
require __DIR__ . '/../panel/aggregate_resources.php';
$markup = ob_get_clean();
verify(strpos($markup, 'name="database" value="a.example.test"') !== false,
       'Aggregate database row used a domain field.');
verify(strpos($markup, 'name="operation" value="delete"') !== false,
       'Aggregate database row lacked delete.');
$view = 'web';
$readOnly = true;
ob_start();
require __DIR__ . '/../panel/aggregate_resources.php';
$markup = ob_get_clean();
verify(strpos($markup, 'id="reseller-add-customer"') === false &&
       strpos($markup, 'id="reseller-bulk-resources"') === false &&
       strpos($markup, 'aria-label="Suspend a.example.test for clienta"') === false &&
       strpos($markup, 'aria-label="Delete a.example.test for clienta"') === false,
       'Read-only session displayed mutation controls.');

function humanize_usage_size($value, $precision) { return '0'; }
function humanize_usage_measure($value) { return 'MB'; }
$readOnly = false;
$services = [];
$allowed = ['default'];
$state = ['customers' => []];
for ($number = 0; $number < 21; $number++) {
    $state['customers'][] = ['username' => 'client' . $number,
                            'status' => 'active', 'package' => 'default'];
}
$_GET = [];
ob_start();
require __DIR__ . '/../panel/customer_list.php';
$markup = ob_get_clean();
verify(strpos($markup, 'id="reseller-select-all-customers"') === false &&
       strpos($markup, 'Select up to 20 customer accounts at a time.') !== false &&
       substr_count($markup, 'name="selected_customers[]"') === 21,
       'Over-limit USER page offered an unusable Select all control.');

echo "Bulk resource cases passed.\n";
