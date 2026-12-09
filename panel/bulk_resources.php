<?php
declare(strict_types=1);

/** Apply one confirmed action to resources shown on the reseller's current aggregate page. */
function reseller_bulk_resources(array $query, array $form, string $actor, callable $bridge): array
{
    $kind = $query['view'] ?? null;
    $operation = $form['bulk_operation'] ?? null;
    $selected = $form['selected_resources'] ?? null;
    if (isset($query['customer']) || !in_array($kind, ['web', 'dns', 'mail', 'db', 'cron', 'backup'], true) ||
        !in_array($operation, ['suspend', 'unsuspend', 'delete'], true) ||
        ($kind === 'backup' && $operation !== 'delete') ||
        !is_array($selected) || count($selected) < 1 || count($selected) > 20 ||
        array_keys($selected) !== range(0, count($selected) - 1)) {
        return ['message' => '', 'failure' => 'Select 1–20 resources and an action.'];
    }

    $pageRaw = $query['page'] ?? '0';
    $search = $query['q'] ?? '';
    if (!is_string($pageRaw) || strlen($pageRaw) > 7 || !ctype_digit($pageRaw) ||
        (int) $pageRaw > 9_999_999 || !is_string($search) || strlen($search) > 100 ||
        preg_match('/[\x00-\x1f]/', $search)) {
        return ['message' => '', 'failure' => 'Invalid resource page or search.'];
    }

    $pairs = [];
    foreach ($selected as $encoded) {
        if (!is_string($encoded) || strlen($encoded) > 512) {
            return ['message' => '', 'failure' => 'Invalid resource selection.'];
        }
        try {
            $pair = json_decode($encoded, true, 4, JSON_THROW_ON_ERROR);
        } catch (JsonException $exception) {
            return ['message' => '', 'failure' => 'Invalid resource selection.'];
        }
        if (!is_array($pair) || count($pair) !== 2 ||
            !is_string($pair['customer'] ?? null) || !is_string($pair['name'] ?? null) ||
            !preg_match('/^[A-Za-z](?:[A-Za-z0-9_-]{0,28}[A-Za-z0-9])?$/D', $pair['customer']) ||
            strlen($pair['name']) < 1 || strlen($pair['name']) > ($kind === 'backup' ? 259 : 253) ||
            preg_match('/[\x00-\x1f]/', $pair['name'])) {
            return ['message' => '', 'failure' => 'Invalid resource selection.'];
        }
        if ($kind === 'backup' &&
            (!str_starts_with($pair['name'], $pair['customer'] . '.') ||
             !preg_match('/^[A-Za-z0-9._-]{1,255}\.tar$/D', $pair['name']))) {
            return ['message' => '', 'failure' => 'Invalid backup selection.'];
        }
        $key = $pair['customer'] . "\0" . $pair['name'];
        if (isset($pairs[$key])) {
            return ['message' => '', 'failure' => 'Select distinct resources.'];
        }
        $pairs[$key] = $pair;
    }

    if ($operation === 'delete' &&
        ($form['confirm_bulk_delete'] ?? null) !== 'DELETE ' . count($pairs)) {
        return ['message' => '', 'failure' => 'Type DELETE ' . count($pairs) .
                ' to confirm permanent deletion.'];
    }

    $current = $bridge(['actor' => $actor, 'action' => 'resource-list-all',
                        'kind' => $kind, 'page' => (int) $pageRaw, 'query' => $search]);
    if (empty($current['ok']) || ($current['kind'] ?? null) !== $kind ||
        !is_array($current['rows'] ?? null)) {
        return ['message' => '', 'failure' => 'Resource list changed. Refresh the page.'];
    }
    $visible = [];
    foreach ($current['rows'] as $row) {
        if (!is_array($row) || !is_string($row['customer'] ?? null) ||
            !is_string($row['name'] ?? null) || !is_array($row['item'] ?? null)) continue;
        $visible[$row['customer'] . "\0" . $row['name']] = $row['item'];
    }
    foreach ($pairs as $key => $_pair) {
        if (!isset($visible[$key]) ||
            ($operation !== 'delete' &&
             (($visible[$key]['SUSPENDED'] ?? '') === 'yes') !== ($operation === 'unsuspend'))) {
            return ['message' => '', 'failure' => 'Selected resource access or state changed. Refresh the list.'];
        }
        if ($kind === 'backup' &&
            in_array('google', explode(',', (string) ($visible[$key]['TYPE'] ?? '')), true)) {
            return ['message' => '', 'failure' => 'Hestia 1.10.10 cannot delete legacy Google archives.'];
        }
    }

    $succeeded = [];
    $failed = [];
    foreach ($pairs as $pair) {
        $request = ['actor' => $actor, 'customer' => $pair['customer']];
        if ($kind === 'cron') {
            $request['action'] = 'cron-' . $operation;
            $request['job'] = $pair['name'];
        } else {
            $request['action'] = 'resource-change';
            $request['kind'] = $kind;
            $request['operation'] = $operation;
            $request[$kind === 'db' ? 'database' : ($kind === 'backup' ? 'backup' : 'domain')] = $pair['name'];
        }
        if ($operation === 'delete') $request['confirm'] = $pair['name'];
        $changed = $bridge($request);
        $label = $pair['customer'] . '/' . $pair['name'];
        if (!empty($changed['ok']) && ($changed['customer'] ?? null) === $pair['customer'] &&
            ($kind === 'cron' || ($changed['kind'] ?? null) === $kind)) {
            $succeeded[] = $label;
        } else {
            $failed[] = $label;
        }
    }
    $count = count($succeeded);
    $verb = $operation === 'delete' ? 'deleted' : 'updated';
    return ['message' => $count . ($count === 1 ? ' resource ' : ' resources ') . $verb . '.',
            'failure' => $failed ? 'Could not ' . ($operation === 'delete' ? 'delete' : 'update') .
                ': ' . implode(', ', $failed) . '. Refresh the list.' : ''];
}
