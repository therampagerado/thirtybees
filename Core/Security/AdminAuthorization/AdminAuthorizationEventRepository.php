<?php
/**
 * Copyright (C) 2017-2026 thirty bees
 *
 * @license Open Software License (OSL 3.0)
 */

namespace Thirtybees\Core\Security\AdminAuthorization;

use Throwable;

/**
 * Structured, deduplicated storage for sanitized authorization observations.
 */
class AdminAuthorizationEventRepository
{
    /** @var bool|null */
    private $tableAvailable;

    /** @return bool */
    public function isAvailable(): bool
    {
        if ($this->tableAvailable === null) {
            try {
                $this->tableAvailable = (bool)\Db::readOnly()->getValue(
                    "SELECT 1 FROM information_schema.TABLES WHERE TABLE_SCHEMA = database() AND TABLE_NAME = '"
                    .pSQL(_DB_PREFIX_.'admin_authorization_event')."'"
                );
            } catch (Throwable $e) {
                $this->tableAvailable = false;
            }
        }
        return $this->tableAvailable;
    }

    /**
     * @param array $event
     * @param int $employeeId
     * @return bool
     */
    public function record(array $event, int $employeeId): bool
    {
        if (!$this->isAvailable()) {
            return false;
        }

        $fingerprint = AdminOperationPolicyRegistry::getFingerprint();
        $signature = hash('sha256', implode('|', [
            $fingerprint,
            (string)($event['event'] ?? ''),
            (string)($event['reason'] ?? ''),
            (string)($event['controller'] ?? ''),
            (string)($event['operation'] ?? ''),
            (string)($event['origin'] ?? ''),
            (string)($event['module'] ?? ''),
            (string)($event['method'] ?? ''),
        ]));
        $now = date('Y-m-d H:i:s');

        $row = [
            'signature' => $signature,
            'event' => (string)($event['event'] ?? 'audit_observation'),
            'mode' => (string)($event['mode'] ?? AdminRequestAuthorizer::MODE_AUDIT),
            'reason' => (string)($event['reason'] ?? ''),
            'controller' => (string)($event['controller'] ?? ''),
            'operation' => (string)($event['operation'] ?? ''),
            'source' => (string)($event['source'] ?? ''),
            'origin' => (string)($event['origin'] ?? ''),
            'module' => (string)($event['module'] ?? ''),
            'method' => (string)($event['method'] ?? ''),
            'id_employee' => max(0, $employeeId),
            'id_profile' => max(0, (int)($event['profile'] ?? 0)),
            'ambiguous' => !empty($event['ambiguous']) ? 1 : 0,
            'hit_count' => 1,
            'policy_fingerprint' => $fingerprint,
            'first_seen' => $now,
            'last_seen' => $now,
        ];

        $quoted = [];
        foreach ($row as $key => $value) {
            $quoted[$key] = is_int($value) ? (string)$value : "'".pSQL($value)."'";
        }

        try {
            return \Db::getInstance()->execute(
                'INSERT INTO `'._DB_PREFIX_.'admin_authorization_event` (`'.implode('`, `', array_keys($row)).'`) '
                .'VALUES ('.implode(', ', $quoted).') '
                .'ON DUPLICATE KEY UPDATE '
                .'`mode` = VALUES(`mode`), `source` = VALUES(`source`), '
                .'`id_employee` = VALUES(`id_employee`), `id_profile` = VALUES(`id_profile`), '
                .'`ambiguous` = VALUES(`ambiguous`), `hit_count` = `hit_count` + 1, '
                .'`last_seen` = VALUES(`last_seen`)'
            );
        } catch (Throwable $e) {
            return false;
        }
    }

    /**
     * @param string|null $fingerprint
     * @return array<string, int>
     */
    public function getSummary(?string $fingerprint = null): array
    {
        $empty = [
            'summaryAvailable' => false,
            'eventRows' => 0,
            'eventHits' => 0,
            'coreUnknown' => 0,
            'thirdPartyUnknown' => 0,
            'coreAmbiguous' => 0,
            'thirdPartyAmbiguous' => 0,
            'coreMethodMismatch' => 0,
            'thirdPartyMethodMismatch' => 0,
            'coreUnresolvedScope' => 0,
            'thirdPartyUnresolvedScope' => 0,
            'legacyEndpointRows' => 0,
            'legacyEndpointHits' => 0,
            'runOverrides' => 0,
            'coreRunOverrides' => 0,
            'thirdPartyRunOverrides' => 0,
        ];
        if (!$this->isAvailable()) {
            return $empty;
        }

        $isCore = "`origin` IN ('core', 'bundled_module')";
        $isThirdParty = "`origin` = 'third_party_module'";
        try {
            $row = $this->readSummary(
                'SELECT COUNT(*) AS `eventRows`, COALESCE(SUM(`hit_count`), 0) AS `eventHits`, '
                ."COALESCE(SUM(`reason` = 'deny_unknown_operation' AND $isCore), 0) AS `coreUnknown`, "
                ."COALESCE(SUM(`reason` = 'deny_unknown_operation' AND $isThirdParty), 0) AS `thirdPartyUnknown`, "
                ."COALESCE(SUM((`ambiguous` = 1 OR `reason` = 'deny_ambiguous_request') AND $isCore), 0) AS `coreAmbiguous`, "
                ."COALESCE(SUM((`ambiguous` = 1 OR `reason` = 'deny_ambiguous_request') AND $isThirdParty), 0) AS `thirdPartyAmbiguous`, "
                ."COALESCE(SUM(`reason` = 'deny_method' AND $isCore), 0) AS `coreMethodMismatch`, "
                ."COALESCE(SUM(`reason` = 'deny_method' AND $isThirdParty), 0) AS `thirdPartyMethodMismatch`, "
                ."COALESCE(SUM(`reason` = 'deny_scope_unresolved' AND $isCore), 0) AS `coreUnresolvedScope`, "
                ."COALESCE(SUM(`reason` = 'deny_scope_unresolved' AND $isThirdParty), 0) AS `thirdPartyUnresolvedScope`, "
                ."COALESCE(SUM(`reason` = 'legacy_direct_endpoint'), 0) AS `legacyEndpointRows`, "
                ."COALESCE(SUM(IF(`reason` = 'legacy_direct_endpoint', `hit_count`, 0)), 0) AS `legacyEndpointHits`, "
                ."COALESCE(SUM(`event` = 'controller_run_override'), 0) AS `runOverrides`, "
                ."COALESCE(SUM(`event` = 'controller_run_override' AND $isCore), 0) AS `coreRunOverrides`, "
                ."COALESCE(SUM(`event` = 'controller_run_override' AND $isThirdParty), 0) AS `thirdPartyRunOverrides` "
                .'FROM `'._DB_PREFIX_.'admin_authorization_event` '
                .($fingerprint !== null ? "WHERE `policy_fingerprint` = '".pSQL($fingerprint)."'" : '')
            );
        } catch (Throwable $e) {
            return $empty;
        }

        if (!is_array($row) || !array_key_exists('eventRows', $row)) {
            return $empty;
        }
        foreach (array_diff(array_keys($empty), ['summaryAvailable']) as $key) {
            if (!array_key_exists($key, $row) || !is_numeric($row[$key])) {
                return array_replace($empty, ['summaryAvailable' => false]);
            }
        }
        foreach (array_diff(array_keys($empty), ['summaryAvailable']) as $key) {
            $empty[$key] = (int)($row[$key] ?? 0);
        }
        $empty['summaryAvailable'] = true;
        return $empty;
    }

    /** @return array|false */
    protected function readSummary(string $sql)
    {
        return \Db::readOnly()->getRow($sql);
    }

    /**
     * @param int $limit
     * @return array
     */
    public function getUnresolvedOperations(int $limit = 1000): array
    {
        if (!$this->isAvailable()) {
            return [];
        }
        $limit = max(1, min(10000, $limit));
        try {
            return \Db::readOnly()->getArray(
                'SELECT `event`, `mode`, `reason`, `controller`, `operation`, `source`, `origin`, '
                .'`module`, `method`, `id_profile` AS `profile`, `ambiguous`, `hit_count` AS `hits`, '
                .'`first_seen` AS `firstSeen`, `last_seen` AS `lastSeen` '
                .'FROM `'._DB_PREFIX_.'admin_authorization_event` '
                ."WHERE (`reason` IN ('deny_unknown_operation', 'deny_method', 'deny_scope_unresolved', 'deny_ambiguous_request', 'legacy_direct_endpoint') OR `ambiguous` = 1 OR `event` = 'controller_run_override') "
                .'ORDER BY `last_seen` DESC LIMIT '.$limit
            );
        } catch (Throwable $e) {
            return [];
        }
    }

    /**
     * Clears the observation period across policy revisions. A still
     * active caller will recreate its row on the next request.
     */
    public function clearCurrentFingerprint(): bool
    {
        if (!$this->isAvailable()) {
            return false;
        }
        try {
            return \Db::getInstance()->delete(
                'admin_authorization_event',
                '1'
            );
        } catch (Throwable $e) {
            return false;
        }
    }
}
