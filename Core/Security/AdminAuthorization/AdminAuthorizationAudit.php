<?php
/**
 * Copyright (C) 2017-2026 thirty bees
 *
 * @license Open Software License (OSL 3.0)
 */

namespace Thirtybees\Core\Security\AdminAuthorization;

use Throwable;

/**
 * Writes sanitized, deduplicated authorization inventory events.
 */
class AdminAuthorizationAudit
{
    const LOG_PREFIX = '[admin-authorization] ';

    /**
     * @param AdminRequestContext $context
     * @param AdminOperationResolution $resolution
     * @param AdminAuthorizationDecision $decision
     * @return void
     */
    public function recordDecision(
        AdminRequestContext $context,
        AdminOperationResolution $resolution,
        AdminAuthorizationDecision $decision
    ): void {
        if ($decision->isAllowed() && !$resolution->isAmbiguous()) {
            return;
        }

        $event = $this->createDecisionEvent($context, $resolution, $decision);
        $this->writeEvent($event, $context->getEmployeeId());
    }

    /**
     * @param AdminRequestContext $context
     * @param string $declaringClass
     * @return void
     */
    public function recordRunOverride(AdminRequestContext $context, string $declaringClass): void
    {
        if ($declaringClass === 'ControllerCore') {
            return;
        }
        $this->writeEvent(
            [
                'event' => 'controller_run_override',
                'reason' => AdminAuthorizationDecision::DENY_LIFECYCLE_OVERRIDE,
                'operation' => 'lifecycle:run',
                'controller' => $this->sanitizeIdentifier($context->getControllerClass()),
                'declaringClass' => $this->sanitizeIdentifier($declaringClass),
                'origin' => $context->getOrigin(),
                'module' => $this->sanitizeIdentifier((string)$context->getModuleName()),
                'profile' => $context->getProfileId(),
            ],
            $context->getEmployeeId()
        );
    }

    /**
     * Records use of a legacy direct PHP entry point without retaining query
     * values, filenames, tokens, or customer data.
     */
    public function recordLegacyEndpoint(
        string $endpoint,
        string $operation,
        string $mode,
        int $employeeId,
        int $profileId,
        string $method
    ): void {
        $this->writeEvent(
            [
                'event' => 'legacy_endpoint',
                'mode' => $mode,
                'reason' => AdminLegacyEndpointGuard::REASON,
                'controller' => $this->sanitizeIdentifier($endpoint),
                'operation' => $this->sanitizeOperation($operation),
                'source' => 'direct_endpoint',
                'origin' => AdminRequestContext::ORIGIN_CORE,
                'module' => '',
                'method' => strtoupper($method),
                'profile' => $profileId,
                'ambiguous' => false,
            ],
            $employeeId
        );
    }

    /**
     * Exposed for diagnostics and unit tests. It deliberately contains no raw
     * request values, token, body, file name, or customer data.
     *
     * @param AdminRequestContext $context
     * @param AdminOperationResolution $resolution
     * @param AdminAuthorizationDecision $decision
     * @return array
     */
    public function createDecisionEvent(
        AdminRequestContext $context,
        AdminOperationResolution $resolution,
        AdminAuthorizationDecision $decision
    ): array {
        if ($decision->usesLegacyFallback()) {
            $eventType = 'legacy_fallback';
        } elseif (!$decision->isAllowed() && $decision->isEnforced()) {
            // Package 1 never blocks. This records what a later strict phase
            // would deny without changing the current request.
            $eventType = 'would_deny';
        } elseif ($resolution->isAmbiguous()) {
            $eventType = 'ambiguous_request';
        } else {
            $eventType = 'audit_observation';
        }

        return [
            'event' => $eventType,
            'mode' => $decision->getMode(),
            'reason' => $decision->getReason(),
            'controller' => $this->sanitizeIdentifier($context->getControllerClass()),
            // Unknown action values are request data, not reviewed operation
            // names. A character allowlist cannot remove embedded secrets.
            'operation' => $resolution->isKnown()
                ? $this->sanitizeOperation($resolution->getOperationKey())
                : $this->unknownOperation($context),
            'source' => $resolution->getSource(),
            'origin' => $context->getOrigin(),
            'module' => $this->sanitizeIdentifier((string)$context->getModuleName()),
            'method' => $context->getMethod(),
            'ajax' => $context->isAjax(),
            'profile' => $context->getProfileId(),
            'ambiguous' => $resolution->isAmbiguous(),
        ];
    }

    /**
     * Returns unique unresolved operation events for the diagnostic command.
     *
     * @param int $limit
     * @return array
     */
    public function getUnresolvedOperations(int $limit = 1000): array
    {
        $limit = max(1, min(10000, $limit));
        $repository = new AdminAuthorizationEventRepository();
        if ($repository->isAvailable()) {
            return $repository->getUnresolvedOperations($limit);
        }

        $rows = \Db::readOnly()->executeS(
            'SELECT `message`, `date_add` FROM `'._DB_PREFIX_.'log` '
            ."WHERE `message` LIKE '".pSQL(static::LOG_PREFIX)."%' "
            .'ORDER BY `id_log` DESC LIMIT '.$limit
        );

        $events = [];
        foreach ($rows as $row) {
            $message = (string)($row['message'] ?? '');
            if (strpos($message, static::LOG_PREFIX) !== 0) {
                continue;
            }
            $event = json_decode(substr($message, strlen(static::LOG_PREFIX)), true);
            if (!is_array($event) || !in_array($event['event'] ?? '', ['legacy_fallback', 'would_deny', 'legacy_endpoint'], true)) {
                continue;
            }
            $key = ($event['controller'] ?? '').'|'.($event['operation'] ?? '').'|'.($event['module'] ?? '');
            if (!isset($events[$key])) {
                $event['lastSeen'] = $row['date_add'] ?? null;
                $events[$key] = $event;
            }
        }
        return array_values($events);
    }

    /**
     * @param string $fromMode
     * @param string $toMode
     * @param int $employeeId
     * @param int $profileId
     * @return void
     */
    public function recordModeChange(string $fromMode, string $toMode, int $employeeId, int $profileId): void
    {
        $this->writeEvent(
            [
                'event' => 'mode_change',
                'mode' => $toMode,
                'reason' => 'superadmin_mode_change',
                'controller' => 'AdminAuthorizationController',
                'operation' => 'mode:'.$this->sanitizeIdentifier($fromMode).'-to-'.$this->sanitizeIdentifier($toMode),
                'source' => 'explicit',
                'origin' => AdminRequestContext::ORIGIN_CORE,
                'module' => '',
                'method' => 'POST',
                'profile' => $profileId,
                'ambiguous' => false,
            ],
            $employeeId
        );
    }

    /**
     * @param array $event
     * @param int $employeeId
     * @return void
     */
    private function writeEvent(array $event, int $employeeId): void
    {
        try {
            (new AdminAuthorizationEventRepository())->record($event, $employeeId);
            $encoded = json_encode($event, JSON_UNESCAPED_SLASHES);
            if ($encoded !== false) {
                \Logger::addLog(static::LOG_PREFIX.$encoded, 1, null, null, null, false, $employeeId ?: null);
            }
        } catch (Throwable $e) {
            // Audit mode must never change request behavior because logging is
            // unavailable or the installation is still bootstrapping.
        }
    }

    /**
     * @param string $value
     * @return string
     */
    private function sanitizeIdentifier(string $value): string
    {
        return substr((string)preg_replace('/[^A-Za-z0-9_\\\\.\/-]/', '', $value), 0, 128);
    }

    /**
     * @param string $value
     * @return string
     */
    private function sanitizeOperation(string $value): string
    {
        return substr((string)preg_replace('/[^A-Za-z0-9_:.-]/', '', $value), 0, 160);
    }

    private function unknownOperation(AdminRequestContext $context): string
    {
        return ($context->isAjax() ? 'ajax' : 'request').':unknown';
    }
}
