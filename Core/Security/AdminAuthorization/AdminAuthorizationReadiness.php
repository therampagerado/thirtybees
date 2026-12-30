<?php
/**
 * Copyright (C) 2017-2026 thirty bees
 *
 * @license Open Software License (OSL 3.0)
 */

namespace Thirtybees\Core\Security\AdminAuthorization;

/**
 * Computes inventory and enforcement readiness for staged rollout modes.
 */
class AdminAuthorizationReadiness
{
    /** @var AdminAuthorizationEventRepository */
    private $events;

    public function __construct(?AdminAuthorizationEventRepository $events = null)
    {
        $this->events = $events ?: new AdminAuthorizationEventRepository();
    }

    /**
     * @return array<string, mixed>
     */
    public function getSummary(): array
    {
        $summary = $this->events->getSummary();
        $summary['tableAvailable'] = $this->events->isAvailable();
        $summary['policyFingerprint'] = AdminOperationPolicyRegistry::getFingerprint();
        $summary['capabilities'] = AdminAuthorizationCapabilities::getState();
        $summary['deferredDirectEndpoints'] = AdminOperationPolicyRegistry::getDeferredDirectEndpoints();
        $summary['coreIssueCount'] = $summary['coreUnknown']
            + $summary['coreAmbiguous']
            + $summary['coreMethodMismatch']
            + $summary['coreUnresolvedScope']
            + $summary['legacyEndpointRows']
            + ($summary['coreRunOverrides'] ?? 0);
        $summary['thirdPartyIssueCount'] = $summary['thirdPartyUnknown']
            + $summary['thirdPartyAmbiguous']
            + $summary['thirdPartyMethodMismatch']
            + $summary['thirdPartyUnresolvedScope']
            + ($summary['thirdPartyRunOverrides'] ?? $summary['runOverrides'] ?? 0);
        $summary['coreInventoryReady'] = $summary['tableAvailable']
            && !empty($summary['summaryAvailable']) && $summary['coreIssueCount'] === 0;
        $summary['fullInventoryReady'] = $summary['coreInventoryReady']
            && $summary['thirdPartyIssueCount'] === 0
            && !$summary['deferredDirectEndpoints'];
        $summary['coreEnforcementReady'] = $summary['coreInventoryReady']
            && !empty($summary['capabilities']['globalPermissionEnforcement'])
            && !empty($summary['capabilities']['shopScopeEnforcement']);
        $summary['fullEnforcementReady'] = $summary['fullInventoryReady']
            && $summary['coreEnforcementReady']
            && !empty($summary['capabilities']['directEndpointEnforcement']);
        return $summary;
    }
}
