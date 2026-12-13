<?php
/**
 * Copyright (C) 2017-2026 thirty bees
 *
 * @license Open Software License (OSL 3.0)
 */

namespace Thirtybees\Core\Security\AdminAuthorization;

/**
 * Central feature flags for the staged authorization rollout.
 *
 * Later packages turn capabilities on here. The dashboard, readiness checks,
 * and policy fingerprint consume this single source instead of hard-coding a
 * package number or duplicating rollout assumptions.
 */
class AdminAuthorizationCapabilities
{
    const SCHEMA_VERSION = 3;

    /**
     * @return array<string, bool|int>
     */
    public static function getState(): array
    {
        return [
            'schemaVersion' => static::SCHEMA_VERSION,
            'operationInventory' => true,
            'strictControllerGate' => true,
            'globalPermissionEnforcement' => true,
            'shopScopeEnforcement' => true,
            'directEndpointEnforcement' => false,
        ];
    }
}
