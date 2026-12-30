<?php
/**
 * Copyright (C) 2017-2026 thirty bees
 *
 * @license Open Software License (OSL 3.0)
 */

namespace Thirtybees\Core\Security\AdminAuthorization;

/**
 * Immutable authorization assessment. Package 1 records these decisions but
 * deliberately does not enforce them in the controller lifecycle.
 */
class AdminAuthorizationDecision
{
    const ALLOW = 'allow';
    const DENY_NOT_AUTHENTICATED = 'deny_not_authenticated';
    const DENY_TOKEN = 'deny_token';
    const DENY_PERMISSION = 'deny_permission';
    const DENY_SCOPE = 'deny_scope';
    const DENY_SCOPE_UNRESOLVED = 'deny_scope_unresolved';
    const DENY_METHOD = 'deny_method';
    const DENY_AMBIGUOUS = 'deny_ambiguous_request';
    const DENY_UNKNOWN_OPERATION = 'deny_unknown_operation';
    const DENY_LIFECYCLE_OVERRIDE = 'controller_run_override';

    /** @var bool */
    private $allowed;

    /** @var bool */
    private $enforced;

    /** @var string */
    private $reason;

    /** @var string */
    private $mode;

    /** @var string */
    private $operationKey;

    /** @var bool */
    private $legacyFallback;

    /**
     * @param bool $allowed
     * @param bool $enforced
     * @param string $reason
     * @param string $mode
     * @param string $operationKey
     * @param bool $legacyFallback
     */
    public function __construct(
        bool $allowed,
        bool $enforced,
        string $reason,
        string $mode,
        string $operationKey,
        bool $legacyFallback = false
    ) {
        $this->allowed = $allowed;
        $this->enforced = $enforced;
        $this->reason = $reason;
        $this->mode = $mode;
        $this->operationKey = $operationKey;
        $this->legacyFallback = $legacyFallback;
    }

    /** @return bool */
    public function isAllowed(): bool
    {
        return $this->allowed;
    }

    /** @return bool */
    public function isEnforced(): bool
    {
        return $this->enforced;
    }

    /** @return string */
    public function getReason(): string
    {
        return $this->reason;
    }

    /** @return string */
    public function getMode(): string
    {
        return $this->mode;
    }

    /** @return string */
    public function getOperationKey(): string
    {
        return $this->operationKey;
    }

    /** @return bool */
    public function usesLegacyFallback(): bool
    {
        return $this->legacyFallback;
    }
}
