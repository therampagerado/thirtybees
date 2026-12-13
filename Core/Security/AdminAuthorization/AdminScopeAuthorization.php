<?php
/**
 * Copyright (C) 2017-2026 thirty bees
 *
 * @license Open Software License (OSL 3.0)
 */

namespace Thirtybees\Core\Security\AdminAuthorization;

/**
 * Result of resolving a declared scope and applying employee shop authority.
 */
class AdminScopeAuthorization
{
    /** @var bool */
    private $resolved;

    /** @var bool */
    private $allowed;

    /** @var string */
    private $reason;

    public function __construct(bool $resolved, bool $allowed, string $reason = '')
    {
        $this->resolved = $resolved;
        $this->allowed = $allowed;
        $this->reason = $reason;
    }

    /** @return bool */
    public function isResolved(): bool
    {
        return $this->resolved;
    }

    /** @return bool */
    public function isAllowed(): bool
    {
        return $this->allowed;
    }

    /** @return string */
    public function getReason(): string
    {
        return $this->reason;
    }
}
