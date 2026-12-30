<?php
/**
 * Copyright (C) 2017-2026 thirty bees
 * @license Open Software License (OSL 3.0)
 */

namespace Thirtybees\Core\Security\AdminAuthorization;

/** An import policy denial, distinct from data, source and database errors. */
class AdminImportAuthorizationException extends \PrestaShopException
{
    private $reason;

    public function __construct(string $reason, string $message)
    {
        parent::__construct($message);
        $this->reason = $reason;
    }

    public function getReason(): string
    {
        return $this->reason;
    }
}
