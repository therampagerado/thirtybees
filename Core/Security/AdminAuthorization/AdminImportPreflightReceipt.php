<?php
/**
 * Copyright (C) 2017-2026 thirty bees
 * @license Open Software License (OSL 3.0)
 */
namespace Thirtybees\Core\Security\AdminAuthorization;

/** Server-authenticated proof of a completed full-file preflight, valid for one hour. */
class AdminImportPreflightReceipt
{
    private $signer;
    private $clock;

    public function __construct(?callable $signer = null, ?callable $clock = null)
    {
        $this->signer = $signer ?: ['Tools', 'signature'];
        $this->clock = $clock ?: 'time';
    }

    public function issue(array $identity): string
    {
        $issued = (int)call_user_func($this->clock);
        return $issued.':'.$this->signature($identity, $issued);
    }

    public function verify($receipt, array $identity): bool
    {
        if (!is_string($receipt) || !preg_match('/^(\d+):([a-f0-9]+)$/D', $receipt, $parts)) {
            return false;
        }
        $age = (int)call_user_func($this->clock) - (int)$parts[1];
        try {
            return $age >= 0 && $age <= 3600
                && hash_equals($this->signature($identity, (int)$parts[1]), $parts[2]);
        } catch (\JsonException $e) {
            return false;
        }
    }

    private function signature(array $identity, int $issued): string
    {
        return (string)call_user_func($this->signer, json_encode(['admin-import-preflight-v1', $issued, $identity], JSON_THROW_ON_ERROR));
    }
}
