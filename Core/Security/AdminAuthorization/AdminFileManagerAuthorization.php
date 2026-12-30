<?php
/**
 * Copyright (C) 2017-2026 thirty bees
 * @license Open Software License (OSL 3.0)
 */

namespace Thirtybees\Core\Security\AdminAuthorization;

use Context;
use Tools;
use Validate;

/** Request boundary for the standalone filemanager mutation endpoints. */
class AdminFileManagerAuthorization
{
    public static function getToken(): string
    {
        return Tools::getAdminToken('AdminFileManager'.(int)Context::getContext()->employee->id);
    }

    public static function enforceMutation(): void
    {
        $employee = Context::getContext()->employee;
        $token = $_POST['token'] ?? null;
        if (Tools::getRequestMethod() !== 'POST'
            || !Validate::isLoadedObject($employee)
            || !is_string($token)
            || !hash_equals(static::getToken(), $token)
        ) {
            http_response_code(403);
            header('Cache-Control: no-store');
            exit('Access denied');
        }
    }
}
