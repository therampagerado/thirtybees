<?php

namespace Tests\Support\Helper;

use Codeception\Module;
use Context;
use Employee;
use PrestaShopDatabaseException;
use PrestaShopException;
use Tools;
use Validate;

class Functional extends Module
{
    /**
     * @param string $controller
     *
     * @return bool|string
     * @throws PrestaShopDatabaseException
     * @throws PrestaShopException
     */
    public function getAdminToken($controller)
    {
        return Tools::getAdminTokenLite($controller, $this->ensureBackOfficeContext());
    }

    /**
     * Generate a controller token for the employee used by a browser test.
     * The runner process normally keeps employee 1 in its context, while the
     * browser can be authenticated as a restricted fixture employee.
     *
     * @param string $controller
     * @param int $employeeId
     * @return bool|string
     * @throws PrestaShopDatabaseException
     * @throws PrestaShopException
     */
    public function getAdminTokenForEmployee($controller, $employeeId)
    {
        $context = $this->ensureBackOfficeContext();
        $previousEmployee = $context->employee;
        try {
            $context->employee = new Employee((int)$employeeId);
            if (!Validate::isLoadedObject($context->employee)) {
                throw new PrestaShopException('Authorization test employee not found');
            }
            return Tools::getAdminTokenLite($controller, $context);
        } finally {
            $context->employee = $previousEmployee;
        }
    }

    /**
     * @return Context
     * @throws PrestaShopDatabaseException
     * @throws PrestaShopException
     */
    public function ensureBackOfficeContext()
    {
        $context = Context::getContext();
        if (! Validate::isLoadedObject($context->employee)) {
            $context->employee = new Employee(1);
        }
        return $context;
    }

}
