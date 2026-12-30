<?php
namespace Tests\Support\Tools;

use Thirtybees\Core\Security\AdminAuthorization\AdminModuleScopeResolver;
use Thirtybees\Core\Security\AdminAuthorization\AdminRequestContext;
use Thirtybees\Core\Security\AdminAuthorization\AdminScopeResolution;

/** Example module-owned mapping, autoloaded after the shop bootstrap. */
class CustomerModuleScopeResolver implements AdminModuleScopeResolver
{
    public function resolve(AdminRequestContext $context): AdminScopeResolution
    {
        $customer = new \Customer((int)$context->getRequestValue('id_record'));
        return \Validate::isLoadedObject($customer)
            ? AdminScopeResolution::shops([(int)$customer->id_shop])
            : AdminScopeResolution::unresolved('missing_example_record');
    }
}
