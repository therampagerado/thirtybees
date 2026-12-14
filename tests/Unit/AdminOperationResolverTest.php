<?php
/**
 * Copyright (C) 2017-2026 thirty bees
 *
 * @license Open Software License (OSL 3.0)
 */

namespace Tests\Unit;

use Codeception\Test\Unit;
use Thirtybees\Core\Security\AdminAuthorization\AdminOperationPolicy;
use Thirtybees\Core\Security\AdminAuthorization\AdminOperationResolution;
use Thirtybees\Core\Security\AdminAuthorization\AdminOperationResolver;
use Thirtybees\Core\Security\AdminAuthorization\AdminRequestContext;

class AdminOperationResolverTest extends Unit
{
    /**
     * @return void
     */
    public function testDeletePrecedesSaveAndMarksAmbiguousRequest()
    {
        $context = $this->createContext(
            ['deleteproduct' => 1],
            ['submitAddproduct' => 1]
        );

        $resolution = (new AdminOperationResolver())->resolve($context);

        $this->assertSame('process:delete', $resolution->getOperationKey());
        $this->assertSame([AdminOperationPolicy::PERMISSION_DELETE], $resolution->getPolicy()->getPermissions());
        $this->assertTrue($resolution->isAmbiguous());
    }

    /**
     * @return void
     */
    public function testSaveRequiresAddPermissionForNewObject()
    {
        $context = $this->createContext(
            ['addproduct' => 1],
            ['submitAddproductAndStay' => 1]
        );

        $resolution = (new AdminOperationResolver())->resolve($context);

        $this->assertSame('process:save', $resolution->getOperationKey());
        $this->assertSame([AdminOperationPolicy::PERMISSION_ADD], $resolution->getPolicy()->getPermissions());
        $this->assertTrue($resolution->getPolicy()->mutates());
        $this->assertFalse($resolution->isAmbiguous());
    }

    /**
     * @return void
     */
    public function testSaveRequiresEditPermissionForExistingObject()
    {
        $context = $this->createContext(
            ['updateproduct' => 1, 'id_product' => 17],
            ['submitAddproduct' => 1],
            ['objectId' => 17]
        );

        $resolution = (new AdminOperationResolver())->resolve($context);

        $this->assertSame([AdminOperationPolicy::PERMISSION_EDIT], $resolution->getPolicy()->getPermissions());
        $this->assertFalse($resolution->isAmbiguous());
    }

    /** @return void */
    public function testMismatchedSaveFormContextRemainsAmbiguous()
    {
        $context = $this->createContext(
            ['addproduct' => 1, 'id_product' => 17],
            ['submitAddproduct' => 1],
            ['objectId' => 17]
        );

        $resolution = (new AdminOperationResolver())->resolve($context);

        $this->assertSame('process:save', $resolution->getOperationKey());
        $this->assertSame([AdminOperationPolicy::PERMISSION_EDIT], $resolution->getPolicy()->getPermissions());
        $this->assertTrue($resolution->isAmbiguous());
    }

    /** @return void */
    public function testRedundantCanonicalActionDoesNotMakeSaveAmbiguous()
    {
        $context = $this->createContext(
            ['updateproduct' => 1, 'id_product' => 17, 'action' => 'save'],
            ['submitAddproductAndStay' => 1],
            ['objectId' => 17, 'hasProcessAction' => true]
        );

        $resolution = (new AdminOperationResolver())->resolve($context);

        $this->assertSame('process:save', $resolution->getOperationKey());
        $this->assertFalse($resolution->isAmbiguous());
    }

    /**
     * @return void
     */
    public function testGenericActionUsesExistingPrefixCompatibilityMapping()
    {
        $context = $this->createContext(
            ['action' => 'toggle_status'],
            [],
            ['hasProcessAction' => true]
        );

        $resolution = (new AdminOperationResolver())->resolve($context);

        $this->assertSame('process:togglestatus', $resolution->getOperationKey());
        $this->assertSame(AdminOperationResolution::SOURCE_STANDARD, $resolution->getSource());
        $this->assertSame([AdminOperationPolicy::PERMISSION_EDIT], $resolution->getPolicy()->getPermissions());
    }

    /**
     * @return void
     */
    public function testUnknownCustomActionRemainsUnresolved()
    {
        $context = $this->createContext(
            ['action' => 'merge_customers'],
            [],
            ['hasProcessAction' => true]
        );

        $resolution = (new AdminOperationResolver())->resolve($context);

        $this->assertSame('process:mergecustomers', $resolution->getOperationKey());
        $this->assertSame(AdminOperationResolution::SOURCE_UNKNOWN, $resolution->getSource());
        $this->assertFalse($resolution->isKnown());
    }

    /**
     * @return void
     */
    public function testExplicitAjaxPolicyResolvesCustomHandler()
    {
        $context = $this->createContext(
            ['ajax' => 1, 'action' => 'merge_customers'],
            [],
            ['hasAjaxAction' => true],
            true
        );
        $policy = new AdminOperationPolicy(
            'ajax:mergecustomers',
            [AdminOperationPolicy::PERMISSION_EDIT],
            'AdminCustomersController',
            true,
            ['POST'],
            true
        );

        $resolution = (new AdminOperationResolver())->resolve($context, [$policy]);

        $this->assertSame('ajax:mergecustomers', $resolution->getOperationKey());
        $this->assertSame(AdminOperationResolution::SOURCE_EXPLICIT, $resolution->getSource());
        $this->assertSame($policy, $resolution->getPolicy());
    }

    /**
     * @return void
     */
    public function testLegacyAliasCanonicalizesToPolicyKey()
    {
        $context = $this->createContext(
            ['ajax' => 1, 'action' => 'update_image'],
            [],
            ['hasAjaxAction' => true],
            true
        );
        $policy = new AdminOperationPolicy(
            'ajax:updateproductimage',
            [AdminOperationPolicy::PERMISSION_EDIT],
            'AdminProductsController',
            true,
            ['POST'],
            true,
            null,
            ['ajax:updateimage']
        );

        $resolution = (new AdminOperationResolver())->resolve($context, [$policy]);

        $this->assertSame('ajax:updateproductimage', $resolution->getOperationKey());
        $this->assertSame(AdminOperationResolution::SOURCE_LEGACY_ALIAS, $resolution->getSource());
    }

    /**
     * @return void
     */
    public function testNamedBulkDeleteRequiresDeletePermission()
    {
        $context = $this->createContext(
            [],
            ['submitBulkdeleteproduct' => 1],
            ['bulkActions' => ['enableSelection', 'delete']]
        );

        $resolution = (new AdminOperationResolver())->resolve($context);

        $this->assertSame('bulk:delete', $resolution->getOperationKey());
        $this->assertSame([AdminOperationPolicy::PERMISSION_DELETE], $resolution->getPolicy()->getPermissions());
    }

    /**
     * @return void
     */
    public function testSchemaUpdatePreservesCompoundPermissionRequirement()
    {
        $context = $this->createContext(
            [],
            ['submitFields' => 1],
            ['requiredDatabase' => true]
        );

        $resolution = (new AdminOperationResolver())->resolve($context);

        $this->assertSame('process:updatefields', $resolution->getOperationKey());
        $this->assertSame(
            [AdminOperationPolicy::PERMISSION_ADD, AdminOperationPolicy::PERMISSION_DELETE],
            $resolution->getPolicy()->getPermissions()
        );
    }

    /**
     * @return void
     */
    public function testRequestBodyTakesPrecedenceOverQueryValue()
    {
        $context = $this->createContext(
            ['action' => 'delete_item'],
            ['action' => 'toggle_status'],
            ['hasProcessAction' => true]
        );

        $resolution = (new AdminOperationResolver())->resolve($context);

        $this->assertSame('process:togglestatus', $resolution->getOperationKey());
    }

    /**
     * @return void
     */
    public function testRawSubmitTriggerResolvesExplicitLifecyclePolicy()
    {
        $context = $this->createContext([], ['submitPermissions' => 1]);
        $policy = new AdminOperationPolicy(
            'handler:postprocess',
            [AdminOperationPolicy::PERMISSION_EDIT],
            'AdminAccessController',
            true,
            ['POST'],
            true,
            null,
            [],
            ['submit:submitPermissions'],
            'postProcess'
        );

        $resolution = (new AdminOperationResolver())->resolve($context, [$policy]);

        $this->assertSame('handler:postprocess', $resolution->getOperationKey());
        $this->assertSame(AdminOperationResolution::SOURCE_EXPLICIT, $resolution->getSource());
        $this->assertSame([AdminOperationPolicy::PERMISSION_EDIT], $resolution->getPolicy()->getPermissions());
    }

    /** @return void */
    public function testFrameworkCrudPolicyInheritsCentralControllerScope()
    {
        $context = $this->createContext(
            ['deleteproduct' => 1, 'id_product' => 17],
            [],
            ['defaultScope' => 'product_shop']
        );

        $resolution = (new AdminOperationResolver())->resolve($context);

        $this->assertSame('process:delete', $resolution->getOperationKey());
        $this->assertSame('product_shop', $resolution->getPolicy()->getScopeResolver());
    }

    /**
     * @param array $query
     * @param array $body
     * @param array $metadata
     * @param bool $ajax
     * @return AdminRequestContext
     */
    private function createContext(
        array $query = [],
        array $body = [],
        array $metadata = [],
        bool $ajax = false
    ): AdminRequestContext {
        return new AdminRequestContext(
            'AdminProductsController',
            'AdminProducts',
            'admin',
            null,
            AdminRequestContext::ORIGIN_CORE,
            $body ? 'POST' : 'GET',
            $ajax,
            1,
            2,
            $query,
            $body,
            array_merge(
                [
                    'table' => 'product',
                    'listId' => 'product',
                    'identifier' => 'id_product',
                    'objectId' => 0,
                    'requiredDatabase' => false,
                    'bulkActions' => ['enableSelection', 'disableSelection'],
                    'hasProcessAction' => false,
                    'hasAjaxAction' => false,
                    'hasDefaultAjaxAction' => false,
                ],
                $metadata
            )
        );
    }
}
