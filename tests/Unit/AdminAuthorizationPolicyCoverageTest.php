<?php
/**
 * Copyright (C) 2017-2026 thirty bees
 *
 * @license Open Software License (OSL 3.0)
 */

namespace Tests\Unit;

use PHPUnit\Framework\TestCase as Unit;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use Thirtybees\Core\Security\AdminAuthorization\AdminOperationPolicy;
use Thirtybees\Core\Security\AdminAuthorization\AdminOperationPolicyRegistry;
use Thirtybees\Core\Security\AdminAuthorization\AdminOperationResolver;
use Thirtybees\Core\Security\AdminAuthorization\AdminRequestContext;
use Thirtybees\Core\Security\AdminAuthorization\AdminScopeResolverRegistry;

class AdminAuthorizationPolicyCoverageTest extends Unit
{
    /**
     * @return void
     */
    public function testEveryCoreAndBundledLifecycleHandlerHasPolicyDefinition()
    {
        $inventory = $this->createSourceInventory();
        $sourceHandlers = [];
        $missingHandlers = [];

        foreach ($inventory as $entry) {
            $key = $entry['controller'].'|'.$entry['method'];
            $sourceHandlers[$key] = true;
            if (!AdminOperationPolicyRegistry::hasHandler($entry['controller'], $entry['method'])) {
                $missingHandlers[] = $key.' in '.$entry['path'];
            }
        }
        $this->assertSame([], $missingHandlers, "Missing admin authorization policies:\n".implode("\n", $missingHandlers));

        foreach (AdminOperationPolicyRegistry::getDefinitions() as $controller => $definitions) {
            // An uninstalled optional module has no source to compare. For
            // every controller present in the checkout, reject stale entries
            // just as strictly as missing ones (CI checks out pinned modules).
            $module = AdminOperationPolicyRegistry::getBundledControllerModule($controller);
            if ($module !== null && !is_file(__DIR__.'/../../modules/'.$module.'/'.$module.'.php')) {
                continue;
            }
            foreach ($definitions as $definition) {
                $key = $controller.'|'.$definition['handler'];
                $this->assertArrayHasKey($key, $sourceHandlers, 'Stale admin authorization policy for '.$key);
            }
        }
    }

    /**
     * @return void
     */
    public function testPolicyDefinitionsAreInternallyConsistent()
    {
        foreach (AdminOperationPolicyRegistry::getDefinitions() as $controller => $definitions) {
            $operationKeys = [];
            foreach ($definitions as $definition) {
                $this->assertArrayNotHasKey(
                    $definition['key'],
                    $operationKeys,
                    'Duplicate operation key '.$controller.' '.$definition['key']
                );
                $operationKeys[$definition['key']] = true;

                if ($definition['mutates']) {
                    $this->assertTrue($definition['tokenRequired'], $controller.' '.$definition['key'].' must require a token');
                    $this->assertNotSame(
                        [AdminOperationPolicy::PERMISSION_VIEW],
                        $definition['permissions'],
                        $controller.' '.$definition['key'].' mutates under view permission'
                    );
                }

                if ($definition['scope'] !== null) {
                    $this->assertTrue(
                        AdminScopeResolverRegistry::supports($definition['scope']),
                        $controller.' '.$definition['key'].' uses unknown scope resolver '.$definition['scope']
                    );
                }
            }
        }
    }

    /**
     * @return void
     */
    public function testEveryDynamicHandlerResolvesToKnownOperation()
    {
        $resolver = new AdminOperationResolver();
        $unresolvedHandlers = [];
        foreach ($this->createSourceInventory() as $entry) {
            $method = $entry['method'];
            if (strpos($method, 'ajaxProcess') !== 0 && strpos($method, 'displayAjax') !== 0 && strpos($method, 'process') !== 0) {
                continue;
            }

            $display = strpos($method, 'displayAjax') === 0;
            $ajax = $display || strpos($method, 'ajaxProcess') === 0;
            $prefix = $display ? 'displayAjax' : ($ajax ? 'ajaxProcess' : 'process');
            $action = mb_strtolower(substr($method, strlen($prefix)));
            $query = $action !== '' ? ['action' => $action] : [];
            $context = new AdminRequestContext(
                $entry['controller'],
                preg_replace('/Controller$/', '', $entry['controller']),
                $entry['bundled'] ? 'moduleadmin' : 'admin',
                $entry['bundled'] ? 'bundled' : null,
                $entry['bundled']
                    ? AdminRequestContext::ORIGIN_BUNDLED_MODULE
                    : AdminRequestContext::ORIGIN_CORE,
                'POST',
                $ajax,
                1,
                2,
                $query,
                [],
                [
                    'table' => 'object',
                    'listId' => 'object',
                    'identifier' => 'id_object',
                    'objectId' => 1,
                    'requiredDatabase' => false,
                    'bulkActions' => [],
                    'hasProcessAction' => !$ajax,
                    'hasAjaxAction' => $ajax && !$display && $action !== '',
                    'hasDisplayAjaxAction' => $display && $action !== '',
                    'hasDefaultDisplayAjaxAction' => $display && $action === '',
                    'hasDefaultAjaxAction' => $ajax && !$display && $action === '',
                ]
            );

            $resolution = $resolver->resolve(
                $context,
                AdminOperationPolicyRegistry::getPolicies($entry['controller'])
            );

            if (!$resolution->isKnown()) {
                $unresolvedHandlers[] = $entry['controller'].'::'.$method;
            }
        }
        $this->assertSame([], $unresolvedHandlers, "Unresolved dynamic handlers:\n".implode("\n", $unresolvedHandlers));
    }

    /**
     * @return void
     */
    public function testScopeResolversExtractOnlyPositiveObjectIdentifiers()
    {
        $context = new AdminRequestContext(
            'AdminProductsController',
            'AdminProducts',
            'admin',
            null,
            AdminRequestContext::ORIGIN_CORE,
            'POST',
            true,
            1,
            2,
            ['id_product' => '42', 'id_image' => '-1'],
            ['id_product_attribute' => '7', 'token' => 'not-scope-evidence'],
            []
        );

        $this->assertSame(
            ['id_product' => 42, 'id_product_attribute' => 7],
            AdminScopeResolverRegistry::resolveIdentifiers($context, 'product_shop')
        );
    }

    /**
     * @return void
     */
    public function testBundledModuleCompatibilityBoundaryUsesModuleIdentity()
    {
        $this->assertTrue(AdminOperationPolicyRegistry::isBundledModule('BeesBlog'));
        $this->assertFalse(AdminOperationPolicyRegistry::isBundledModule('tbcatalogs'));
        $this->assertSame(AdminOperationPolicyRegistry::BUNDLED_CONTROLLERS, array_keys(AdminOperationPolicyRegistry::BUNDLED_CONTROLLER_MODULES));
        foreach (AdminOperationPolicyRegistry::BUNDLED_CONTROLLER_MODULES as $module) {
            $this->assertTrue(AdminOperationPolicyRegistry::isBundledModule($module));
        }
    }

    /**
     * @return array
     */
    private function createSourceInventory(): array
    {
        $root = realpath(__DIR__.'/../..');
        $files = glob($root.'/controllers/admin/*.php');
        $moduleIterator = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root.'/modules'));
        foreach ($moduleIterator as $file) {
            $path = str_replace('\\', '/', $file->getPathname());
            if ($file->isFile() && substr($path, -4) === '.php' && strpos($path, '/controllers/admin/') !== false) {
                $files[] = $file->getPathname();
            }
        }

        $inventory = [];
        foreach ($files as $file) {
            $content = file_get_contents($file);
            if (!preg_match('/^\s*(?:abstract\s+)?class\s+([A-Za-z0-9_]+)/m', $content, $classMatch)) {
                continue;
            }
            $controller = preg_replace('/Core$/', '', $classMatch[1]);
            preg_match_all(
                '/^\s*(?:public|protected)\s+function\s+(ajaxProcess[A-Za-z0-9_]*|displayAjax[A-Za-z0-9_]*|process[A-Za-z0-9_]+|ajaxPreProcess|initProcess|postProcess|run)\s*\(/m',
                $content,
                $methodMatches
            );
            foreach ($methodMatches[1] as $method) {
                $relativePath = str_replace('\\', '/', substr($file, strlen($root) + 1));
                $moduleName = null;
                if (preg_match('#^modules/([^/]+)/#', $relativePath, $moduleMatch)) {
                    $moduleName = $moduleMatch[1];
                    if (!AdminOperationPolicyRegistry::isBundledModule($moduleName)) {
                        continue;
                    }
                }
                $inventory[] = [
                    'controller' => $controller,
                    'method' => $method,
                    'path' => $relativePath,
                    'bundled' => $moduleName !== null,
                ];
            }
        }
        return $inventory;
    }
}
