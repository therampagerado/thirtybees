<?php
/**
 * Copyright (C) 2017-2026 thirty bees
 *
 * @license Open Software License (OSL 3.0)
 */

namespace Tests\Integration;

require_once _PS_MODULE_DIR_.'/coreupdater/classes/schema/autoload.php';

use Codeception\Test\Unit;
use CoreUpdater\DatabaseSchemaComparator;
use CoreUpdater\InformationSchemaBuilder;
use CoreUpdater\ObjectModelSchemaBuilder;
use Symfony\Component\Process\Process;

class AdminAuthorizationInstallationTest extends Unit
{
    /** @return void */
    public function testFreshInstallHasOneAuthorizationTabAndSafeDefault()
    {
        $this->assertSame(1, (int)\Db::readOnly()->getValue('SELECT COUNT(*) FROM `'._DB_PREFIX_."tab` WHERE class_name='AdminAuthorization'"));
        $this->assertSame('audit', \Configuration::getGlobalValue('TB_ADMIN_ACTION_AUTHORIZATION_MODE'));
    }

    /** @return void */
    public function testInitializationUsesPersistedTabsWhenTheClassCacheIsStale()
    {
        $property = new \ReflectionProperty(\Tab::class, '_getIdFromClassName');
        $property->setAccessible(true);
        $original = $property->getValue();
        try {
            $property->setValue(null, ['admintools' => (int)\Tab::getIdFromClassName('AdminTools')]);
            \AdminAuthorizationController::initializationCallback(\Db::getInstance());
            \AdminAuthorizationController::initializationCallback(\Db::getInstance());
            $this->assertSame(1, (int)\Db::readOnly()->getValue('SELECT COUNT(*) FROM `'._DB_PREFIX_."tab` WHERE class_name='AdminAuthorization'"));
            $this->assertGreaterThan(0, \Tab::getIdFromClassName('AdminAuthorization'));
        } finally {
            $property->setValue(null, $original);
        }
    }

    public function testCleanInstallSchemaContainsAuthorizationEventTable()
    {
        $golden = file_get_contents(_PS_ROOT_DIR_.'/tests/golden_files/db_schema.sql');

        $this->assertIsString($golden);
        $this->assertStringContainsString('CREATE TABLE `PREFIX_admin_authorization_event`', $golden);

        $table = (new ObjectModelSchemaBuilder())->getSchema()->getTable(
            _DB_PREFIX_.'admin_authorization_event'
        );
        $this->assertNotNull($table);
        $this->assertStringContainsString(
            'CREATE TABLE `'._DB_PREFIX_.'admin_authorization_event`',
            $table->getDDLStatement()
        );
    }

    /** @return void */
    public function testInstalledAuthorizationEventTableMatchesObjectModel()
    {
        $tableName = _DB_PREFIX_.'admin_authorization_event';
        $modelTable = (new ObjectModelSchemaBuilder())->getSchema()->getTable($tableName);
        $installedTable = (new InformationSchemaBuilder())->getSchema()->getTable($tableName);

        $this->assertNotNull($modelTable);
        $this->assertNotNull($installedTable);
        $differences = (new DatabaseSchemaComparator())->getTableDifferences(
            $installedTable,
            $modelTable
        );
        $this->assertSame([], $differences, 'Installed authorization event table differs from its model');
    }

    /** @return void */
    public function testUpgradeInitializationIsIdempotentAndSuperadminOnly()
    {
        \AdminAuthorizationController::initializationCallback(\Db::getInstance());
        \AdminAuthorizationController::initializationCallback(\Db::getInstance());

        $tabCount = (int)\Db::readOnly()->getValue(
            'SELECT COUNT(*) FROM `'._DB_PREFIX_."tab` WHERE `class_name` = 'AdminAuthorization'"
        );
        $this->assertSame(1, $tabCount);

        $tabId = (int)\Tab::getIdFromClassName('AdminAuthorization');
        $this->assertGreaterThan(0, $tabId);
        $superadmin = \Db::readOnly()->getRow(
            'SELECT `view`, `add`, `edit`, `delete` FROM `'._DB_PREFIX_.'access` '
            .'WHERE `id_profile` = '._PS_ADMIN_PROFILE_.' AND `id_tab` = '.$tabId
        );
        $this->assertSame(
            ['view' => '1', 'add' => '1', 'edit' => '1', 'delete' => '1'],
            $superadmin
        );

        $nonSuperadminWithAccess = (int)\Db::readOnly()->getValue(
            'SELECT COUNT(*) FROM `'._DB_PREFIX_.'access` WHERE `id_tab` = '.$tabId.' '
            .'AND `id_profile` != '._PS_ADMIN_PROFILE_.' '
            .'AND (`view` != 0 OR `add` != 0 OR `edit` != 0 OR `delete` != 0)'
        );
        $this->assertSame(0, $nonSuperadminWithAccess);
    }

    /** @return void */
    public function testReadOnlyReportSupportsRenamedAdminDirectory()
    {
        $renamedAdminDir = sys_get_temp_dir().DIRECTORY_SEPARATOR
            .'tb-renamed-admin-'.bin2hex(random_bytes(6));
        if (!mkdir($renamedAdminDir, 0700)) {
            $this->fail('Unable to create renamed admin fixture directory');
        }

        try {
            $process = new Process(
                [PHP_BINARY, _PS_ROOT_DIR_.'/tools/admin-authorization-report.php', '--limit=1'],
                _PS_ROOT_DIR_,
                ['TB_ADMIN_DIR' => $renamedAdminDir]
            );
            $process->setTimeout(30);
            $process->run();

            $this->assertTrue($process->isSuccessful(), $process->getErrorOutput());
            $report = json_decode($process->getOutput(), true);
            $this->assertIsArray($report, $process->getOutput());
            $this->assertArrayHasKey('mode', $report);
            $this->assertArrayHasKey('unresolvedCount', $report);
            $this->assertArrayHasKey('operations', $report);
            $this->assertIsArray($report['operations']);
            $this->assertLessThanOrEqual(1, count($report['operations']));
        } finally {
            rmdir($renamedAdminDir);
        }
    }
}
