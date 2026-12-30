<?php
namespace Tests\Authorization;

use PHPUnit\Framework\TestCase;
use Thirtybees\Core\Import\DataSourceInterface;
use Thirtybees\Core\Security\AdminAuthorization\AdminImportAuthorization;
use Thirtybees\Core\Security\AdminAuthorization\AdminImportAuthorizationException;
use Thirtybees\Core\Security\AdminAuthorization\AdminImportPreflightReceipt;

class AdminImportPreflightTest extends TestCase
{
    private $globals;

    protected function setUp(): void
    {
        $this->globals = [$_GET, $_POST];
        $_GET = $_POST = [];
    }

    protected function tearDown(): void
    {
        [$_GET, $_POST] = $this->globals;
        http_response_code(200);
    }

    public function testFullPreflightThenOnlyCurrentBatchIsAuthorized(): void
    {
        $controller = new ImportPreflightController();
        $this->assertTrue($controller->preflight(0, 10));
        $this->assertSame(100, $controller->authorization->rowsChecked);
        $this->assertSame(101, $controller->sourceReads);
        $this->assertSame(1, $controller->sourceCloses);
        $_POST['crossStepsVars'] = json_encode(['adminAuthorizationReceipt' => $controller->receipt()]);
        $this->assertTrue($controller->preflight(10, 10));
        $this->assertSame(110, $controller->authorization->rowsChecked);
        $this->assertSame(111, $controller->sourceReads);
        $this->assertSame([0, 10], $controller->sourceOffsets);
        $this->assertSame(2, $controller->authorization->entityChecks);
        $this->assertSame(2, $controller->sourceCloses);
    }

    public function testMissingOrForgedReceiptCannotSkipFullPreflight(): void
    {
        foreach ([null, '100:forged'] as $receipt) {
            $_POST['crossStepsVars'] = json_encode(['adminAuthorizationReceipt' => $receipt]);
            $controller = new ImportPreflightController();
            $controller->authorization->deniedValue = '99';
            $this->assertFalse($controller->preflight(10, 10));
            $this->assertSame([0], $controller->sourceOffsets);
            $this->assertNull($controller->receipt());
            $this->assertSame(1, $controller->sourceCloses);
        }
    }

    public function testChangedSnapshotOrOptionsInvalidatesPriorReceipt(): void
    {
        $controller = new ImportPreflightController();
        $this->assertTrue($controller->preflight(0, 10));
        $_POST['crossStepsVars'] = json_encode(['adminAuthorizationReceipt' => $controller->receipt()]);
        $controller->identity['mapping'] = 'changed';
        $controller->authorization->deniedValue = '99';
        $this->assertFalse($controller->preflight(10, 10));
        $this->assertSame([0, 0], $controller->sourceOffsets);
    }

    public function testValidReceiptDoesNotOverrideRevokedAuthority(): void
    {
        $controller = new ImportPreflightController();
        $this->assertTrue($controller->preflight(0, 10));
        $_POST['crossStepsVars'] = json_encode(['adminAuthorizationReceipt' => $controller->receipt()]);
        $controller->authorization->deniedValue = '12';
        $this->assertFalse($controller->preflight(10, 10));
        $this->assertSame([0, 10], $controller->sourceOffsets);
        $this->assertNull($controller->receipt());
    }

    public function testReceiptBindsEveryIdentityFieldAndExpires(): void
    {
        $time = 100;
        $receipts = new AdminImportPreflightReceipt(static function ($value) { return hash_hmac('sha256', $value, 'test-only-key'); },
            static function () use (&$time) { return $time; });
        $identity = ['file' => '/snapshot.csv', 'digest' => 'content', 'mapping' => ['id', 'shop'],
            'employee' => 7, 'profile' => 2, 'shops' => [1], 'policy' => 'generation', 'mode' => 'audit'];
        $receipt = $receipts->issue($identity);
        $this->assertTrue($receipts->verify($receipt, $identity));
        foreach (array_keys($identity) as $key) {
            $changed = $identity;
            $changed[$key] = 'different';
            $this->assertFalse($receipts->verify($receipt, $changed), $key);
        }
        $this->assertFalse($receipts->verify($receipt, ['invalid' => "\xff"]));
        $time = 99;
        $this->assertFalse($receipts->verify($receipt, $identity));
        $time = 3701;
        $this->assertFalse($receipts->verify($receipt, $identity));
    }
}

class ImportPreflightController extends \AdminImportController
{
    public $authorization;
    public $sourceReads = 0;
    public $sourceOffsets = [];
    public $sourceCloses = 0;
    public $identity = ['digest' => 'snapshot', 'mapping' => 'value'];

    public function __construct() { $this->authorization = new ImportPreflightAuthorization(); $this->multiple_value_separator = ';'; }
    public function preflight(int $offset, int $limit): bool { return $this->preflightImport('customers', $offset, $limit); }
    public function receipt(): ?string { return $this->importAuthorizationReceipt; }
    protected function getImportPreflightIdentity(string $entityType): ?array { return $this->identity; }
    protected function createImportAuthorization(): AdminImportAuthorization { return $this->authorization; }
    protected function shouldBlockAdminAuthorizationFailure(string $reason): bool { return true; }
    protected function receiveTab() { static::$columnMask = ['value' => 0]; }
    protected function createImportPreflightReceipt(): AdminImportPreflightReceipt {
        return new AdminImportPreflightReceipt(static function ($value) { return hash_hmac('sha256', $value, 'test-only-key'); }, static function () { return 100; });
    }
    protected function openDataSource($offset = 0) {
        $this->sourceOffsets[] = $offset;
        return new class($this, $offset) implements DataSourceInterface {
            private $controller;
            private $position;
            public function __construct($controller, $position) { $this->controller = $controller; $this->position = $position; }
            public function getRow() { ++$this->controller->sourceReads; return $this->position < 100 ? [(string)$this->position++] : false; }
            public function getNumberOfColumns() { return 1; }
            public function getNumberOfRows() { return 100; }
            public function close() { ++$this->controller->sourceCloses; return true; }
        };
    }
}

class ImportPreflightAuthorization extends AdminImportAuthorization
{
    public $rowsChecked = 0;
    public $entityChecks = 0;
    public $deniedValue;
    public function __construct() {}
    public function authorizeEntity(string $entity, bool $truncate): void { ++$this->entityChecks; }
    public function authorizeRow(string $entity, array $row, string $separator): void {
        ++$this->rowsChecked;
        if ($row['value'] === $this->deniedValue) {
            throw new AdminImportAuthorizationException('deny_scope', 'Authority was revoked');
        }
    }
}
