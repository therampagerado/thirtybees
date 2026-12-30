<?php
namespace Tests\Unit;

use PHPUnit\Framework\TestCase as Unit;
use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\Response;
use PrestaShopException;
use Thirtybees\Core\Security\AdminAuthorization\AdminImportFileDownloader;

class AdminImportFileDownloaderTest extends Unit
{
    public function testLocalPathsStreamsAndPrivateNetworksAreRejected()
    {
        $downloader = new AdminImportFileDownloader(null, static function () { return ['127.0.0.1']; });
        foreach ([
            '/etc/passwd', 'C:\\private\\settings.inc.php', '\\\\server\\share\\file',
            'file:///etc/passwd', 'php://filter/resource=config/settings.inc.php',
            'data:text/plain,private', 'ftp://example.com/file',
            'http://127.0.0.1/file', 'http://10.0.0.1/file', 'http://169.254.169.254/file',
            'http://[::1]/file', 'http://[::ffff:127.0.0.1]/file',
            'http://100.64.0.1/file', 'http://224.0.0.1/file', 'http://198.18.0.1/file',
            'https://localhost/file', 'https://user:pass@example.com/file',
            'https://example.com:8080/file',
        ] as $url) {
            try {
                $downloader->validateUrl($url);
                $this->fail('Accepted unsafe product file source: '.$url);
            } catch (PrestaShopException $e) {
                $this->assertNotSame('', $e->getMessage());
            }
        }
    }

    public function testMixedPublicAndPrivateDnsAnswersAreRejected()
    {
        $downloader = new AdminImportFileDownloader(null, static function () { return ['93.184.216.34', '10.0.0.1']; });
        $this->expectException(PrestaShopException::class);
        $downloader->validateUrl('https://files.example.com/product.bin');
    }

    public function testPublicDownloadAndRedirectPreserveBytesAndPinDns()
    {
        $history = [];
        $stack = HandlerStack::create(new MockHandler([
            new Response(302, ['Location' => '/product.bin'], 'redirect body'),
            new Response(200, [], 'product file bytes'),
        ]));
        $stack->push(Middleware::history($history));
        $downloader = new AdminImportFileDownloader(new Client(['handler' => $stack]), static function () {
            return ['93.184.216.34'];
        });
        $path = sys_get_temp_dir().DIRECTORY_SEPARATOR.'product-download-'.bin2hex(random_bytes(6));
        try {
            $downloader->copy('https://files.example.com/start', $path);
            $this->assertSame('product file bytes', file_get_contents($path));
            $this->assertCount(2, $history);
            foreach ($history as $request) {
                $this->assertSame('', $request['options']['proxy']);
                $this->assertFalse($request['options']['allow_redirects']);
                $this->assertSame(['files.example.com:443:93.184.216.34'], $request['options']['curl'][CURLOPT_RESOLVE]);
            }
        } finally {
            if (is_file($path)) { unlink($path); }
        }
    }

    public function testFailedDownloadPreservesExistingFile()
    {
        $stack = HandlerStack::create(new MockHandler([new Response(500, [], 'upstream error')]));
        $downloader = new AdminImportFileDownloader(new Client(['handler' => $stack]), static function () {
            return ['93.184.216.34'];
        });
        $path = sys_get_temp_dir().DIRECTORY_SEPARATOR.'existing-download-'.bin2hex(random_bytes(6));
        file_put_contents($path, 'existing bytes');
        try {
            try {
                $downloader->copy('https://files.example.com/file', $path);
                $this->fail('A failed download was accepted');
            } catch (PrestaShopException $e) {
                $this->assertSame('existing bytes', file_get_contents($path));
            }
        } finally {
            unlink($path);
        }
    }

    public function testRedirectToPrivateHostIsRejectedWithoutCreatingFile()
    {
        $history = [];
        $stack = HandlerStack::create(new MockHandler([new Response(302, ['Location' => 'http://127.0.0.1/private'])]));
        $stack->push(Middleware::history($history));
        $downloader = new AdminImportFileDownloader(new Client(['handler' => $stack]), static function () {
            return ['93.184.216.34'];
        });
        $path = sys_get_temp_dir().DIRECTORY_SEPARATOR.'blocked-download-'.bin2hex(random_bytes(6));
        try {
            $downloader->copy('https://files.example.com/file', $path);
            $this->fail('A private redirect was accepted');
        } catch (PrestaShopException $e) {
            $this->assertCount(1, $history);
            $this->assertFileDoesNotExist($path);
        }
    }
}
