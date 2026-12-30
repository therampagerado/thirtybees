<?php
/**
 * Copyright (C) 2017-2026 thirty bees
 * @license Open Software License (OSL 3.0)
 */

namespace Thirtybees\Core\Security\AdminAuthorization;

use Configuration;
use GuzzleHttp\Client;
use GuzzleHttp\ClientInterface;
use GuzzleHttp\Handler\CurlHandler;
use GuzzleHttp\Psr7\Uri;
use GuzzleHttp\Psr7\UriResolver;
use PrestaShopException;
use Throwable;

/** Downloads public HTTP(S) product files without accepting PHP streams. */
class AdminImportFileDownloader
{
    private $client;
    private $resolver;

    public function __construct(?ClientInterface $client = null, ?callable $resolver = null)
    {
        $this->client = $client;
        $this->resolver = $resolver ?: static function (string $host): array {
            $addresses = @gethostbynamel($host) ?: [];
            foreach (@dns_get_record($host, DNS_AAAA) ?: [] as $record) {
                if (isset($record['ipv6'])) {
                    $addresses[] = $record['ipv6'];
                }
            }
            return array_unique($addresses);
        };
    }

    /** @return array{0: Uri, 1: string} */
    public function validateUrl(string $source): array
    {
        try {
            $uri = new Uri($source);
            $host = trim($uri->getHost(), '[]');
            if (!in_array($uri->getScheme(), ['http', 'https'], true) || $host === ''
                || $uri->getUserInfo() !== '' || preg_match('/[\x00-\x20\\\\]/', $source)
                || !in_array($uri->getPort() ?? ($uri->getScheme() === 'https' ? 443 : 80), [80, 443], true)
            ) {
                throw new PrestaShopException('Product files require a public HTTP or HTTPS URL');
            }
            $addresses = filter_var($host, FILTER_VALIDATE_IP) ? [$host] : call_user_func($this->resolver, $host);
            if (!$addresses) {
                throw new PrestaShopException('Unable to resolve the product file host');
            }
            foreach ($addresses as $address) {
                if (!$this->isPublicAddress($address)) {
                    throw new PrestaShopException('Product file URLs must resolve only to public addresses');
                }
            }
            return [$uri, reset($addresses)];
        } catch (PrestaShopException $e) {
            throw $e;
        } catch (Throwable $e) {
            throw new PrestaShopException('Invalid product file URL');
        }
    }

    public function copy(string $source, string $destination): void
    {
        [$uri, $address] = $this->validateUrl($source);
        $client = $this->client ?: new Client([
            'handler' => new CurlHandler(),
            'verify' => Configuration::getSslTrustStore(),
            'timeout' => 60,
            'connect_timeout' => 10,
        ]);
        $temporary = tmpfile();
        if ($temporary === false) {
            throw new PrestaShopException('Unable to prepare product file download');
        }
        try {
            for ($redirect = 0; $redirect <= 5; $redirect++) {
                rewind($temporary);
                ftruncate($temporary, 0);
                $port = $uri->getPort() ?? ($uri->getScheme() === 'https' ? 443 : 80);
                $pinnedAddress = strpos($address, ':') !== false ? '['.$address.']' : $address;
                $response = $client->request('GET', (string)$uri, [
                    'allow_redirects' => false,
                    'http_errors' => false,
                    'proxy' => '',
                    'sink' => $temporary,
                    'curl' => [
                        CURLOPT_RESOLVE => [$uri->getHost().':'.$port.':'.$pinnedAddress],
                        CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
                    ],
                ]);
                // Keep the reusable sink open when replacing a redirect response.
                $bodyHandle = $response->getBody()->detach();
                if (is_resource($bodyHandle) && $bodyHandle !== $temporary) {
                    fclose($bodyHandle);
                }
                $status = $response->getStatusCode();
                if (in_array($status, [301, 302, 303, 307, 308], true) && $response->hasHeader('Location')) {
                    [$uri, $address] = $this->validateUrl((string)UriResolver::resolve(
                        $uri, new Uri($response->getHeaderLine('Location'))
                    ));
                    continue;
                }
                if ($status < 200 || $status >= 300) {
                    throw new PrestaShopException('Unable to download the product file');
                }
                $output = @fopen($destination, 'xb');
                if ($output === false) {
                    throw new PrestaShopException('Unable to save the product file');
                }
                try {
                    rewind($temporary);
                    if (stream_copy_to_stream($temporary, $output) === false) {
                        throw new PrestaShopException('Unable to save the product file');
                    }
                } catch (Throwable $e) {
                    fclose($output);
                    @unlink($destination);
                    throw $e;
                }
                fclose($output);
                return;
            }
            throw new PrestaShopException('Too many product file redirects');
        } catch (PrestaShopException $e) {
            throw $e;
        } catch (Throwable $e) {
            throw new PrestaShopException('Unable to download the product file');
        } finally {
            if (is_resource($temporary)) {
                fclose($temporary);
            }
        }
    }

    private function isPublicAddress(string $address): bool
    {
        $flags = FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE;
        if (defined('FILTER_FLAG_GLOBAL_RANGE')) {
            $flags |= constant('FILTER_FLAG_GLOBAL_RANGE');
        }
        if (!filter_var($address, FILTER_VALIDATE_IP, $flags)) {
            return false;
        }
        $packed = inet_pton($address);
        if (strlen($packed) === 4) {
            $bytes = unpack('C4', $packed);
            return $bytes[1] < 224 && !($bytes[1] === 100 && $bytes[2] >= 64 && $bytes[2] <= 127);
        }
        // Only global unicast IPv6; exclude documentation and transition
        // mechanisms that can encode a different network destination.
        return (ord($packed[0]) & 0xe0) === 0x20
            && substr($packed, 0, 4) !== hex2bin('20010db8')
            && substr($packed, 0, 4) !== hex2bin('20010000')
            && substr($packed, 0, 2) !== hex2bin('2002');
    }
}
