<?php
/**
 * Copyright (C) 2017-2026 thirty bees
 *
 * @license Open Software License (OSL 3.0)
 */

namespace Thirtybees\Core\Security\AdminAuthorization;

/**
 * Immutable security-relevant view of a back-office request.
 *
 * Raw request values are intentionally not exposed as a collection. Consumers
 * can only ask for a named value needed to resolve an operation.
 */
class AdminRequestContext
{
    const ORIGIN_CORE = 'core';
    const ORIGIN_BUNDLED_MODULE = 'bundled_module';
    const ORIGIN_THIRD_PARTY_MODULE = 'third_party_module';

    /** @var string */
    private $controllerClass;

    /** @var string */
    private $controllerName;

    /** @var string */
    private $controllerType;

    /** @var string|null */
    private $moduleName;

    /** @var string */
    private $origin;

    /** @var string */
    private $method;

    /** @var bool */
    private $ajax;

    /** @var int */
    private $employeeId;

    /** @var int */
    private $profileId;

    /** @var array */
    private $query;

    /** @var array */
    private $body;

    /** @var array */
    private $controllerMetadata;

    /**
     * @param string $controllerClass
     * @param string $controllerName
     * @param string $controllerType
     * @param string|null $moduleName
     * @param string $origin
     * @param string $method
     * @param bool $ajax
     * @param int $employeeId
     * @param int $profileId
     * @param array $query
     * @param array $body
     * @param array $controllerMetadata
     */
    public function __construct(
        string $controllerClass,
        string $controllerName,
        string $controllerType,
        ?string $moduleName,
        string $origin,
        string $method,
        bool $ajax,
        int $employeeId,
        int $profileId,
        array $query,
        array $body,
        array $controllerMetadata = []
    ) {
        if (!in_array($origin, static::getSupportedOrigins(), true)) {
            throw new \InvalidArgumentException("Unsupported admin request origin '$origin'");
        }

        $this->controllerClass = $controllerClass;
        $this->controllerName = $controllerName;
        $this->controllerType = $controllerType;
        $this->moduleName = $moduleName;
        $this->origin = $origin;
        $this->method = strtoupper($method ?: 'GET');
        $this->ajax = $ajax;
        $this->employeeId = $employeeId;
        $this->profileId = $profileId;
        $this->query = $query;
        $this->body = $body;
        $this->controllerMetadata = $controllerMetadata;
    }

    /**
     * @return string[]
     */
    public static function getSupportedOrigins(): array
    {
        return [
            static::ORIGIN_CORE,
            static::ORIGIN_BUNDLED_MODULE,
            static::ORIGIN_THIRD_PARTY_MODULE,
        ];
    }

    /** @return string */
    public function getControllerClass(): string
    {
        return $this->controllerClass;
    }

    /** @return string */
    public function getControllerName(): string
    {
        return $this->controllerName;
    }

    /** @return string */
    public function getControllerType(): string
    {
        return $this->controllerType;
    }

    /** @return string|null */
    public function getModuleName(): ?string
    {
        return $this->moduleName;
    }

    /** @return string */
    public function getOrigin(): string
    {
        return $this->origin;
    }

    /** @return string */
    public function getMethod(): string
    {
        return $this->method;
    }

    /** @return bool */
    public function isAjax(): bool
    {
        return $this->ajax;
    }

    /** @return int */
    public function getEmployeeId(): int
    {
        return $this->employeeId;
    }

    /** @return int */
    public function getProfileId(): int
    {
        return $this->profileId;
    }

    /**
     * Mirrors Tools::getValueRaw() precedence without reading global state.
     *
     * @param string $name
     * @param mixed $default
     * @return mixed
     */
    public function getRequestValue(string $name, $default = false)
    {
        if (array_key_exists($name, $this->body)) {
            return $this->body[$name];
        }
        if (array_key_exists($name, $this->query)) {
            return $this->query[$name];
        }
        return $default;
    }

    /**
     * Mirrors Tools::isSubmit() without reading global state.
     *
     * @param string $name
     * @return bool
     */
    public function isSubmitted(string $name): bool
    {
        foreach ([$name, $name.'_x', $name.'_y'] as $candidate) {
            if (isset($this->body[$candidate]) || isset($this->query[$candidate])) {
                return true;
            }
        }
        return false;
    }

    /**
     * @param string $name
     * @return bool
     */
    public function hasQueryValue(string $name): bool
    {
        return isset($this->query[$name]);
    }

    /**
     * @param string $name
     * @return bool
     */
    public function hasBodyValue(string $name): bool
    {
        return isset($this->body[$name]);
    }

    /** Key presence only; callers never receive raw request values in bulk. */
    public function getQueryKeys(): array
    {
        return array_keys($this->query);
    }

    public function getBodyKeys(): array
    {
        return array_keys($this->body);
    }

    /**
     * @param string $name
     * @param mixed $default
     * @return mixed
     */
    public function getControllerMetadata(string $name, $default = null)
    {
        return array_key_exists($name, $this->controllerMetadata)
            ? $this->controllerMetadata[$name]
            : $default;
    }
}
