<?php
/**
 * Copyright (C) 2017-2026 thirty bees
 *
 * @license Open Software License (OSL 3.0)
 */

/**
 * Structured, deduplicated back-office authorization observation.
 */
class AdminAuthorizationEventCore extends ObjectModel
{
    /** @var int */
    public $id_admin_authorization_event;
    /** @var string */
    public $signature;
    /** @var string */
    public $event;
    /** @var string */
    public $mode;
    /** @var string */
    public $reason;
    /** @var string */
    public $controller;
    /** @var string */
    public $operation;
    /** @var string */
    public $source;
    /** @var string */
    public $origin;
    /** @var string */
    public $module;
    /** @var string */
    public $method;
    /** @var int */
    public $id_employee;
    /** @var int */
    public $id_profile;
    /** @var bool */
    public $ambiguous;
    /** @var int */
    public $hit_count;
    /** @var string */
    public $policy_fingerprint;
    /** @var string */
    public $first_seen;
    /** @var string */
    public $last_seen;

    /** @var array */
    public static $definition = [
        'table' => 'admin_authorization_event',
        'primary' => 'id_admin_authorization_event',
        'fields' => [
            'signature' => ['type' => self::TYPE_STRING, 'validate' => 'isString', 'required' => true, 'size' => 64, 'dbType' => 'char(64)', 'dbNullable' => false],
            'event' => ['type' => self::TYPE_STRING, 'validate' => 'isGenericName', 'required' => true, 'size' => 32, 'dbNullable' => false],
            'mode' => ['type' => self::TYPE_STRING, 'validate' => 'isGenericName', 'required' => true, 'size' => 32, 'dbNullable' => false],
            'reason' => ['type' => self::TYPE_STRING, 'validate' => 'isGenericName', 'size' => 64, 'dbDefault' => ''],
            'controller' => ['type' => self::TYPE_STRING, 'validate' => 'isString', 'size' => 128, 'dbDefault' => ''],
            'operation' => ['type' => self::TYPE_STRING, 'validate' => 'isString', 'size' => 160, 'dbDefault' => ''],
            'source' => ['type' => self::TYPE_STRING, 'validate' => 'isGenericName', 'size' => 32, 'dbDefault' => ''],
            'origin' => ['type' => self::TYPE_STRING, 'validate' => 'isGenericName', 'size' => 32, 'dbDefault' => ''],
            'module' => ['type' => self::TYPE_STRING, 'validate' => 'isString', 'size' => 128, 'dbDefault' => ''],
            'method' => ['type' => self::TYPE_STRING, 'validate' => 'isGenericName', 'size' => 16, 'dbDefault' => ''],
            'id_employee' => ['type' => self::TYPE_INT, 'validate' => 'isUnsignedId', 'dbDefault' => '0'],
            'id_profile' => ['type' => self::TYPE_INT, 'validate' => 'isUnsignedId', 'dbDefault' => '0'],
            'ambiguous' => ['type' => self::TYPE_BOOL, 'validate' => 'isBool', 'dbDefault' => '0'],
            'hit_count' => ['type' => self::TYPE_INT, 'validate' => 'isUnsignedInt', 'dbDefault' => '1'],
            'policy_fingerprint' => ['type' => self::TYPE_STRING, 'validate' => 'isString', 'required' => true, 'size' => 64, 'dbType' => 'char(64)', 'dbNullable' => false],
            'first_seen' => ['type' => self::TYPE_DATE, 'validate' => 'isDate', 'dbNullable' => false],
            'last_seen' => ['type' => self::TYPE_DATE, 'validate' => 'isDate', 'dbNullable' => false],
        ],
        'keys' => [
            'admin_authorization_event' => [
                'signature' => ['type' => ObjectModel::UNIQUE_KEY, 'columns' => ['signature']],
                'fingerprint_origin' => ['type' => ObjectModel::KEY, 'columns' => ['policy_fingerprint', 'origin']],
                'last_seen' => ['type' => ObjectModel::KEY, 'columns' => ['last_seen']],
            ],
        ],
    ];
}
