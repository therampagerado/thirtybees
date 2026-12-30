<?php
/** Database-independent bootstrap for the authorization contract tests. */
require_once __DIR__.'/../../vendor/autoload.php';
require_once __DIR__.'/../../config/defines.inc.php';
require_once __DIR__.'/../Support/TestClassIndex.php';
spl_autoload_register([new \Tests\Support\TestClassIndex(), 'autoload']);
require_once __DIR__.'/../../config/alias.php';
