<?php

namespace Tests\Support;

use Codeception\Actor;

class FunctionalTester extends Actor
{
    use _generated\FunctionalTesterActions;

    /**
     * Helper method to log in to back office
     *
     * @return void
     */
    public function amLoggedInToBackOffice()
    {
        $this->amLoggedInToBackOfficeAs('test@thirty.bees', 'thirtybees');
        $this->see('Dashboard');
    }

    /**
     * @param string $email
     * @param string $password
     * @return void
     */
    public function amLoggedInToBackOfficeAs($email, $password)
    {
        $this->amOnPage('/admin-dev/index.php?controller=AdminLogin');
        $this->fillField('#email', $email);
        $this->fillField('#passwd', $password);
        $this->click('submitLogin');
        $this->dontSeeElement('#login_form');
    }

    /**
     * Helper method to log in to front office
     *
     * @return void
     */
    public function amLoggedInToFrontOffice()
    {
        $this->amOnPage('/index.php?controller=authentication');
        $this->fillField(['css' => '#email'], 'pub@thirtybees.com');
        $this->fillField(['css' => '#passwd'], '123456789');
        $this->click('#SubmitLogin');
        $this->see("John DOE");
    }

    /**
     * Define custom actions here
     *
     * @return void
     */
    public function withoutErrors()
    {
        $result = $this->grabPageSource();
        $result = explode("window.phpMessages=", $result);
        if (count($result) > 1) {
            $messages = explode("</script>", $result[1])[0];
            $messages = trim($messages, "; \t\n\r\0\x0B");
            $messages = json_decode($messages, true);
            $messages = implode("\n", array_map(function($msg) {
                $ret = "  - " .$msg['type'].': '.$msg['message'] . ' in file ' . $msg['file'];
                if ($msg['line']) {
                    $ret .= ' at line '.$msg['line'];
                }
                return $ret;
            }, $messages));
            $this->fail("Page contains PHP messages:\n$messages\n");
        }
    }
}
