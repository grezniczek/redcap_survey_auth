<?php
namespace ExternalModules {
    class AbstractExternalModule {
        public $exited = false;
        public function exitAfterHook() { $this->exited = true; }
    }
}

namespace {
    class Session {
        public static function init($name) { return false; }
    }

    require_once dirname(__DIR__).'/SurveyAuthExternalModule.php';
    define('PAGE', 'DataEntry/file_delete.php');
    $_SERVER['REQUEST_METHOD'] = 'POST';

    foreach ([
        'no survey hash' => ['', false],
        'empty survey hash' => ['s=', false],
        'survey hash' => ['s=example', true],
        'zero survey hash' => ['s=0', true],
        'malformed survey hash' => ['s[]=', true],
    ] as $description => [$query, $blocked]) {
        parse_str($query, $_GET);
        $module = new \DE\RUB\SurveyAuthExternalModule\SurveyAuthExternalModule();
        http_response_code(200);
        ob_start();
        $module->redcap_every_page_before_render(1);
        $body = ob_get_clean();

        if ($module->exited !== $blocked || http_response_code() !== ($blocked ? 403 : 200) ||
            str_contains($body, 'The survey session could not be initialized.') !== $blocked) {
            throw new \RuntimeException('Unexpected file-delete routing for '.$description);
        }
    }
    echo "Passed direct file-delete routing regressions.\n";
}
