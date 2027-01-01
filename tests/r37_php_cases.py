"""G10, round 37: 40 PHP pairs written before the code changes (name, rule, flawed, safe). Synthetic."""
CASES = []


def pair(name, rule, flawed, safe):
    CASES.append((name, rule, "<?php\n" + flawed + "\n", "<?php\n" + safe + "\n"))


# array keys told apart
pair("key-literal", "sql",
     "$f = ['id' => (int) $_GET['id'], 'name' => $_GET['name']];\n$db->query(\"SELECT * FROM t WHERE n = '{$f['name']}'\");",
     "$f = ['id' => (int) $_GET['id'], 'name' => $_GET['name']];\n$db->query(\"SELECT * FROM t WHERE id = {$f['id']}\");")
pair("key-assign", "command",
     "$o = [];\n$o['host'] = $_GET['h'];\n$o['count'] = '4';\nsystem('ping ' . $o['host']);",
     "$o = [];\n$o['host'] = $_GET['h'];\n$o['count'] = '4';\nsystem('ping -c ' . $o['count']);")
pair("key-long-array", "xss",
     "$v = array('title' => 'Home', 'q' => $_GET['q']);\necho '<p>' . $v['q'] . '</p>';",
     "$v = array('title' => 'Home', 'q' => $_GET['q']);\necho '<h1>' . $v['title'] . '</h1>';")
pair("key-nested", "file",
     "$c = ['paths' => ['user' => $_GET['f'], 'base' => '/srv/a.txt']];\nreadfile($c['paths']['user']);",
     "$c = ['paths' => ['user' => $_GET['f'], 'base' => '/srv/a.txt']];\nreadfile($c['paths']['base']);")
pair("key-compact", "xss",
     "$name = $_GET['n'];\n$title = 'x';\n$data = compact('name', 'title');\necho $data['name'];",
     "$name = $_GET['n'];\n$title = 'x';\n$data = compact('name', 'title');\necho $data['title'];")
pair("key-list", "command",
     "list($a, $b) = [$_GET['a'], 'ls'];\nsystem($a);",
     "list($a, $b) = [$_GET['a'], 'ls'];\nsystem($b);")
pair("key-destructure", "sql",
     "['id' => $id, 'sort' => $sort] = ['id' => (int) $_GET['id'], 'sort' => $_GET['s']];\nmysqli_query($c, 'SELECT * FROM t ORDER BY ' . $sort);",
     "['id' => $id, 'sort' => $sort] = ['id' => (int) $_GET['id'], 'sort' => $_GET['s']];\nmysqli_query($c, 'SELECT * FROM t WHERE id = ' . $id);")
pair("key-return", "redirect",
     "function opts() {\n    return ['to' => $_GET['to'], 'home' => '/'];\n}\n$o = opts();\nheader('Location: ' . $o['to']);",
     "function opts() {\n    return ['to' => $_GET['to'], 'home' => '/'];\n}\n$o = opts();\nheader('Location: ' . $o['home']);")
pair("key-param", "command",
     "function run($cfg) {\n    system($cfg['cmd']);\n}\nrun(['cmd' => $_POST['c'], 'label' => 'x']);",
     "function run($cfg) {\n    system($cfg['cmd']);\n}\nrun(['cmd' => 'uptime', 'label' => $_POST['c']]);")
pair("key-property", "xss",
     "class P {\n    private $d = [];\n    function go() {\n        $this->d['msg'] = $_GET['m'];\n        $this->d['cls'] = 'ok';\n        echo $this->d['msg'];\n    }\n}",
     "class P {\n    private $d = [];\n    function go() {\n        $this->d['msg'] = $_GET['m'];\n        $this->d['cls'] = 'ok';\n        echo $this->d['cls'];\n    }\n}")
pair("key-foreach-pair", "xss",
     "$m = ['a' => $_GET['a']];\nforeach ($m as $k => $v) {\n    echo $v;\n}",
     "$m = ['a' => $_GET['a']];\nforeach ($m as $k => $v) {\n    echo $k;\n}")
pair("key-array-merge", "sql",
     "$p = array_merge(['dir' => 'ASC'], ['q' => $_GET['q']]);\n$pdo->query('SELECT * FROM t WHERE a = ' . $p['q']);",
     "$p = array_merge(['dir' => 'ASC'], ['q' => $_GET['q']]);\n$pdo->query('SELECT * FROM t ORDER BY a ' . $p['dir']);")
# building text
pair("sprintf-sql", "sql",
     "$q = sprintf('SELECT * FROM u WHERE name = \"%s\"', $_POST['n']);\n$pdo->query($q);",
     "$q = sprintf('SELECT * FROM u WHERE id = %d', $_POST['n']);\n$pdo->query($q);")
pair("heredoc-sql", "sql",
     "$n = $_GET['n'];\n$q = <<<SQL\nSELECT * FROM u WHERE n = '$n'\nSQL;\n$pdo->query($q);",
     "$n = $pdo->quote($_GET['n']);\n$q = <<<SQL\nSELECT * FROM u WHERE n = $n\nSQL;\n$pdo->query($q);")
pair("implode-in", "sql",
     "$ids = explode(',', $_GET['ids']);\n$pdo->query('SELECT * FROM t WHERE id IN (' . implode(',', $ids) . ')');",
     "$ids = array_map('intval', explode(',', $_GET['ids']));\n$pdo->query('SELECT * FROM t WHERE id IN (' . implode(',', $ids) . ')');")
pair("concat-loop", "sql",
     "$w = '';\nforeach ($_POST['f'] as $k => $v) {\n    $w .= \" AND $k = '1'\";\n}\n$pdo->query('SELECT * FROM t WHERE 1' . $w);",
     "$w = '';\n$cols = ['a', 'b'];\nforeach ($cols as $k) {\n    $w .= \" AND $k = 1\";\n}\n$pdo->query('SELECT * FROM t WHERE 1' . $w);")
pair("array-collect", "sql",
     "$where = [];\n$where[] = \"name = '\" . $_GET['n'] . \"'\";\n$pdo->query('SELECT * FROM t WHERE ' . implode(' AND ', $where));",
     "$where = [];\n$where[] = 'name = ?';\n$args[] = $_GET['n'];\n$s = $pdo->prepare('SELECT * FROM t WHERE ' . implode(' AND ', $where));")
# helpers
pair("helper-input", "command",
     "function input($k) {\n    return isset($_GET[$k]) ? trim($_GET[$k]) : '';\n}\nshell_exec('nslookup ' . input('host'));",
     "function input($k) {\n    return isset($_GET[$k]) ? (int) $_GET[$k] : 0;\n}\nshell_exec('head -n ' . input('n') . ' log');")
pair("static-helper", "file",
     "class In {\n    static function str($k) { return $_REQUEST[$k] ?? ''; }\n}\nunlink('/tmp/up/' . In::str('f'));",
     "class In {\n    static function str($k) { return basename($_REQUEST[$k] ?? ''); }\n}\nunlink('/tmp/up/' . In::str('f'));")
pair("by-ref", "xss",
     "function load(&$out) {\n    $out = $_GET['x'];\n}\nload($x);\necho $x;",
     "function load(&$out) {\n    $out = htmlspecialchars($_GET['x']);\n}\nload($x);\necho $x;")
pair("ctor-prop", "ssrf",
     "class F {\n    private $url;\n    function __construct($url) { $this->url = $url; }\n    function get() { return file_get_contents($this->url); }\n}\n(new F($_GET['u']))->get();",
     "class F {\n    private $url;\n    function __construct($url) { $this->url = $url; }\n    function get() { return file_get_contents($this->url); }\n}\n(new F('https://api.example.test/v1'))->get();")
pair("fluent", "sql",
     "class Q {\n    private $w;\n    function where($w) { $this->w = $w; return $this; }\n    function run($db) { $db->query('SELECT * FROM t WHERE ' . $this->w); }\n}\n(new Q())->where($_GET['w'])->run($db);",
     "class Q {\n    private $w;\n    function where($w) { $this->w = $w; return $this; }\n    function run($db) { $db->query('SELECT * FROM t WHERE ' . $this->w); }\n}\n(new Q())->where('a = 1')->run($db);")
# sources
pair("server-uri", "xss",
     "echo '<a href=\"' . $_SERVER['REQUEST_URI'] . '\">again</a>';",
     "echo '<a href=\"' . htmlspecialchars($_SERVER['REQUEST_URI'], ENT_QUOTES) . '\">again</a>';")
pair("php-self", "xss",
     "?>\n<form action=\"<?= $_SERVER['PHP_SELF'] ?>\">",
     "?>\n<form action=\"<?= htmlspecialchars($_SERVER['PHP_SELF']) ?>\">")
pair("json-body", "command",
     "$body = json_decode(file_get_contents('php://input'), true);\nexec('convert ' . $body['file']);",
     "$body = json_decode(file_get_contents('php://input'), true);\nexec('convert ' . escapeshellarg($body['file']));")
pair("psr-attr", "file",
     "function show($request) {\n    $f = $request->getAttribute('file');\n    return file_get_contents('/data/' . $f);\n}\nfunction other($request) {\n    $q = $request->getQueryParams();\n    return file_get_contents('/data/' . $q['f']);\n}",
     "function other($request) {\n    $q = $request->getQueryParams();\n    return file_get_contents('/data/' . basename($q['f']));\n}")
pair("laravel-validated", "sql",
     "function s(Request $r) {\n    $data = $r->validate(['q' => 'required|string']);\n    DB::select(\"select * from t where a = '\" . $data['q'] . \"'\");\n}",
     "function s(Request $r) {\n    $data = $r->validate(['q' => 'required|integer']);\n    DB::select('select * from t where a = ?', [$data['q']]);\n}")
pair("laravel-facade", "redirect",
     "function s() {\n    $next = request()->input('next');\n    return redirect()->to($next);\n}",
     "function s() {\n    $next = request()->input('next');\n    return redirect()->route('home', ['n' => $next]);\n}")
pair("symfony-bag", "command",
     "function a(Request $req) {\n    $t = $req->request->get('t');\n    passthru(\"tar -tf $t\");\n}",
     "function a(Request $req) {\n    $t = $req->request->getInt('t');\n    passthru(\"tail -n $t log\");\n}")
pair("wp-unslash", "xss",
     "$s = sanitize_key($_GET['s']);\n$r = wp_unslash($_GET['r']);\necho $r;",
     "$r = esc_html(wp_unslash($_GET['r']));\necho $r;")
# guards and cleaners
pair("guard-map", "include",
     "$p = $_GET['p'];\ninclude 'pages/' . $p . '.php';",
     "$map = ['a' => 'about', 'c' => 'contact'];\n$p = $map[$_GET['p']] ?? 'about';\ninclude 'pages/' . $p . '.php';")
pair("guard-switch", "command",
     "$a = $_GET['a'];\nswitch ($a) {\n    default:\n        system('svc ' . $a);\n}",
     "$a = $_GET['a'];\nswitch ($a) {\n    case 'start':\n    case 'stop':\n        system('svc ' . $a);\n        break;\n}")
pair("guard-die", "include",
     "$l = $_GET['l'];\nif (strlen($l) > 20) { die(); }\nrequire \"lang/$l.php\";",
     "$l = $_GET['l'];\nif (!preg_match('/\\A[a-z]{2}\\z/D', $l)) { die(); }\nrequire \"lang/$l.php\";")
pair("guard-intcmp", "sql",
     "$id = $_GET['id'];\nif ($id == '') { exit; }\n$pdo->query(\"DELETE FROM t WHERE id = $id\");",
     "$id = $_GET['id'];\nif (!ctype_digit($id)) { exit; }\n$pdo->query(\"DELETE FROM t WHERE id = $id\");")
pair("array-search", "sql",
     "$col = $_GET['c'];\n$pdo->query(\"SELECT * FROM t ORDER BY $col\");",
     "$cols = ['a', 'b'];\n$col = $cols[array_search($_GET['c'], $cols, true)];\n$pdo->query(\"SELECT * FROM t ORDER BY $col\");")
pair("settype", "sql",
     "$n = $_GET['n'];\n$pdo->query(\"SELECT * FROM t LIMIT $n\");",
     "$n = $_GET['n'];\nsettype($n, 'integer');\n$pdo->query(\"SELECT * FROM t LIMIT $n\");")
pair("round-max", "command",
     "$n = $_GET['n'];\nsystem('head -n ' . $n . ' f');",
     "$n = max(1, min(100, (int) $_GET['n']));\nsystem('head -n ' . $n . ' f');")
# other sinks
pair("new-class", "code",
     "$c = $_GET['type'];\n$o = new $c();",
     "$types = ['a' => A::class, 'b' => B::class];\n$c = $types[$_GET['type']];\n$o = new $c();")
pair("pdo-object", "unsafe-load",
     "$s = base64_decode($_COOKIE['prefs']);\n$p = unserialize($s);",
     "$s = base64_decode($_COOKIE['prefs']);\n$p = json_decode($s, true);")
pair("exit-message", "xss",
     "$u = $_GET['u'];\ndie(\"Unknown user $u\");",
     "$u = (int) $_GET['u'];\ndie(\"Unknown user $u\");")
assert len(CASES) == 40, len(CASES)
