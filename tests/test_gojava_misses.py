import importlib.machinery
import importlib.util
import os
import sys
import unittest

BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")
sys.path.insert(0, BIN)


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_") + "_misses", os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    sys.modules[loader.name] = module
    loader.exec_module(module)
    return module


GO = load("vorwatch-goflow")
JAVA = load("vorwatch-javaflow")


def go(body):
    return GO.scan_text('package m\nimport "net/http"\nfunc h(w http.ResponseWriter, r *http.Request) {\n' + body + "\n}\n")


def java(mapping, params):
    return JAVA.scan_file("C.java", text="import org.springframework.web.bind.annotation.*;\n@RestController\nclass C {\n" +
                          mapping + " String h(" + params + ") throws Exception {\n"
                          'st.executeQuery("select " + n);\nreturn "";\n}\n}\n')


class Misses(unittest.TestCase):
    def test_go_map_entry(self):
        use = '\ndb.Query("select " + m["k"])'
        self.assertTrue(go('m := map[string]string{}\nm["k"] = r.FormValue("n")' + use))
        self.assertFalse(go('m := map[string]string{}\nm["k"] = "a"' + use))

    def test_go_struct_literal_over_lines(self):
        head = 'type Q struct{ Name, Other string }\n'
        use = '\ndb.Query("select " + q.Name)'
        self.assertTrue(go(head + 'q := Q{\n\tName: r.FormValue("n"),\n\tOther: "a",\n}' + use))
        self.assertFalse(go(head + 'q := Q{\n\tName: "a",\n\tOther: "b",\n}' + use))

    def test_go_named_return_helper(self):
        helper = 'func get(r *http.Request) (out string) {\n\tout = %s\n\treturn\n}\n'
        use = 'func h(w http.ResponseWriter, r *http.Request) {\n\tx := get(r)\n\tdb.Query("select " + x)\n}\n'
        self.assertTrue(GO.scan_text('package m\nimport "net/http"\n' + helper % 'r.FormValue("n")' + use))
        self.assertFalse(GO.scan_text('package m\nimport "net/http"\n' + helper % '"abc"' + use))

    def test_go_fprintf_into_builder(self):
        head = 'var sb strings.Builder\nfmt.Fprintf(&sb, "select %s", '
        self.assertTrue(go(head + 'r.FormValue("n"))\ndb.Query(sb.String())'))
        self.assertFalse(go(head + '"a")\ndb.Query(sb.String())'))

    def test_spring_string_without_annotation(self):
        self.assertTrue(java('@GetMapping("/a")', "String n"))
        self.assertFalse(java('@GetMapping("/a")', "int n"))
        self.assertFalse(java("", "String n"))


def lam(decl, lead):
    return JAVA.scan_file("C.java", text="import org.springframework.web.bind.annotation.*;\nimport java.util.*;\n@RestController\nclass C {\n"
                          '@GetMapping("/a") String h(@RequestParam String n) throws Exception {\n' + decl +
                          "\nxs.forEach(x -> st.executeQuery(\"select \" + x));\nreturn \"\";\n}\n}\n")


class Lambda(unittest.TestCase):
    def test_foreach_tainted_list(self):
        self.assertTrue(lam("List<String> xs = new ArrayList<>();\nxs.add(n);", ""))

    def test_foreach_clean_list(self):
        self.assertFalse(lam('List<String> xs = new ArrayList<>();\nxs.add("a");', ""))


class Setter(unittest.TestCase):
    def test_java_setter_getter_on_unseen_class(self):
        body = ('@GetMapping("/a") String h(@RequestParam String n) throws Exception {\n'
                'Bean b = new Bean();\nb.setName(%s);\nst.executeQuery("select " + b.getName());\nreturn "";\n}\n}\n')
        head = "import org.springframework.web.bind.annotation.*;\n@RestController\nclass C {\n"
        self.assertTrue(JAVA.scan_file("C.java", text=head + body % "n"))
        self.assertFalse(JAVA.scan_file("C.java", text=head + body % '"a"'))


if __name__ == "__main__":
    unittest.main()
