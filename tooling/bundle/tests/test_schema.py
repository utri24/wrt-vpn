import support  # noqa: F401
import unittest

from wrtbundle.schema import validate

S = {
    "definitions": {"port": {"type": "integer", "minimum": 1, "maximum": 65535}},
    "type": "object", "required": ["name"], "additionalProperties": False,
    "properties": {
        "name": {"type": "string", "pattern": "[a-z]{1,8}", "description": "lowercase letters"},
        "port": {"$ref": "#/definitions/port"},
        "mode": {"type": "string", "enum": ["a", "b"]},
        "flag": {"type": "boolean"},
        "items": {"type": "array", "minItems": 1, "maxItems": 2, "items": {"type": "string", "pattern": "x+"}},
        "sub": {"type": "object", "additionalProperties": False, "properties": {"k": {"type": "integer"}}},
    },
}


class SchemaTests(unittest.TestCase):
    def errs(self, v):
        return validate(v, S)

    def test_valid(self):
        self.assertEqual(self.errs({"name": "abc", "port": 22, "mode": "a", "flag": True, "items": ["xx"], "sub": {"k": 1}}), [])

    def test_unknown_key_rejected_with_path(self):
        e = self.errs({"name": "abc", "sub": {"zzz": 1}})
        self.assertEqual(e, [("$.sub.zzz", "unknown key")])

    def test_missing_required(self):
        self.assertEqual(self.errs({}), [("$.name", "missing required key")])

    def test_regex_error_does_not_echo_the_value(self):
        e = self.errs({"name": "SECRET-VALUE-123"})
        self.assertEqual(len(e), 1)
        self.assertNotIn("SECRET", repr(e))
        self.assertIn("lowercase letters", e[0][1])

    def test_pattern_is_anchored(self):
        self.assertTrue(self.errs({"name": "abc\n"}))
        self.assertTrue(self.errs({"name": "abc def"}))

    def test_types(self):
        self.assertTrue(self.errs({"name": 5}))
        self.assertTrue(self.errs({"name": "a", "port": "22"}))
        self.assertTrue(self.errs({"name": "a", "port": True}))
        self.assertTrue(self.errs({"name": "a", "flag": 1}))
        self.assertTrue(self.errs({"name": "a", "items": "x"}))
        self.assertTrue(self.errs([]))

    def test_bounds_enum_array(self):
        self.assertTrue(self.errs({"name": "a", "port": 0}))
        self.assertTrue(self.errs({"name": "a", "port": 70000}))
        self.assertTrue(self.errs({"name": "a", "mode": "c"}))
        self.assertTrue(self.errs({"name": "a", "items": []}))
        self.assertTrue(self.errs({"name": "a", "items": ["x", "x", "x"]}))
        self.assertEqual(self.errs({"name": "a", "items": ["y"]})[0][0], "$.items[0]")


if __name__ == "__main__":
    unittest.main()
