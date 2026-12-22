import os
import re
import unittest

from policy_engine import parse_policy
from policy_engine.validate import check_vocabulary
import json

DOCS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "docs")


class DocExamplesAreRealTests(unittest.TestCase):
    def test_every_json_example_in_the_group1_contract_loads_without_warnings(self):
        with open(os.path.join(DOCS, "GROUP1_policy_contract.md"), encoding="utf-8") as file:
            text = file.read()
        blocks = re.findall(r"```json\n(.*?)```", text, re.S)
        self.assertGreaterEqual(len(blocks), 3)
        for block in blocks:
            policy = parse_policy(json.loads(block))
            self.assertEqual(check_vocabulary(policy), [])


class DocCommandsExistTests(unittest.TestCase):
    """Every `python -m something` and every demo file named in the docs must exist."""
    def test_modules_and_files_named_in_the_docs_exist(self):
        import importlib.util
        root = os.path.dirname(DOCS)
        names = [os.path.join(DOCS, name) for name in os.listdir(DOCS)] + [os.path.join(root, "README.md")]
        for path in names:
            with open(path, encoding="utf-8") as file:
                text = file.read()
            for module in set(re.findall(r"python -m ([a-z_]+(?:\.[a-z_]+)*)", text)):
                if module in ("unittest", "pip"):
                    continue
                self.assertIsNotNone(importlib.util.find_spec(module), f"{path}: python -m {module}")
            for demo in set(re.findall(r"demo/([A-Za-z_]+\.(?:json|py))", text)):
                self.assertTrue(os.path.exists(os.path.join(root, "demo", demo)), f"{path}: demo/{demo}")


if __name__ == "__main__":
    unittest.main()
