"""The load stand of tests/load generates what the VPS configuration requires.

`xmake chat-load` is not part of `xmake ci`, so a variable added to
deployments/docker-compose.vps.yml would otherwise break it unnoticed.
"""
import importlib.util
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('chat_load', ROOT / 'tests/load/chat_load.py')
load = importlib.util.module_from_spec(spec)
spec.loader.exec_module(load)


class LoadStandTest(unittest.TestCase):
    def test_every_required_password_is_generated(self):
        compose = (ROOT / 'deployments/docker-compose.vps.yml').read_text()
        required = set(re.findall(r'\$\{([A-Z0-9_]+):\?required\}', compose))
        self.assertTrue(required)
        self.assertEqual(set(load.PASSWORDS), required)


if __name__ == '__main__':
    unittest.main()
