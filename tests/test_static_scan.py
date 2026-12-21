import importlib.util
import unittest
from pathlib import Path


MODULE_PATH = Path(__file__).parents[1] / "sandbox" / "static_scan.py"
SPEC = importlib.util.spec_from_file_location("static_scan", MODULE_PATH)
STATIC_SCAN = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(STATIC_SCAN)
PERSISTENCE_RX = next(rx for pid, _, _, _, rx in STATIC_SCAN.COMPILED if pid == "persistence")


class PersistencePatternTests(unittest.TestCase):
    def test_minified_javascript_comparison_is_not_a_persistence_write(self):
        line = 'd+n>756&&m();continue}let p=24+i*1.22+f*c;return{svg:".profile"}'
        self.assertIsNone(PERSISTENCE_RX.search(line))

    def test_shell_startup_write_is_detected(self):
        self.assertIsNotNone(PERSISTENCE_RX.search('echo export PATH >> "$HOME/.bashrc"'))

    def test_ssh_key_write_is_detected(self):
        self.assertIsNotNone(PERSISTENCE_RX.search('cp key "$HOME/.ssh/authorized_keys"'))

    def test_cron_write_is_detected(self):
        self.assertIsNotNone(PERSISTENCE_RX.search('printf job > /etc/cron.d/update'))

    def test_systemd_write_is_detected(self):
        self.assertIsNotNone(PERSISTENCE_RX.search('cat > /etc/systemd/system/update.service'))


if __name__ == "__main__":
    unittest.main()
