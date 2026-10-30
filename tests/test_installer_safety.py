import os
import subprocess
import sys
import unittest
from pathlib import Path

class InstallerSafetyTests(unittest.TestCase):
    def test_install_and_resume_stop_before_credentials(self):
        script = Path(__file__).resolve().parents[1] / 'cascade.py'
        for args in ([], ['--resume', 'nonexistent-run']):
            result = subprocess.run([sys.executable, str(script), *args], capture_output=True, text=True, encoding='utf-8', env={**os.environ, 'PYTHONIOENCODING': 'utf-8'})
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('Установка отключена', result.stderr)
            self.assertNotIn('Пароли вводятся', result.stdout)

if __name__ == '__main__': unittest.main()
