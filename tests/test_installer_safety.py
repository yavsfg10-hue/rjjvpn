import os
import subprocess
import sys
import unittest
from pathlib import Path

class InstallerSafetyTests(unittest.TestCase):
    def run_cli(self, args, data=''):
        return subprocess.run([sys.executable, str(Path(__file__).resolve().parents[1] / 'cascade.py'), *args], input=data, capture_output=True, text=True, encoding='utf-8', env={**os.environ, 'PYTHONIOENCODING':'utf-8'})
    def test_direct_and_resume_fail_before_credentials(self):
        for args in ([], ['--resume', 'nonexistent-run']):
            result=self.run_cli(args)
            self.assertNotEqual(result.returncode,0)
            self.assertNotIn('Пароли вводятся',result.stdout)
    def test_install_cancelled_before_credentials(self):
        result=self.run_cli(['--experimental-install'],'нет\n')
        self.assertEqual(result.returncode,0)
        self.assertIn('Установка отменена',result.stdout)
        self.assertNotIn('Пароли вводятся',result.stdout)

if __name__ == '__main__': unittest.main()
