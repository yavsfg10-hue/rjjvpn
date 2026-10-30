import importlib.util
import io
import pathlib
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

with patch.dict(sys.modules, {'fcntl': types.ModuleType('fcntl')}):
    spec = importlib.util.spec_from_file_location('ru_refresh', pathlib.Path(__file__).resolve().parents[1]/'assets'/'ru-refresh.py')
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)

class ZoneRefreshTest(unittest.TestCase):
    def test_invalid_download_does_not_touch_ipset(self):
        with patch.object(module.urllib.request,'urlopen',return_value=io.BytesIO(b'bad data')), patch.object(module,'run') as run:
            with self.assertRaises(ValueError): module.refresh()
            run.assert_not_called()
    def test_failed_population_never_swaps_live_set(self):
        data=''.join('8.8.%d.%d/32\n' % divmod(i,256) for i in range(1000)).encode()
        commands=[]
        def fake_run(*cmd, **kwargs):
            commands.append(cmd)
            if cmd[:2]==('ipset','restore'): raise subprocess.CalledProcessError(1,cmd)
        with patch.object(module.urllib.request,'urlopen',return_value=io.BytesIO(data)), patch.object(module,'run',side_effect=fake_run), patch.object(module.subprocess,'run'):
            with self.assertRaises(subprocess.CalledProcessError): module.refresh()
        self.assertFalse(any(c[:2]==('ipset','swap') for c in commands))
        self.assertFalse(any('flush' in c for c in commands))

if __name__=='__main__': unittest.main()
