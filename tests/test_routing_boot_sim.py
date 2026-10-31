import os,shutil,subprocess,tempfile,unittest
from pathlib import Path
import cascade
from config import render_asset

BASH=Path(r'C:\Program Files\Git\bin\bash.exe') if os.name=='nt' else Path(shutil.which('bash') or '/nonexistent')

def unix_path(path):
 s=str(path.resolve()).replace('\\','/')
 return '/'+s[0].lower()+s[2:] if len(s)>2 and s[1]==':' else s

@unittest.skipUnless(BASH.exists(),'Bash required for isolated simulation')
class RoutingBootSimulation(unittest.TestCase):
 def setUp(self):self.tmp=tempfile.TemporaryDirectory(dir=Path.cwd());self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
 def run_case(self,contents,fail_add=False):
  zone=self.root/'ru.zone';zone.write_text(contents,encoding='ascii')
  text=render_asset(cascade.asset('awg-routing.sh'),'172.16.17.1/24','8.8.8.8')
  text=text.replace('AWG_DIR="/root/awg"','AWG_DIR="'+unix_path(self.root)+'"')
  functions=r'''\nmkdir(){ return 0; }
  flock(){ return 0; }
  sysctl(){ return 0; }
  ip(){ if [ "$1 $2 $3" = "-4 route get" ]; then echo '8.8.8.8 via 192.0.2.1 dev eth0'; else echo "ip $*" >> "$SIM_LOG"; fi; }
  curl(){ echo curl >> "$SIM_LOG"; return 1; }
  ipset(){ if [ "$1" = 'add' ] && [ "${SIM_FAIL_ADD:-0}" = 1 ]; then return 1; fi; if [ "$1" = 'swap' ]; then echo swap >> "$SIM_LOG"; fi; }
  iptables(){ echo "iptables $*" >> "$SIM_LOG"; for arg in "$@"; do [ "$arg" = '-C' ] && return 1; done; return 0; }
'''.replace('\\n','\n',1)
  text=text.replace('set -euo pipefail','set -euo pipefail\n'+functions,1)
  text+='\necho guard-release >> "$SIM_LOG"\n'
  log=self.root/'log';env={**os.environ,'SIM_LOG':unix_path(log),'SIM_FAIL_ADD':'1' if fail_add else '0'}
  result=subprocess.run([str(BASH),'-s'],input=text,text=True,encoding='utf8',capture_output=True,env=env,timeout=30)
  return result,log.read_text(encoding='utf8') if log.exists() else ''
 def test_valid_saved_list_starts_without_network_download(self):
  result,log=self.run_case(''.join('11.%d.%d.0/24\n'%(i//256,i%256) for i in range(1000)))
  self.assertEqual(result.returncode,0,result.stderr);self.assertNotIn('curl',log)
  self.assertIn('swap',log);self.assertIn('guard-release',log)
  self.assertIn('iptables -A FORWARD -i awg0 -o awg1',log)
 def test_bad_cache_and_unavailable_sources_stays_blocked(self):
  result,log=self.run_case('bad\n')
  self.assertNotEqual(result.returncode,0);self.assertIn('curl',log)
  self.assertNotIn('swap',log);self.assertNotIn('guard-release',log)
 def test_failed_set_load_keeps_guard(self):
  result,log=self.run_case(''.join('11.%d.%d.0/24\n'%(i//256,i%256) for i in range(1000)),True)
  self.assertNotEqual(result.returncode,0);self.assertNotIn('swap',log);self.assertNotIn('guard-release',log)
if __name__=='__main__':unittest.main()
