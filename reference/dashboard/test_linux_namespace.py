"""Run only inside a disposable network namespace on Linux."""
import os,pathlib,subprocess,sys
from pause_runtime import run_switch,PauseLive
from pause_store import SwitchStore

def main():
    root=pathlib.Path(sys.argv[1]);clients=root/'clients';configs=root/'configs';state=root/'state'
    for path in (clients,configs,state):path.mkdir(mode=0o700)
    def run(*args,data=None):return subprocess.run(args,input=data,text=True,capture_output=True,check=True,timeout=10).stdout.strip()
    def keypair():
     private=run('/usr/bin/awg','genkey');public=run('/usr/bin/awg','pubkey',data=private+'\n');return private,public
    serverkey,_=keypair(); p1,k1=keypair(); p2,k2=keypair()
    server=configs/'awg0.conf'
    text=f'[Interface]\nPrivateKey = {serverkey}\nListenPort = 51820\n\n# VPNMANAGER:client1\n[Peer]\nPublicKey = {k1}\nAllowedIPs = 10.99.0.2/32\n\n# VPNMANAGER:client2\n[Peer]\nPublicKey = {k2}\nAllowedIPs = 10.99.0.3/32\n'
    server.write_text(text);os.chmod(server,0o600)
    for name,priv,address in [('client1',p1,'10.99.0.2'),('client2',p2,'10.99.0.3')]:
     f=clients/(name+'.conf');f.write_text(f'[Interface]\nPrivateKey = {priv}\nAddress = {address}/32\n');os.chmod(f,0o600)
    run('ip','link','add','awg0','type','amneziawg');run('/usr/bin/awg','setconf','awg0',str(server));run('ip','link','set','awg0','up')
    live=PauseLive(k1); assert live.address_for(k1)=='10.99.0.2/32' and live.address_for(k2)=='10.99.0.3/32'
    run_switch('pause',k1,clients,configs,state,server,live=live)
    assert live.address_for(k1) is None and live.address_for(k2)=='10.99.0.3/32'
    assert (clients/'client1.conf').exists();assert SwitchStore(state/'pause'/'state.sqlite3').get(k1)['address']=='10.99.0.2/32'
    # Recreate only the namespace interface to simulate a restart of the test tunnel.
    run('ip','link','del','awg0');run('ip','link','add','awg0','type','amneziawg');run('/usr/bin/awg','setconf','awg0',str(server));run('ip','link','set','awg0','up')
    assert live.address_for(k1) is None and live.address_for(k2)=='10.99.0.3/32'
    run_switch('resume',k1,clients,configs,state,server,live=live)
    assert live.address_for(k1)=='10.99.0.2/32' and live.address_for(k2)=='10.99.0.3/32'
    assert SwitchStore(state/'pause'/'state.sqlite3').get(k1) is None
    content=server.read_text();assert '# VPNMANAGER:client1\n[Peer]\nPublicKey = '+k1 in content;assert '# VPNMANAGER:client2\n[Peer]\nPublicKey = '+k2 in content
    print('ISOLATED_PAUSE_RESUME_OK')

if __name__ == '__main__':
    main()
