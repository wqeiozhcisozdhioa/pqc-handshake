"""Offline replay of the three policy-relevant files; requires Git, not a VM."""
import hashlib,shutil,subprocess,tempfile
from pathlib import Path
base=Path(__file__).resolve().parent
files=('src/libcharon/sa/ike_sa.c','src/libcharon/sa/ikev2/tasks/ike_init.c','conf/options/charon.opt')
def main():
    with tempfile.TemporaryDirectory() as tmp:
        for role in ('initiator','responder'):
            d=Path(tmp)/role;shutil.copytree(base/'upstream',d)
            patches=[role+'/strongswan-modified.patch','oversized-primary-policy.patch','oversized-primary-policy-fragment-path.patch']
            for name in patches:
                cmd=['git','apply',*['--include='+f for f in files]]
                path=str(base/'patches'/name)
                subprocess.run([*cmd,'--check',path],cwd=d,check=True)
                subprocess.run([*cmd,path],cwd=d,check=True)
            for f in files:
                if (d/f).read_bytes()!=(base/role/f).read_bytes():raise ValueError((role,f))
            print(role,hashlib.sha256((d/files[0]).read_bytes()).hexdigest())
if __name__=='__main__':main()
