"""Fresh independent read-only release check for the failed Table4 v1/v2 owners."""
import datetime
import hashlib
import json
import os
from pathlib import Path
import subprocess

OLD_WORKS = ('/dev/shm/clean-table4-tls-window-20261014-v1',
             '/dev/shm/clean-table4-tls-window-20261014-v2')


def query(args):
    p = subprocess.run(args,capture_output=True,text=True,timeout=20)
    return dict(argv=args,returncode=p.returncode,stdout=p.stdout,stderr=p.stderr)


def observe(expected, artifacts):
    raw = {}
    checks = {}
    for ns, iface in [('tlsc','veth-c'),('tlss','veth-s')]:
        commands = {'addresses':['ip','-j','addr','show'],
                    'links':['ip','-j','-d','link','show'],
                    'routes':['ip','-j','route','show','table','all'],
                    'qdisc':['tc','-j','qdisc','show'],
                    'offloads':['ethtool','-k',iface],
                    'listeners':['ss','-ltnp'],
                    'pids':['ip','netns','pids',ns]}
        raw[ns] = {k:query(['ip','netns','exec',ns]+v) for k,v in commands.items()}
        # ip netns pids itself can appear in the returned list. It has exited
        # when query returns; inspect only listed processes still present.
        remaining = []
        for word in raw[ns]['pids']['stdout'].split():
            if not word.isdigit():
                remaining.append(dict(unparsed=word)); continue
            path = Path('/proc')/word
            try:
                command = (path/'cmdline').read_bytes().decode().rstrip('\0').split('\0')
                stat = (path/'stat').read_text().rsplit(')',1)[1].split()
                remaining.append(dict(pid=int(word),starttime=stat[19],cmdline=command))
            except FileNotFoundError:
                continue
        raw[ns]['remaining_processes'] = remaining
        checks[ns] = {k:(raw[ns][k]['returncode']==0 and raw[ns][k]['stdout']==expected[ns][k])
                      for k in ('addresses','links','routes','qdisc','offloads')}
        checks[ns]['no_listener'] = (raw[ns]['listeners']['returncode']==0 and
                                    len(raw[ns]['listeners']['stdout'].strip().splitlines())==1)
        checks[ns]['no_namespace_workload'] = raw[ns]['pids']['returncode']==0 and not remaining
    actual_artifacts = {name:hashlib.sha256(Path(name).read_bytes()).hexdigest() for name in artifacts}
    artifact_check = actual_artifacts == artifacts
    owned = []
    for entry in Path('/proc').iterdir():
        if not entry.name.isdigit() or int(entry.name)==os.getpid(): continue
        try:
            command=(entry/'cmdline').read_bytes().decode().rstrip('\0').split('\0')
            if any(work in arg for work in OLD_WORKS for arg in command):
                stat=(entry/'stat').read_text().rsplit(')',1)[1].split()
                owned.append(dict(pid=int(entry.name),starttime=stat[19],cmdline=command))
        except (FileNotFoundError,ProcessLookupError,PermissionError,UnicodeDecodeError):
            continue
    accepted = artifact_check and not owned and all(all(v.values()) for v in checks.values())
    return dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                scope='Independent fresh single-VM bilateral-TLS-namespace restoration before isolated v3 deployment',
                source_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest() if Path(__file__).is_file() else None,
                checks=checks,artifact_check=artifact_check,actual_artifacts=actual_artifacts,
                old_owner_processes=owned,raw=raw,restoration_released=accepted,
                cleanup_performed=False,measurement_accepted=False)
