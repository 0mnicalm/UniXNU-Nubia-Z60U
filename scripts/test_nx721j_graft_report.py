"""Exercise the actual PID 1 observer and verify every syscall return is retained."""
from pathlib import Path
import subprocess, tempfile

p=Path(__file__).with_name('nx721j-apfs-mount-test.patch').read_text()
fragment=p[p.index('+static unsigned nx141_attempts'):p.index('@@ -953,')]
assert fragment.count('+\t\tif (observe_pid1) nx141_done(')==2
assert fragment.count('if (observe_pid1) nx141_done(')==4
assert not any(line.startswith('-') for line in fragment.splitlines())
code='\n'.join(line[1:] for line in fragment.split(' /*')[0].splitlines() if line.startswith('+'))
test=r"""
int main(void) {
    char buf[240];
    nx141_report(buf,sizeof(buf),1);
    assert(!strcmp(buf,"PID1_GRAFT stage=1 calls=0 finished=0 ok=0 last=-1"));
    nx141_attempts=1;
    nx141_done(1);
    nx141_report(buf,sizeof(buf),1);
    assert(!strcmp(buf,"PID1_GRAFT stage=1 calls=1 finished=1 ok=0 last=1"));
    nx141_attempts=2;
    nx141_done(0);
    nx141_report(buf,sizeof(buf),2);
    assert(!strcmp(buf,"PID1_GRAFT stage=2 calls=2 finished=2 ok=1 last=0"));
}
"""
with tempfile.TemporaryDirectory() as tmp:
    out=Path(tmp)/'test'
    subprocess.run(['clang-18','-x','c','-std=c11','-Wall','-Werror','-o',out,'-'],
        input='#include <stdio.h>\n#include <assert.h>\n#include <string.h>\n'+code+test,text=True,check=True)
    subprocess.run([out],check=True)
print("PID1_GRAFT counters PASS")
