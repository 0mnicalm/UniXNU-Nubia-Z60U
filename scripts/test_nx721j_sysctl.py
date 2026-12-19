from pathlib import Path
import subprocess, tempfile
delta = Path(__file__).with_name("nx721j-apfs-mount-test.patch").read_text().split("+++ b/bsd/kern/kern_sysctl.c")[1].split("--- a/",1)[0]
assert not any(x.startswith("-") for x in delta.splitlines())
for i in range(5):
    assert delta.count(f"nx143_record(req, {i}, error);")==1
unit = "\n".join(x[1:] for x in delta.splitlines() if x.startswith("+") and "nx143_record(req," not in x)
test = r"""
int main(void){
    char out[240];
    int pid=2;
    struct sysctl_req req={&pid};
    nx143_record(&req,0,1);
    pid=1;
    nx143_record(&req,5,1);
    nx143_report(out,sizeof(out),1);
    assert(!strcmp(out,"PID1_SYSCTL stage=1 args=0/-1 boot=0/-1 preboot=0/-1 group=0/-1 objects=0/-1"));
    nx143_record(&req,0,0);
    nx143_record(&req,2,2);
    nx143_record(&req,2,0);
    for(int i=0;i<66000;i++) nx143_record(&req,4,2);
    nx143_report(out,sizeof(out),2);
    assert(!strcmp(out,"PID1_SYSCTL stage=2 args=1/0 boot=0/-1 preboot=2/0 group=0/-1 objects=65535/2"));
}
"""
with tempfile.TemporaryDirectory() as tmp:
    exe=Path(tmp)/"test"
    headers="#include <stdio.h>\n#include <string.h>\n#include <assert.h>\nstruct sysctl_req {int *p;};\n#define proc_getpid(x) (*(x))\n"
    subprocess.run(["clang-18","-x","c","-std=c11","-Wall","-Werror","-fsanitize=undefined","-o",exe,"-"],input=headers+unit+test,text=True,check=True)
    subprocess.run([exe],check=True)
print("PID1_SYSCTL PASS")
