from pathlib import Path
import subprocess, tempfile
delta=Path(__file__).with_name("nx721j-apfs-mount-test.patch").read_text().split("+++ b/bsd/vfs/vfs_lookup.c")[1].split("--- a/",1)[0]
assert not any(x.startswith("-") for x in delta.splitlines())
assert delta.count("nx144_finish(nx144_slot,")==2
unit="\n".join(x[1:] for x in delta.split("@@ -165,")[0].splitlines() if x.startswith("+"))
headers=r"""
#include <assert.h>
#include <string.h>
#include <stdio.h>
static const char *strnstr(const char *s,const char *needle,size_t n){
    const char *p=strstr(s,needle);
    return p && p-s+strlen(needle)<=n?p:NULL;
}
"""
test=r"""
int main(void){
    char msg[240];
    nx144_report(msg,sizeof(msg),1);
    assert(strstr(msg,"preboot=0/0/-1"));
    const char *paths[]={"/dev/null","/private/preboot","/private/preboot/Cryptexes/OS","cryptex1/current","/System/Library/Caches/com.apple.dyld/","dyld_shared_cache_arm64.01"};
    for(unsigned i=0;i<6;i++){
        unsigned k=nx144_class(paths[i],strlen(paths[i])+1);
        assert(k==i);
        nx144_finish(k,0);
    }
    nx144_finish(2,2);
    nx144_report(msg,sizeof(msg),2);
    assert(!strcmp(msg,"PID1_NAMEI stage=2 other=1/1/0 preboot=2/1/0 cryptex=3/2/2 cryptex1=4/1/0 dir=5/1/0 file=6/1/0"));
    assert(!nx144_class("preboot",3));
    assert(nx144_class("/private/preboot/Cryptexes/OS/dyld_shared_cache_arm64",100)==5);
    for(unsigned i=0;i<6;i++) nx144_first[i]=nx144_result[i]=~0U;
    nx144_report(msg,sizeof(msg),2);
    assert(strstr(msg,"file=4294967295/65535/65535"));
}
"""
with tempfile.TemporaryDirectory() as tmp:
    exe=Path(tmp)/"test"
    subprocess.run(["clang-18","-x","c","-std=c11","-Wall","-Werror","-fsanitize=undefined","-o",exe,"-"],input=headers+unit+test,text=True,check=True)
    subprocess.run([exe],check=True)
print("PID1_NAMEI PASS")
