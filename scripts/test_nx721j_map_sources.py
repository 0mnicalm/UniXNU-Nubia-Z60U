"""Compile the mount source observer extracted from the XNU patch."""
from pathlib import Path
import subprocess
import tempfile

patch = Path(__file__).with_name("nx721j-apfs-mount-test.patch").read_text()
source = "\n".join(line[1:] for line in patch.splitlines() if line.startswith("+"))
probe = source[source.index("static unsigned nx140_state;"):source.index("static char nx138_from")]
unit = r"""
#include <stdio.h>
#include <string.h>
#include <assert.h>
typedef struct { struct { const char *f_mntfromname; } mnt_vfsstat; } mount;
typedef mount *mount_t;
typedef mount_t vnode_t;
#define vnode_mount(v) (v)
#define strlcpy(d,s,n) snprintf(d,n,"%s",s)
""" + probe + r"""
int main(void) {
    mount root={{"/dev/md0"}}, cache={{"/dev/disk2s1"}};
    char out[240] = "stale";
    nx140_sources_report(out, sizeof(out));
    assert(!out[0]);
    nx140_capture(&root,&root,&cache);
    nx140_capture(NULL,NULL,NULL);
    nx140_sources_report(out, sizeof(out));
    assert(!strcmp(out,"MAP_SOURCES root=/dev/md0 parent=/dev/md0 cache=/dev/disk2s1"));
    nx140_state=0;
    nx140_capture(&root,NULL,&cache);
    nx140_sources_report(out, sizeof(out));
    assert(strstr(out,"parent=unavailable cache=/dev/disk2s1"));
    char longname[128];
    memset(longname,'x',127); longname[127]=0;
    root.mnt_vfsstat.f_mntfromname=longname;
    nx140_state=0;
    nx140_capture(&root,&root,&root);
    nx140_sources_report(out,sizeof(out));
    assert(strlen(out)==strlen("MAP_SOURCES root= parent= cache=")+3*47);
}
"""
with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp)/"test"
    subprocess.run(["clang-18","-x","c","-std=c11","-Wall","-Werror","-fsanitize=undefined","-o",exe,"-"],input=unit,text=True,check=True)
    subprocess.run([exe],check=True)
print("MAP_SOURCES observer PASS")
