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
#include <stdint.h>
static unsigned exited;
int nx153_exit_snapshot(unsigned *ns,unsigned *status,uint64_t *code){
    if(!exited)return 0;
    *ns=6; *status=0x10; *code=1; return 1;
}
static int rc6=-1;
typedef void *mount_t, *vnode_t, *vfs_context_t;
#define NULLVP NULL
static unsigned mock_call;
unsigned nx186_read(void){return mock_call;}
static char sample_tag;
static uint64_t mock_stats[3];
static char nx184_pid1(uint64_t *stats){memcpy(stats,mock_stats,sizeof(mock_stats));return sample_tag;}
static int source[2], puts_count, os_visible, hash_rc;
static int nx721j_read_system_version(mount_t m,vfs_context_t ctx,int role){
    assert(m==source && ctx==source && role==1);
    return hash_rc;
}
static mount_t nx137_os=source,nx137_system=source+1;
static unsigned nx141_attempts, nx112_gate=2, nx152_total=1, nx113_total=6;
static struct {unsigned ready, length; int rc; char suffix[49];} nx126_files[256];
static vnode_t rootvnode=&puts_count;
static const char *nx179_source(mount_t mp){assert(mp==&puts_count);return "/dev/md0";}
static int vnode_lookup(const char *p,int flags,vnode_t *vp,vfs_context_t ctx){
    assert(ctx==source && !flags);
    if(os_visible && !strcmp(p,"/System/Library/CoreServices"))return 2;
    if(os_visible && !strncmp(p,"/mnt",4)){*vp=nx137_os;return 0;}
    if(os_visible && !strcmp(p,"/System/Library/CoreServices/SystemVersion.plist"))return 2;
    if(strstr(p,"/System/Cryptexes/"))return 2;
    *vp=strstr(p,"/private/")?nx137_system:(void *)&puts_count;
    return 0;
}
static mount_t vnode_mount(vnode_t vp){return vp;}
static void vnode_put(vnode_t vp){assert(vp);++puts_count;}
int nx147_open_status(unsigned *opens, unsigned *grafts){
    *opens=6; *grafts=0;
    return rc6;
}
static const char *strnstr(const char *s,const char *needle,size_t n){
    const char *p=strstr(s,needle);
    return p && p-s+strlen(needle)<=n?p:NULL;
}
"""
view=Path(__file__).with_name("nx721j-apfs-mount-test.patch").read_text()
headers+="\n".join(x[1:] for x in view[view.index("+static unsigned nx152_before,"):view.index("+int nx147_open_status(")].splitlines() if x.startswith("+"))+"\n"
test=r"""
int main(void){
    char msg[240];
    nx144_report(msg,sizeof(msg),0);
    assert(!strcmp(msg,"LOOK3 live=-1 s=0 part=0/0 f6=-1 dir=0/-1 file=0/-1"));
    const char *target="/System/Library/Caches/com.apple.dyld/";
    nx149_capture(nx149_begin(target),target,target+23,14);
    nx150_at_error=1;
    rc6=2;
    nx144_finish(4,2);
    nx144_report(msg,sizeof(msg),0);
    assert(!strcmp(msg,"LOOK3 live=1 s=7 part=23/14 f6=2 dir=1/2 file=0/-1"));
    assert(strlen(msg)<64);
    char stripped[]="/System/Library/Caches/com.apple.dyld";
    nx149_capture(1,stripped,stripped+23,14);
    assert(nx149_part==((8U<<24)|(23U<<16)|14));
    nx149_capture(1,target,target+16,6);
    assert(nx149_part==((7U<<24)|(16U<<16)|6));
    nx149_capture(1,target,target+23,50);
    assert(nx149_part>>24==6);
    nx149_capture(1,target,stripped,14);
    assert(nx149_part>>24==5);
    nx149_capture(1,NULL,NULL,0);
    assert(nx149_part>>24==4);
    assert(!nx149_begin("/other") && nx149_part>>24==2);
    nx149_capture(0,target,target,1);
    assert(nx149_part>>24==3);
    nx150_at_error=-1;
    nx149_part=0;
    nx144_first[4]=nx144_sequence=nx144_result[4]=0;
    nx144_report(msg,sizeof(msg),1);
    assert(strstr(msg,"preboot=0/0/-1"));
    const char *paths[]={"/dev/null","/private/preboot","/private/preboot/Cryptexes/OS","cryptex1/current","/System/Library/Caches/com.apple.dyld/","dyld_shared_cache_arm64.01"};
    for(unsigned i=0;i<6;i++){
        unsigned k=nx144_class(paths[i],strlen(paths[i])+1);
        assert(k==i);
        nx144_finish(k,0);
    }
    rc6=0;
    nx144_report(msg,sizeof(msg),0);
    assert(!strcmp(msg,"LOOK3 live=-1 s=0 part=0/0 f6=0 dir=1/0 file=1/0"));
    nx144_finish(2,2);
    nx144_report(msg,sizeof(msg),2);
    assert(!strcmp(msg,"PID1_NAMEI stage=2 other=1/1/0 preboot=2/1/0 cryptex=3/2/2 cryptex1=4/1/0 dir=5/1/0 file=6/1/0"));
    assert(!nx144_class("preboot",3));
    assert(nx144_class("/private/preboot/Cryptexes/OS/dyld_shared_cache_arm64",100)==5);
    for(unsigned i=0;i<6;i++) nx144_first[i]=nx144_result[i]=~0U;
    nx144_report(msg,sizeof(msg),2);
    assert(strstr(msg,"file=4294967295/65535/65535"));
    nx151_sample(source,2);
    nx151_sample(source,2);
    nx144_report(msg,sizeof(msg),0);
    assert(puts_count==2);
    assert(!strcmp(nx151_msg,"VIEW std=0 pre=2 alias=-2 graft=0 gate=2 rc=2"));
    assert(!strcmp(msg,"O6/0/-1:-"));
    nx113_total=8; exited=1; nx152_total=2; nx141_attempts=1;
    nx126_files[7].ready=1; nx126_files[7].rc=2;
    strcpy(nx126_files[7].suffix,"/test");
    nx144_report(msg,sizeof(msg),0);
    assert(!strcmp(msg,"X8/8/2:6/1/10:test"));
    exited=0; nx113_total=93;
    nx126_files[7].rc=0;
    nx126_files[92].ready=1;
    strcpy(nx126_files[92].suffix,"/ok");
    nx144_report(msg,sizeof(msg),0);
    assert(!strcmp(msg,"O93/93/0:ok"));
    nx126_files[90].ready=1; nx126_files[90].rc=2;
    strcpy(nx126_files[90].suffix,"/missing");
    nx144_report(msg,sizeof(msg),0);
    assert(!strcmp(msg,"O93/93/0:ok"));
    nx160_checkpoint(msg,sizeof(msg));
    assert(!strcmp(msg,"R00/93/-2/-2"));
    nx113_total=132;
    nx126_files[131].ready=1;
    strcpy(nx126_files[131].suffix,"/usr/lib/system/libexample.dylib");
    nx144_report(msg,sizeof(msg),0);
    assert(!strcmp(msg,"O132/132/0:libexample.dylib"));
    assert(strchr(msg,':')-msg+2<=16);
    assert(!nx157_trigger());
    nx113_total=134; nx126_files[133].ready=1; nx126_files[133].rc=0;
    nx160_checkpoint(msg,sizeof(msg));
    assert(!strcmp(msg,"R00/134/0/-2"));
    nx126_files[134].ready=1; nx126_files[134].rc=-1;
    assert(!nx157_trigger());
    nx113_total=135;
    strcpy(nx126_files[134].suffix,"/usr/lib/test.dylib");
    nx160_checkpoint(msg,sizeof(msg));
    assert(!strcmp(msg,"R00/135/0/-1"));
    nx126_files[134].rc=2;
    exited=1;
    nx160_checkpoint(msg,sizeof(msg));
    assert(!strcmp(msg,"R10/135/0/2"));
    nx163_followup(msg,sizeof(msg));
    assert(!strcmp(msg,"T20L-2:-/U135") && nx165_stop());
    exited=0;
    assert(nx157_trigger()==1);
    exited=1; assert(nx157_trigger()==2); exited=0;
    nx126_files[134].rc=0;
    assert(nx157_trigger()==1);
    nx113_total=135;
    nx126_files[134].ready=1;
    strcpy(nx126_files[134].suffix,"/success.dylib");
    nx144_report(msg,sizeof(msg),0);
    assert(!strcmp(msg,"O135/135/0:success.dylib"));
    nx126_files[130].ready=1; nx126_files[130].rc=2;
    strcpy(nx126_files[130].suffix,"/missing.dylib");
    nx144_report(msg,sizeof(msg),0);
    assert(!strcmp(msg,"O135/131/2:missing.dylib"));
    assert(!nx162_stop());
    nx113_total=136; nx162_daemons=1;
    assert(nx162_stop());
    nx126_files[135].ready=1; nx126_files[135].rc=2;
    strcpy(nx126_files[135].suffix,"/System/Library/LaunchDaemons");
    nx160_checkpoint(msg,sizeof(msg));
    assert(!strcmp(msg,"R01/136/0/0"));
    assert(strlen(msg)<=16);
    assert(!nx165_stop());
    nx169_group[0]=nx169_classify("/System/Library/FeatureFlags/A");
    nx169_group[1]=nx169_classify("/Library/Preferences/FeatureFlags/B");
    nx169_group[2]=nx169_classify("/other/FeatureFlags/test.dylib");
    nx169_group[3]=nx169_classify("/usr/lib/mock.dylib");
    nx169_group[16]=nx169_classify("/usr/lib/mock.dylib");
    for(unsigned i=4;i<16;i++) nx169_group[i]=nx169_classify("/other");
    nx113_total=152;
    nx163_followup(msg,sizeof(msg));
    assert(!strcmp(msg,"T10=-2:-/U152"));
    nx126_files[151].ready=1; nx126_files[151].rc=-1;
    nx167_kind=nx167_match("/usr/lib/mock.dylib");
    nx163_followup(msg,sizeof(msg));
    assert(!strcmp(msg,"T10=-2:-/U152"));
    assert(!nx165_stop());
    nx126_files[151].rc=2;
    assert(!nx165_stop());
    strcpy(nx126_files[139].suffix,"/usr/etc/config");
    for(unsigned i=136;i<151;i++){nx126_files[i].ready=1;nx126_files[i].rc=2;}
    nx163_followup(msg,sizeof(msg));
    assert(!strcmp(msg,"T15=2:config/U152") && strlen(msg)==17);
    nx126_files[139].suffix[0]=0;
    nx163_followup(msg,sizeof(msg));
    assert(!strcmp(msg,"T15=2:<empty>/U152"));
    strcpy(nx126_files[139].suffix,"/usr/etc/config");
    nx126_files[140].rc=13;
    nx126_files[152].ready=1; nx126_files[152].rc=0; nx113_total=153;
    nx163_followup(msg,sizeof(msg));
    assert(!strcmp(msg,"T15Y2:config/U153"));
    for(unsigned i=136;i<=152;i++) nx126_files[i].ready=(i==151);
    nx113_total=152;
    nx126_files[151].rc=0;
    assert(!nx165_stop());
    nx163_followup(msg,sizeof(msg));
    assert(!strcmp(msg,"T10=-2:-/U152"));
    nx113_total=153;
    assert(nx165_stop());
    nx167_kind=nx167_match("/System/Library/FeatureFlags/Settings.plist");
    assert(nx167_match("/Library/Preferences/FeatureFlags/Settings.plist")=='P');
    assert(nx167_match("/System/AppleInternal/Library/FeatureFlags/Settings.plist")=='I');
    assert(nx167_match("/private/var/mobile/Library/Preferences/FeatureFlags/Settings.plist")=='M');
    nx163_followup(msg,sizeof(msg));
    assert(!strcmp(msg,"T10?-2:-/S153"));
    nx167_kind=nx167_match("/usr/lib/mock.dylib");
    nx113_total=300;
    nx163_followup(msg,sizeof(msg));
    assert(!strcmp(msg,"T10?-2:-/U300"));
    assert(!nx171_match("/other/SystemVersion.plist"));
    assert(nx171_match("/System/Library/CoreServices/SystemVersion.plist")=='S');
    assert(nx171_match("/mnt/System/Library/CoreServices/SystemVersion.plist")=='M');
    nx171_route='S';
    nx126_files[135].rc=-1;
    nx163_followup(msg,sizeof(msg));
    assert(!strcmp(msg,"QS-1:.....I0/?1"));
    nx126_files[135].rc=2;
    nx163_followup(msg,sizeof(msg));
    assert(!strcmp(msg,"QS2:.....I0/?1"));
    nx113_total=152;
    nx174_result[0]=1; nx174_result[1]=2; nx174_result[2]=-2; nx174_result[3]=-5; nx174_result[4]=1;
    const char *expected[]={".....","W....","O....","OW...","OS...","OSW..","OSN..","OSNW.","OSNE.","OSNEW","OSNEO"};
    for(unsigned step=0;step<10;step++){
        nx172_done=step;
        nx163_followup(msg,sizeof(msg));
        assert(!strncmp(msg,"QS2:",4) && !strncmp(msg+4,expected[step],5) && !strcmp(msg+9,"I0/=1"));
        assert(!nx165_stop());
    }
    nx172_done=3; nx175_usb(0); nx175_usb(1);
    nx172_done=7; nx175_usb(0); nx163_followup(msg,sizeof(msg));
    assert(!strcmp(msg,"QS2:OSNW.B0/=1"));
    nx175_usb(1); nx163_followup(msg,sizeof(msg));
    assert(!strcmp(msg,"QS2:OSNW.I1/=1"));
    nx175_usb(0); nx175_usb(2); nx163_followup(msg,sizeof(msg));
    assert(!strcmp(msg,"QS2:OSNW.F1/=1"));
    nx175_reads=nx175_fail=0;
    assert(!nx176_wait(0)); nx163_followup(msg,sizeof(msg));
    assert(!strcmp(msg,"YOSNW.I0:7I0"));
    nx175_usb(0);
    for(unsigned t=0;t<20;t++) assert(nx176_wait(t));
    assert(!nx176_wait(20)); nx163_followup(msg,sizeof(msg));
    assert(!strcmp(msg,"YOSNW.B0:7W20"));
    assert(nx176_wait(0)); nx175_usb(1); nx175_usb(0);
    assert(!nx176_wait(1)); nx172_done=9; nx163_followup(msg,sizeof(msg));
    assert(!strcmp(msg,"YOSNEWB1:7R1"));
    nx175_usb(1); nx172_done=10; nx163_followup(msg,sizeof(msg));
    assert(!strcmp(msg,"CS2/1/-9/-9/10")); nx176_armed=0; nx175_reads=0;
    nx171_route='M'; nx172_done=0;
    nx171_sample(source);
    nx163_followup(msg,sizeof(msg));
    assert(!strcmp(msg,"AGRRRR:md0/2"));
    nx179_ready=0; nx163_followup(msg,sizeof(msg));
    assert(!strcmp(msg,"CM2/0/0/-1/14"));
    nx171_route='S'; os_visible=1; nx171_sample(source); nx163_followup(msg,sizeof(msg));
    assert(!strcmp(msg,"AGRRNO:md0/2"));
    nx179_ready=0; nx163_followup(msg,sizeof(msg));
    assert(!strcmp(msg,"CS2/1/-2/0/14"));
    nx172_done=13; nx163_followup(msg,sizeof(msg));
    assert(!strcmp(msg,"CS2/1/-2/-9/13") && !nx165_stop());
    hash_rc=5; nx171_sample(source); nx179_ready=0; nx163_followup(msg,sizeof(msg));
    assert(!strcmp(msg,"CS2/1/-2/5/14")); os_visible=0;
    assert(nx165_stop()); nx172_done=0;
    nx126_files[135].rc=0; nx113_total=137; nx162_daemons=0;
    strcpy(nx126_files[135].suffix,"/System/Library/CoreServices/SystemVersion.plist");
    nx126_files[136].ready=1; nx126_files[136].rc=2;
    strcpy(nx126_files[136].suffix,"/tmp/other.plist");
    nx163_followup(msg,sizeof(msg));
    assert(!strcmp(msg,"J0898802:SystemVersion.plist/other.plist") && !nx165_stop());
    nx182_early(msg,sizeof(msg)); assert(!strcmp(msg,"B0S137"));
    nx126_files[135].rc=-1; nx182_early(msg,sizeof(msg)); assert(!strcmp(msg,"B0W137"));
    nx126_files[135].rc=2; nx182_early(msg,sizeof(msg)); assert(!strcmp(msg,"B0E137"));
    nx126_files[135].rc=0;
    nx126_files[136].rc=0; nx162_daemons=1;
    nx163_followup(msg,sizeof(msg));
    assert(!strcmp(msg,"J1898900:other.plist/other.plist") && nx165_stop());
    exited=1; nx113_total=138;
    nx163_followup(msg,sizeof(msg));
    assert(!strcmp(msg,"J38a89fe:other.plist/-") && nx165_stop());
    nx182_early(msg,sizeof(msg)); assert(!strcmp(msg,"B3S138"));
    exited=0; nx113_total=300; nx162_daemons=0; sample_tag='R';
    nx163_followup(msg,sizeof(msg));
    assert(!strcmp(msg,"N0--R00+") && nx165_stop());
    sample_tag='R'; nx113_total=152;
    nx185_sample(0); mock_stats[0]=7; mock_stats[1]=1;
    nx185_sample(1); sample_tag='W'; mock_stats[2]=1; nx126_files[136].rc=2; nx126_files[151].rc=2;
    strcpy(nx126_files[151].suffix,"/FeatureFlags/Settings.plist");
    nx163_followup(msg,sizeof(msg));
    assert(!strcmp(msg,"N0RRWbc=") && strlen(msg)==8);
    mock_call=0x15302f;
    nx163_followup(msg,sizeof(msg));
    assert(!strcmp(msg,"Q015302f"));
    mock_call=0;
    nx113_total=300; nx126_files[151].rc=0;
    nx126_files[136].ready=0; nx162_daemons=1; nx171_route=0;
    nx126_files[135].rc=0;
    nx160_checkpoint(msg,sizeof(msg));
    assert(!strcmp(msg,"R01/300/0/0"));
    nx126_files[255].ready=1; nx126_files[255].rc=-1;
    nx144_report(msg,sizeof(msg),0);
    assert(!strcmp(msg,"O300/131/2:missing.dylib"));
    nx126_files[255].rc=13;
    strcpy(nx126_files[255].suffix,"/prefix/abcdefghijklmnopqrstuvwxyz");
    nx144_report(msg,sizeof(msg),0);
    assert(!strcmp(msg,"O300/256/13:abcdefghijklmnopqrstuvwxyz"));
}
"""
with tempfile.TemporaryDirectory() as tmp:
    exe=Path(tmp)/"test"
    subprocess.run(["clang-18","-x","c","-std=c11","-Wall","-Werror","-fsanitize=undefined","-o",exe,"-"],input=headers+unit+test,text=True,check=True)
    subprocess.run([exe],check=True)
print("PID1_NAMEI PASS")
