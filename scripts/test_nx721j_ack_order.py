from pathlib import Path
import tempfile, subprocess
s=(Path(__file__).resolve().parents[1]/"drivers/Nx721jUsbBlock/Nx721jUsbBlock.cpp").read_text()
fragment=s[s.index("                // Preserve ACK_PATH"):s.index("                nx141_report(summary, sizeof(summary), 0);")]
test=r"""
#include <cassert>
#include <cstdio>
#include <cstring>
static constexpr int mountLogCapacity=240;
static int samples, checks, delay, sent, failAt;
static bool pending;
static const char *sampleText;
static int target, reason;
static int nx157_trigger(){return delay>=target ? reason : 0;}
static char logs[12][240];
static bool note(const char *line) {
    strcpy(logs[sent++],line);
    return sent!=failAt;
}
static bool nx123_compact(char *out, int size, unsigned index) {
    assert(index==1);
    if (++checks==1 && pending) return false;
    snprintf(out,size,"c2=198/1/-1/12");
    return true;
}
static void nx144_report(char *out,int size,unsigned stage) {
    assert(!stage && delay<=(samples ? 12 : 8));
    ++samples; snprintf(out,size,"%s", sampleText ? sampleText : (samples==1?"STEP 1":"STEP 2"));
}
static int nx162_stop(){return reason==2;}
static void nx160_checkpoint(char *out,int size){
    assert(samples==2 && sent==2);
    snprintf(out,size,"R00/134/0/-2");
}
static int nx187_report(char *out,int size){
    if(target!=98 && !(target==97 && delay>=19))return 0;
    snprintf(out,size,"T20200ffiphoneos");return 2;
}
static const char *firstPath="/test/12345678c/swift/iphoneos";
static const char *nx187_path(unsigned i){return i?"/second":firstPath;}
static void nx185_sample(unsigned i){assert(sent==4 && i<2);}
static void nx182_early(char *out,int size){assert(sent==3);snprintf(out,size,"B0S137");}
static int nx165_stop(){assert(sent==3 || sent==4);return reason==2 || (target!=99 && delay>=16);}
static void nx163_followup(char *out,int size){
    if(target==97 || target==96){snprintf(out,size,"Q0147001");return;}
    assert(sent==4);
    snprintf(out,size,target==99?"J4988802:SystemVersion.plist/Settings.plist":"F00152/0:example");
}
static void IOSleep(int ms){assert(samples<=2 && ms==1);delay+=ms;}
static void run(){
    char message[240]="ACK_PATH original",summary[240];
""" + fragment + r"""
}
int main(){
    for(int i=0;i<2;i++){
        samples=checks=delay=sent=0; pending=i; target=i?20:3; reason=1; run();
        assert(sent==7+i && delay==16);
        assert(!strcmp(logs[0],i?"W0/8 STEP 1":"W1/3 STEP 1"));
        assert(!strcmp(logs[1],i?"L04STEP 2":"L10STEP 2"));
        assert(!strcmp(logs[2],"R00/134/0/-2"));
        assert(!strcmp(logs[3],"B0S137"));
        assert(!strcmp(logs[4],"F00152/0:example"));
        if(i)assert(!strcmp(logs[5],"c2=pending"));
        assert(!strcmp(logs[i+5],"c2=198/1/-1/12"));
        assert(!strcmp(logs[i+6],"ACK_PATH original"));
    }
    samples=checks=delay=sent=0; pending=false; target=99; reason=1; run();
    assert(delay==30 && sent==8 && !strcmp(logs[4],"J4988802") && !strcmp(logs[5],"SystemVersion.plist/Settings.plist"));
    samples=checks=delay=sent=0; target=98; run();
    assert(!strcmp(logs[4],"12345678") && !strcmp(logs[5],"T20200ffiphoneos") && !strcmp(logs[6],"stat0=/test/12345678c/swift/iphoneos") && !strcmp(logs[7],"stat1=/second"));
    samples=checks=delay=sent=0; target=97; run();
    assert(delay==19 && !strcmp(logs[4],"12345678") && !strcmp(logs[5],"T20200ffiphoneos") && !strcmp(logs[8],"Q0147001"));
    samples=checks=delay=sent=0; target=97; failAt=5; run();
    assert(sent==5 && !strcmp(logs[4],"12345678")); failAt=0;
    samples=checks=delay=sent=0; firstPath="/c/swift/iphoneos";run();assert(!strcmp(logs[4],"/"));
    samples=checks=delay=sent=0; firstPath="/test/12345678b/swift/iphoneos";run();assert(!strcmp(logs[4],"new-tail"));
    samples=checks=delay=sent=0; firstPath="iphoneos";run();assert(!strcmp(logs[4],"new-tail"));
    samples=checks=delay=sent=0; target=96; run();
    assert(delay==24 && !strcmp(logs[4],"Q0147001") && !strcmp(logs[5],"late=Q0147001"));
    for(int why=1;why<=2;++why){
        samples=checks=delay=sent=0; pending=false; target=10; reason=why; run();
        assert(delay==(why==1?16:10) && sent==7);
        assert(!strcmp(logs[0],"W0/8 STEP 1"));
        assert(!strcmp(logs[1],why==1?"L12STEP 2":"L22STEP 2"));
    }
    samples=checks=delay=sent=0; target=0; reason=1;
    sampleText="O107/107/0:libremovefile.dylib"; run();
    assert(strlen(logs[0])==16 && strlen(logs[1])==16 && !strncmp(logs[1],"L10O107/107/0:",14));
    samples=checks=delay=sent=0;
    sampleText="X135/135/2:6/1/10:exit"; run();
    assert(!strcmp(logs[1]+3,sampleText));
    sampleText=nullptr;
    sent=samples=delay=0;failAt=1;target=0;reason=2;run();
    assert(sent==1 && samples==1 && !delay);
    assert(!strcmp(logs[0],"W2/0 STEP 1"));
}
"""
with tempfile.TemporaryDirectory() as d:
    exe=d+"/test"
    subprocess.run(["clang++-18","-x","c++","-std=c++17","-Wall","-Werror","-o",exe,"-"],input=test,text=True,check=True)
    subprocess.run([exe],check=True)
print("ACK order PASS")
