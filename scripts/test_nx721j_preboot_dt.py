"""Run the actual read-only /chosen sampler against synthetic registry objects."""
import subprocess, tempfile
from pathlib import Path

source=(Path(__file__).resolve().parents[1]/"drivers/Nx721jUsbBlock/Nx721jUsbBlock.cpp").read_text()
assert '#include <IOKit/IODeviceTreeSupport.h>' in source
a=source.index("    const char *ids[]")
b=source.index("    const auto matches",a)
c=source.index("    const auto prebootSample")
d=source.index("    if (pairOption == 8) prebootSample",c)
unit=r"""
#include <cassert>
#include <cstdio>
#include <cstring>
#include <string>
int gIODTPlane;
struct Object {
    int refs=0;
    void release(){ assert(--refs==0); }
    virtual ~Object() = default;
};
struct OSData: Object {
    std::string value;
    unsigned getLength(){return value.size();}
    const void *getBytesNoCopy(){return value.data();}
};
#define OSDynamicCast(T,x) dynamic_cast<T*>(x)
struct IORegistryEntry: Object {
    static IORegistryEntry *fromPath(const char *,int);
    Object *obj=nullptr;
    Object *copyProperty(const char *p){
        assert(!strcmp(p,"apfs-preboot-uuid"));
        if(obj) ++obj->refs;
        return obj;
    }
} chosenEntry;
bool present;
IORegistryEntry *IORegistryEntry::fromPath(const char *p,int){
    assert(!strcmp(p,"/chosen"));
    if(!present)return nullptr;
    ++chosenEntry.refs;
    return &chosenEntry;
}
int main(){
    std::string log;
    auto note=[&](const char *text){log=text;return true;};
""" +source[a:b]+source[c:d]+r"""
    OSData data;
    Object wrong;
    auto check=[&](const char *role){
        assert(prebootSample(2));
        assert(log.find(std::string("match=")+role)!=std::string::npos);
        assert(!chosenEntry.refs && !data.refs && !wrong.refs);
    };
    check("no-chosen");
    present=true;check("absent");
    chosenEntry.obj=&wrong;check("not-data");
    chosenEntry.obj=&data;check("invalid");
    data.value=ids[0];check("OS");
    data.value="8846fe78-2910-4297-af97-d59bb6f8fc16";
    data.value.push_back(0);check("SystemOS");
    data.value.back()='0';check("invalid");
    data.value=ids[0];data.value[0]='1';check("other");
    data.value[8]='A';check("invalid");
    data.value=std::string(38,'a');check("invalid");
}
"""
with tempfile.TemporaryDirectory() as tmp:
    out=Path(tmp)/"check"
    subprocess.run(["clang++","-std=c++17","-Wall","-Werror","-fsanitize=undefined","-x","c++","-","-o",out],input=unit,text=True,check=True)
    subprocess.run([out],check=True)
print("PREBOOT_DT PASS")
