"""Run the NX721J kernel probe's actual APFS argument builder with a host C compiler."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest

PATCH = Path(__file__).with_name("nx721j-apfs-mount-test.patch")


class LiveArgs(unittest.TestCase):
    def test_payload(self):
        source = "\n".join(line[1:] for line in PATCH.read_text().splitlines()
                           if line.startswith("+") and not line.startswith("+++"))
        start = source.index("struct nx721j_live_args {")
        end = source.index("int nx721j_usb_apfs_readonly_check(", start)
        unit = """
#include <stdint.h>
#include <string.h>
#define MNT_RDONLY 1
""" + source[start:end] + """
int main(void) {
    struct nx721j_live_args args;
    memset(&args, 0xa5, sizeof(args));
    nx721j_live_init(&args);
    const unsigned char expected[324] = {[0]=1, [8]=1, [316]=99, [320]=99};
    return memcmp(&args, expected, sizeof(expected)) != 0;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "args"
            subprocess.run([os.environ.get("CC", "cc"), "-std=c11", "-Wall", "-Werror",
                            "-x", "c", "-", "-o", str(exe)], input=unit, text=True, check=True)
            subprocess.run([str(exe)], check=True)

    def test_device_path_separate_from_payload(self):
        patch = PATCH.read_text()
        self.assertIn("devpath = CAST_USER_ADDR_T(probe->device_path);", patch)
        self.assertIn("do_copyin_devpath = false;", patch)
        self.assertIn("current_task() != kernel_task", patch)
        self.assertIn("nx721j_live_init(&live);", patch)
        call = patch.split('+\terror = mount_common("apfs",', 1)[1].split(");", 1)[0]
        self.assertIn("&nd.ni_cnd, CAST_USER_ADDR_T(&live),", call)
        self.assertIn("MNT_RDONLY | MNT_NODEV | MNT_NOSUID | MNT_NOEXEC | MNT_DONTBROWSE", call)
        self.assertNotIn("USER_ADDR_NULL", call)
        self.assertIn("VFS_MOUNT(mp, device_vnode, fsmountargs, ctx)", patch)


if __name__ == "__main__":
    unittest.main()
