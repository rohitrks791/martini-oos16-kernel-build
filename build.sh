#!/usr/bin/env bash
set -euo pipefail

repo_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
work=$(mktemp -d)
tree="$work/tree"
source_dir="$tree/kernel/msm-5.4"
output_dir="$work/out"
toolchain="$work/toolchain"
mkdir -p "$source_dir" "$output_dir" "$toolchain"

extract_revision() {
    local repo=$1 revision=$2 destination=$3
    curl --fail --silent --show-error --location --retry 3 \
        "https://codeload.github.com/$repo/tar.gz/$revision" \
        | tar -xz --strip-components=1 -C "$destination"
}

extract_revision Chippa-a/android_kernel_oneplus_sm8350 \
    98c60a7afaccfffefb374ef893b26f798cba5ac4 "$source_dir"

mkdir -p "$work/modules"
extract_revision Chippa-a/android_kernel_modules_and_devicetree_oneplus_sm8350 \
    e3cc26dc419f68b00fba30a04bb67864d8baecae "$work/modules"
mv "$work/modules/vendor" "$work/modules/device" "$tree/"
cp -a "$work/modules/kernel/msm-5.4/techpack/." "$source_dir/techpack/"

mkdir -p "$work/ksu-next"
extract_revision KernelSU-Next/KernelSU-Next \
    e5f5ec998de88b9fc43c62cff8f7ae12d3f4800a "$work/ksu-next"
mv "$work/ksu-next/kernel" "$source_dir/drivers/kernelsu"
mv "$work/ksu-next/uapi" "$source_dir/drivers/uapi"
printf '\nsource "drivers/kernelsu/Kconfig"\n' >> "$source_dir/drivers/Kconfig"
printf '\nobj-$(CONFIG_KSU) += kernelsu/\n' >> "$source_dir/drivers/Makefile"

python3 - "$source_dir/drivers/kernelsu/Kbuild" "$source_dir/kernel/reboot.c" "$source_dir" <<'PY'
from pathlib import Path
import sys

kbuild = Path(sys.argv[1])
text = kbuild.read_text()
start = text.index('ifneq ($(shell grep -q "atomic_t filter_count;"')
end = text.index('# security/selinux backports', start)
kbuild.write_text(text[:start] + '# Keep the stock 5.4 seccomp layout and put_seccomp_filter API.\n\n' + text[end:])

# This legacy syscall-table mode links the supercall handler but does not
# register the reboot kprobe. Connect the handler to the built-in syscall.
reboot = Path(sys.argv[2])
text = reboot.read_text()
anchor = "SYSCALL_DEFINE4(reboot, int, magic1, int, magic2, unsigned int, cmd,"
assert text.count(anchor) == 1
declaration = """#ifdef CONFIG_KSU
extern int ksu_handle_sys_reboot(int magic1, int magic2, unsigned int cmd,
                                void __user **arg);
#endif

"""
text = text.replace(anchor, declaration + anchor)
anchor = "\t/* We only trust the superuser with rebooting the system. */"
assert text.count(anchor) == 1
hook = """#ifdef CONFIG_KSU
	ksu_handle_sys_reboot(magic1, magic2, cmd, &arg);
#endif

"""
reboot.write_text(text.replace(anchor, hook + anchor))

source = Path(sys.argv[3])

def add_before(path, anchor, code):
    file = source / path
    text = file.read_text()
    assert text.count(anchor) == 1, (path, anchor)
    file.write_text(text.replace(anchor, code + anchor))

exec_file = source / "fs/exec.c"
text = exec_file.read_text()
anchor = "static int do_execveat_common("
assert text.count(anchor) == 1
text = text.replace(anchor, """#ifdef CONFIG_KSU
extern int ksu_handle_execveat_sucompat(int *fd, struct filename **filename,
                                        void *argv, void *envp, int *flags);
extern int ksu_handle_execveat_ksud(int *fd, struct filename **filename,
                                    struct user_arg_ptr *argv,
                                    struct user_arg_ptr *envp, int *flags);
#endif

""" + anchor)
anchor = "\treturn __do_execve_file(fd, filename, argv, envp, flags, NULL);"
assert text.count(anchor) == 1
hook = """#ifdef CONFIG_KSU
	if (!IS_ERR_OR_NULL(filename)) {
		ksu_handle_execveat_ksud(&fd, &filename, &argv, &envp, &flags);
		ksu_handle_execveat_sucompat(&fd, &filename, NULL, NULL, &flags);
	}
#endif
"""
text = text.replace(anchor, hook + anchor)
exec_file.write_text(text)

add_before("fs/read_write.c", "SYSCALL_DEFINE3(read, unsigned int, fd,",
           "#ifdef CONFIG_KSU\nextern void ksu_handle_sys_read(unsigned int fd);\n#endif\n\n")
add_before("fs/read_write.c", "\treturn ksys_read(fd, buf, count);",
           "#ifdef CONFIG_KSU\n\tksu_handle_sys_read(fd);\n#endif\n")

add_before("fs/stat.c", "\nSYSCALL_DEFINE2(newfstat, unsigned int, fd,",
           "\n#ifdef CONFIG_KSU\nextern void ksu_handle_newfstat_ret(unsigned int *fd, struct stat __user **statbuf);\n#endif\n\n")
stat = source / "fs/stat.c"
text = stat.read_text()
anchor = "\t\terror = cp_new_stat(&stat, statbuf);"
pos = text.index(anchor, text.index("SYSCALL_DEFINE2(newfstat,")) + len(anchor)
text = text[:pos] + """

#ifdef CONFIG_KSU
	if (!error)
		ksu_handle_newfstat_ret(&fd, &statbuf);
#endif
""" + text[pos:]
stat.write_text(text)

add_before("fs/open.c", "long do_faccessat(int dfd,",
           "#ifdef CONFIG_KSU\nextern int ksu_handle_faccessat(int *dfd, const char __user **filename, int *mode, int *flags);\n#endif\n\n")
for call, args in [("do_faccessat(dfd, filename, mode)", "&dfd"), ("do_faccessat(AT_FDCWD, filename, mode)", "NULL")]:
    add_before("fs/open.c", "\treturn " + call + ";",
               f"#ifdef CONFIG_KSU\n\tksu_handle_faccessat({args}, &filename, &mode, NULL);\n#endif\n")

add_before("fs/stat.c", "#if !defined(__ARCH_WANT_STAT64) || defined(__ARCH_WANT_SYS_NEWFSTATAT)\nSYSCALL_DEFINE4(newfstatat,",
           "#ifdef CONFIG_KSU\nextern int ksu_handle_stat(int *dfd, const char __user **filename, int *flags);\n#endif\n\n")
stat = source / "fs/stat.c"
text = stat.read_text()
anchor = "\terror = vfs_fstatat(dfd, filename, &stat, flag);"
assert text.count(anchor) >= 1
hook = "#ifdef CONFIG_KSU\n\tksu_handle_stat(NULL, &filename, &flag);\n#endif\n"
stat.write_text(text.replace(anchor, hook + anchor))

# Keep the signed Manager's allowlist and root-profile failure checks in force.
sucompat = source / "drivers/kernelsu/feature/sucompat.c"
text = sucompat.read_text()
old = """	memcpy((void *)filename->name, ksud_path, sizeof(ksud_path));

	escape_with_root_profile();
	ksu_sulog_emit_pending(pending_root, 0, GFP_KERNEL);"""
new = """	int ret = escape_with_root_profile();
	if (!ret) {
		if (READ_ONCE(ksu_ksud_present))
			memcpy((void *)filename->name, ksud_path, sizeof(ksud_path));
		else
			strcpy((void *)filename->name, "/system/bin/sh");
	}
	ksu_sulog_emit_pending(pending_root, ret, GFP_KERNEL);"""
assert text.count(old) == 1
sucompat.write_text(text.replace(old, new))



PY

clang_archive="$work/clang-r383902b1.tar.gz"
curl --fail --silent --show-error --location --retry 3 -o "$clang_archive" \
    'https://android.googlesource.com/platform/prebuilts/clang/host/linux-x86/+archive/refs/tags/android-11.0.0_r48/clang-r383902b1.tar.gz'
tar -xzf "$clang_archive" -C "$toolchain" bin lib64
(cd "$toolchain" && sha256sum -c "$repo_dir/toolchain.sha256")
export PATH="$toolchain/bin:$PATH"
clang --version

cp "$repo_dir/kernel.config" "$output_dir/.config"
"$source_dir/scripts/config" --file "$output_dir/.config" --enable KSU \
    --enable KSU_MANUAL_HOOK --disable KSU_KPROBES_HOOK --disable KSU_SYSCALL_TABLE_HOOK
args=(-C "$source_dir" O="$output_dir" ARCH=arm64 LLVM=1 LLVM_IAS=1 \
    CROSS_COMPILE=aarch64-linux-gnu- LOCALVERSION=-g98c60a7afacc-ksunext-test-v5 \
    KSU_VERSION_OVERRIDE=33327 KSU_VERSION_TAG_OVERRIDE=legacy-e5f5ec9)
make "${args[@]}" olddefconfig
grep -x 'CONFIG_KSU=y' "$output_dir/.config"
grep -x 'CONFIG_KSU_MANUAL_HOOK=y' "$output_dir/.config"
make -j4 "${args[@]}" scripts
mkdir -p "$output_dir/security/selinux"
"$output_dir/scripts/selinux/genheaders/genheaders" \
    "$output_dir/security/selinux/flask.h" "$output_dir/security/selinux/av_permissions.h"
# Apply KernelSU Next compatibility changes before parallel compilation of fs/.
make -j4 "${args[@]}" drivers/kernelsu/
make -j4 "${args[@]}" Image
mkdir -p "$repo_dir/artifacts"
cp "$output_dir/arch/arm64/boot/Image" "$output_dir/Module.symvers" "$output_dir/System.map" \
    "$repo_dir/artifacts/"
cp "$output_dir/.config" "$repo_dir/artifacts/resolved.config"
(cd "$repo_dir/artifacts" && sha256sum Image Module.symvers System.map resolved.config > SHA256SUMS)
