#!/usr/bin/env python3
"""LineageOS 24 oscar kernel + BakaSU (+ optional SUSFS), packed as AnyKernel3."""
import json, os, re, shutil, subprocess as sp
from pathlib import Path

ROOT = Path.cwd()
AOSP = ROOT / "android"
BRANCH = "lineage-24.0"
DEVICE = "device/realme/oscar"
# Locked versions: BakaSU and SUSFS are taken as they were at this moment.
AS_OF = "2026-12-16T22:57:00Z"
ANYKERNEL_REF = "41f04bdb4ee30a44e429c2c1131d5e8bb32b15f1"


def run(*cmd, cwd=None):
    print("+", " ".join(map(str, cmd)), flush=True)
    sp.run([str(c) for c in cmd], cwd=cwd, check=True)


def clone(url, dest, *extra):
    if not dest.exists():
        run("git", "clone", "--depth=1", *extra, url, dest)


def pin(repo, ref):
    ref = ref or sp.check_output(
        ["git", "rev-list", "-1", f"--before={AS_OF}", "HEAD"], cwd=repo, text=True).strip()
    run("git", "checkout", "-q", ref, cwd=repo)


def fetch(repo, path):
    dest = AOSP / path
    if dest.exists():
        return
    clone(f"https://github.com/LineageOS/{repo}", dest, "-b", BRANCH)
    deps = dest / "lineage.dependencies"
    if deps.exists():
        for d in json.loads(deps.read_text()):
            if d["target_path"].startswith(("device/", "kernel/")):
                fetch(d["repository"], d["target_path"])


def read_board(path, v):
    text = path.read_text().replace("\\\n", " ")
    for line in text.splitlines():
        line = line.split("#")[0].strip()
        expand = lambda s: re.sub(r"\$\((\w+)\)", lambda m: v.get(m[1], m[0]), s)
        inc = re.match(r"-?include\s+(\S+)", line)
        if inc:
            f = AOSP / expand(inc[1])
            if expand(inc[1]).startswith("device/") and f.is_file():
                read_board(f, v)
            continue
        m = re.match(r"(\w+)\s*(\+=|:=|\?=|=)\s*(.*)", line)
        if not m:
            continue
        key, op, val = m[1], m[2], expand(m[3])
        if op == "+=":
            v[key] = (v.get(key, "") + " " + val).strip()
        elif op != "?=" or key not in v:
            v[key] = val


def edit(path, fn):
    path.write_text(fn(path.read_text()))


def must(pattern, repl, text, what, count=1):
    new, n = re.subn(pattern, repl, text, count=count)
    if not n:
        raise SystemExit(f"HOOK FAILED: {what}")
    return new


def body(text, start, fn, what):
    """Apply fn to one function, from its header to the closing brace."""
    m = re.search(start, text)
    if not m:
        raise SystemExit(f"HOOK FAILED: {what} not found")
    end = text.index("\n}\n", m.start()) + 3
    return text[:m.start()] + fn(text[m.start():end]) + text[end:]


def declare(text, code):
    last = list(re.finditer(r"^#include .*\n", text, re.M))[-1].end()
    return text[:last] + "\n#ifdef CONFIG_KSU_MANUAL_HOOK\n" + code + "#endif\n" + text[last:]


def ifdef(code):
    return f"#ifdef CONFIG_KSU_MANUAL_HOOK\n{code}\n#endif\n"


def patch_stat(t):
    for name in ("SYSCALL_DEFINE4\\(newfstatat,", "SYSCALL_DEFINE4\\(fstatat64,"):
        t = body(t, "\n" + name, lambda b: must(
            r"(\n\terror = vfs_fstatat\()",
            lambda m: "\n" + ifdef("\tksu_handle_stat(&dfd, &filename, &flag);") + m[1].lstrip("\n"),
            b, name), name)
    for name, hook in (("newfstat,", "newfstat_ret"), ("fstat64,", "fstat64_ret")):
        t = body(t, r"\nSYSCALL_DEFINE2\(" + name, lambda b: must(
            r"(\n\treturn error;)",
            lambda m: "\n" + ifdef(f"\tksu_handle_{hook}(&fd, &statbuf);") + m[1].lstrip("\n"),
            b, name), name)
    return declare(t, """extern int ksu_handle_stat(int *dfd, const char __user **filename_user, int *flags);
extern void ksu_handle_newfstat_ret(unsigned int *fd, struct stat __user **statbuf_ptr);
#if defined(__ARCH_WANT_STAT64) || defined(__ARCH_WANT_COMPAT_STAT64)
extern void ksu_handle_fstat64_ret(unsigned long *fd, struct stat64 __user **statbuf_ptr);
#endif
""")


def patch_exec(t):
    args = "(&fd, &filename, &argv, &envp, &flags"
    old = "__do_execve_file(int fd" in t
    name = r"static int __do_execve_file\(int fd" if old else r"static int do_execveat_common\(int fd"
    guard = "if (!file)\n\t\t" if old else ""

    def fn(b):
        b = must(r"(\n\tif \(IS_ERR\(filename\)\))",
                 lambda m: "\n" + ifdef(f"\t{guard}ksu_handle_execveat{args});") + m[1].lstrip("\n"),
                 b, "execve entry")
        return must(r"\n(\t(?:if \(filename\)\n\t\t)?putname\(filename\);)",
                    lambda m: "\n" + ifdef(f"\t{guard}ksu_handle_post_execveat{args}, &retval);") + m[1],
                    b, "execve exit", count=0)

    t = body(t, name, fn, "execve")
    return declare(t, """extern int ksu_handle_execveat(int *fd, struct filename **filename_ptr,
		void *argv, void *envp, int *flags);
extern int ksu_handle_post_execveat(int *fd, struct filename **filename_ptr,
		void *argv, void *envp, int *flags, int *retval);
""")


def patch_open(t):
    t = must(r"(SYSCALL_DEFINE3\(faccessat, [^\n]*\n\{\n)",
             lambda m: m[1] + ifdef("\tksu_handle_faccessat(&dfd, &filename, &mode, NULL);"),
             t, "faccessat")
    return declare(t, """extern int ksu_handle_faccessat(int *dfd, const char __user **filename_user,
		int *mode, int *flags);
""")


def patch_reboot(t):
    t = body(t, r"\nSYSCALL_DEFINE4\(reboot,", lambda b: must(
        r"(\t/\* We only trust the superuser)",
        lambda m: ifdef("\tksu_handle_sys_reboot(magic1, magic2, cmd, &arg);") + m[1],
        b, "reboot"), "reboot")
    return declare(t, """extern int ksu_handle_sys_reboot(int magic1, int magic2, unsigned int cmd,
		void __user **arg);
""")


FDINFO_HELPERS = """static inline void susfs_fdinfo_ids(struct file *file, int *mnt_id, unsigned long *ino)
{
	struct mount *mnt = real_mount(file->f_path.mnt);

	*mnt_id = mnt->mnt_id;
	*ino = file_inode(file)->i_ino;
#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
	if (susfs_is_current_app_uid()) {
		struct inode *inode = file_inode(file);
		bool is_fuse = false;

		if (susfs_is_inode_sus_kstat(inode, &is_fuse)) {
			susfs_sus_kstat_spoof_proc_fd_seq_show(mnt_id, ino, inode->i_sb->s_dev);
			return;
		}
	}
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT
	if (likely(susfs_is_current_proc_umounted()) && mnt->mnt_id >= DEFAULT_KSU_MNT_ID)
		*mnt_id = susfs_get_non_sus_mnt_id_from_mnt(mnt);
#endif
}

static inline int susfs_fdinfo_mnt_id(struct file *file)
{
	int mnt_id;
	unsigned long ino;

	susfs_fdinfo_ids(file, &mnt_id, &ino);
	return mnt_id;
}

static inline unsigned long susfs_fdinfo_ino(struct file *file)
{
	int mnt_id;
	unsigned long ino;

	susfs_fdinfo_ids(file, &mnt_id, &ino);
	return ino;
}

"""


def fix_fdinfo(t):
    def fn(b):
        b = must(r"real_mount\(file->f_path\.mnt\)->mnt_id", "susfs_fdinfo_mnt_id(file)",
                 b, "fdinfo mnt_id")
        b = b.replace("file_inode(file)->i_ino", "susfs_fdinfo_ino(file)")
        print(b)
        return b

    t = body(t, r"static int seq_show\(struct seq_file", fn, "fdinfo seq_show")
    return must(r"(?=static int seq_show\(struct seq_file)", lambda m: FDINFO_HELPERS, t, "fdinfo helpers")


def add_susfs(k):
    repo = ROOT / "nongki"
    run("git", "clone", "--filter=blob:none",
        "https://github.com/JackA1ltman/NonGKI_Kernel_Build_2nd", repo)
    pin(repo, os.environ.get("SUSFS_REF"))
    patch = repo / "Patches/Patch/susfs_patch_to_5.4.patch"
    before = set(k.rglob("*.rej"))
    code = sp.run(["patch", "-p1", "--forward", "--fuzz=3", "-i", str(patch)], cwd=k).returncode
    rejects = sorted(set(k.rglob("*.rej")) - before)
    # fs/proc/fd.c differs on this kernel: its rejected hunk is applied by fix_fdinfo().
    other = [r for r in rejects if r.relative_to(k).as_posix() != "fs/proc/fd.c.rej"]
    if code > 1 or other:
        for rej in other:
            print(f"----- {rej.relative_to(k)}\n{rej.read_text(errors='replace')[:3000]}")
        raise SystemExit("SUSFS PATCH FAILED")
    if rejects:
        edit(k / "fs/proc/fd.c", fix_fdinfo)
    run("bash", repo / "Patches/susfs_inline_hook_patches.sh", cwd=k)
    for f in ("fs/susfs.c", "include/linux/susfs.h"):
        if not (k / f).is_file():
            raise SystemExit(f"{f} missing after SUSFS patch")
    return head(repo)


def head(repo):
    return sp.check_output(["git", "rev-parse", "--short=12", "HEAD"], cwd=repo, text=True).strip()


ANYKERNEL = """properties() { '
kernel.string=oscar LineageOS 24 + BakaSU
do.devicecheck=1
do.modules=0
do.systemless=1
do.cleanup=1
do.cleanuponabort=0
device.name1=RMX3471
device.name2=RMX3472
device.name3=oscar
device.name4=RE54CBL1
'; }
BLOCK=boot;
IS_SLOT_DEVICE=auto;
RAMDISK_COMPRESSION=auto;
PATCH_VBMETA_FLAG=auto;
. tools/ak3-core.sh;
split_boot;
flash_boot;
"""


def main():
    fetch("android_device_realme_oscar", DEVICE)
    board = {"DEVICE_PATH": DEVICE}
    read_board(AOSP / DEVICE / "BoardConfig.mk", board)
    src = board.get("TARGET_KERNEL_SOURCE", "kernel/realme/sm6375")
    configs = board.get("TARGET_KERNEL_CONFIG", "").split()
    print("Kernel source:", src, "\nConfigs:", configs)
    if not configs or not (AOSP / src).is_dir():
        raise SystemExit("Could not read kernel source/config from BoardConfig.mk")
    k = AOSP / src

    if os.environ.get("KERNEL_REF"):
        run("git", "fetch", "--depth=1", "origin", os.environ["KERNEL_REF"], cwd=k)
        run("git", "checkout", "-q", "FETCH_HEAD", cwd=k)
    commit = head(k)
    (k / ".scmversion").write_text(f"-g{commit}")

    ksu = ROOT / "bakasu"
    run("git", "clone", "--filter=blob:none", "https://github.com/Baka-SU/BakaSU", ksu)
    pin(ksu, os.environ.get("BAKASU_REF"))
    os.symlink(ksu / "kernel", k / "drivers/kernelsu")
    edit(k / "drivers/Makefile", lambda t: t + "\nobj-$(CONFIG_KSU) += kernelsu/\n")
    edit(k / "drivers/Kconfig", lambda t: must(
        r"endmenu", 'source "drivers/kernelsu/Kconfig"\nendmenu', t, "Kconfig"))

    susfs = os.environ.get("SUSFS") != "false"
    susfs_commit = None
    if susfs:
        susfs_commit = add_susfs(k)
    else:
        edit(k / "fs/stat.c", patch_stat)
        edit(k / "fs/exec.c", patch_exec)
        edit(k / "fs/open.c", patch_open)
        edit(k / "kernel/reboot.c", patch_reboot)

    make = ["make", f"-j{os.cpu_count()}", "O=out", "ARCH=arm64", "LLVM=1", "LLVM_IAS=1",
            "CLANG_TRIPLE=aarch64-linux-gnu-", "CROSS_COMPILE=aarch64-linux-gnu-",
            "CROSS_COMPILE_ARM32=arm-linux-gnueabi-", "CROSS_COMPILE_COMPAT=arm-linux-gnueabi-",
            "KCFLAGS=-Wno-error"]
    make += board.get("TARGET_KERNEL_ADDITIONAL_FLAGS", "").split()

    run(*make, configs[0], cwd=k)
    if configs[1:]:
        run("env", "ARCH=arm64", "scripts/kconfig/merge_config.sh", "-m", "-O", "out", "out/.config",
            *[f"arch/arm64/configs/{c}" for c in configs[1:]], cwd=k)
    if susfs:
        options = ["CONFIG_KSU=y", "CONFIG_KSU_SUSFS=y",
                   "# CONFIG_KSU_MANUAL_HOOK is not set", "# CONFIG_KSU_TRACEPOINT_HOOK is not set"]
        needed = ("CONFIG_KSU=y", "CONFIG_KSU_SUSFS=y")
    else:
        options = ["CONFIG_KSU=y", "CONFIG_KSU_MANUAL_HOOK=y",
                   "CONFIG_KSU_MANUAL_HOOK_AUTO_SETUID_HOOK=y",
                   "CONFIG_KSU_MANUAL_HOOK_AUTO_INITRC_HOOK=y",
                   "CONFIG_KSU_MANUAL_HOOK_AUTO_INPUT_HOOK=y",
                   "# CONFIG_KSU_SUSFS is not set"]
        needed = ("CONFIG_KSU=y", "CONFIG_KSU_MANUAL_HOOK=y")
    options += ["CONFIG_KALLSYMS=y", "CONFIG_KALLSYMS_ALL=y"]
    with open(k / "out/.config", "a") as f:
        f.write("\n" + "\n".join(options) + "\n")
    run(*make, "olddefconfig", cwd=k)
    final = (k / "out/.config").read_text().splitlines()
    for need in needed:
        if need not in final:
            raise SystemExit(f"{need} was dropped from .config")
    run(*make, "Image", cwd=k)
    release = (k / "out/include/config/kernel.release").read_text().strip()
    print("Kernel release:", release)
    if not release.endswith(f"-g{commit}"):
        raise SystemExit("Kernel version string does not match the source commit")

    ak = ROOT / "ak3"
    run("git", "clone", "--filter=blob:none", "https://github.com/osm0sis/AnyKernel3", ak)
    run("git", "checkout", "-q", ANYKERNEL_REF, cwd=ak)
    shutil.rmtree(ak / ".git")
    (ak / "anykernel.sh").write_text(ANYKERNEL)
    shutil.copy(k / "out/arch/arm64/boot/Image", ak / "Image")
    name = f"oscar-los24-bakasu{'-susfs' if susfs else ''}-{commit}"
    shutil.make_archive(str(ROOT / name), "zip", ak)
    notes = f"LineageOS kernel commit: {commit}\nBakaSU commit: {head(ksu)}\n"
    if susfs:
        notes += f"SUSFS patches commit: {susfs_commit}\n"
    (ROOT / "notes.txt").write_text(notes)


if __name__ == "__main__":
    main()
