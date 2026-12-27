#!/usr/bin/env python3
"""Apply audited SUSFS correctness fixes for android13-5.15 / android14-5.15.

Fixes applied (all idempotent, strictly anchor-checked):
  1. Verify vfs_statx() in fs/stat.c calls putname(fname) after
     filename_lookup() (5.15+ does not consume fname in filename_lookup();
     missing putname() leaks 4 KiB per stat() from names_cache).
  2. fs/proc/fd.c & fs/notify/fdinfo.c: check IS_ERR(dpath) instead of !dpath
     after d_path() (d_path() returns ERR_PTR(-ENAMETOOLONG), never NULL).
  3. fs/stat.c vfs_getattr_nosec(): add missing else so non-FUSE inodes do not
     set both STATX_SUS_KSTAT and STATX_SUS_KSTAT_FUSE.
  4. fs/namespace.c susfs_get_non_sus_vfsmnt_from_vfsmnt(): take mntget/dget on
     fallback return when returning caller's vfsmnt (different from parent mnt)
     to match callers' unconditional dput()/mntput().
  5. security/selinux/hooks.c susfs_selinux_inode_setxattr(): guard
     str[size - 1] with size > 0 to avoid a 1-byte OOB read on empty values.

Usage: susfs_515_audit_fixes.py <kernel/common>
"""

import pathlib
import re
import sys


def replace_once(text: str, old: str, new: str, label: str) -> tuple[str, bool]:
    if new in text:
        print(f"  audit-fix: {label}: already applied")
        return text, False
    count = text.count(old)
    if count != 1:
        sys.exit(f"ERROR: audit-fix anchor for {label} matched {count} time(s) (expected 1)")
    print(f"  audit-fix: {label}: applied")
    return text.replace(old, new, 1), True


def check_vfs_statx_putname(stat_c: str) -> None:
    m = re.search(
        r"static int vfs_statx\b.*?^}",
        stat_c,
        re.MULTILINE | re.DOTALL,
    )
    if not m:
        sys.exit("ERROR: audit-fix: could not locate vfs_statx() in fs/stat.c")
    body = m.group(0)
    if "filename_lookup(dfd, fname, lookup_flags, &path, NULL);" not in body:
        sys.exit("ERROR: audit-fix: filename_lookup() call missing in vfs_statx()")
    if not re.search(
        r"filename_lookup\(dfd,\s*fname,\s*lookup_flags,\s*&path,\s*NULL\);\s*\n\s*putname\(fname\);",
        body,
    ):
        sys.exit(
            "ERROR: audit-fix: fs/stat.c vfs_statx() is missing putname(fname); "
            "after filename_lookup()! This causes a massive names_cache slab leak on 5.15+."
        )
    print("  audit-fix: fs/stat.c vfs_statx() putname(fname): VERIFIED")


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit("usage: susfs_515_audit_fixes.py <kernel/common>")
    tree = pathlib.Path(sys.argv[1])

    # 1. fs/stat.c: mandatory putname(fname) check + missing else in vfs_getattr_nosec()
    stat_path = tree / "fs/stat.c"
    stat_c = stat_path.read_text(encoding="utf-8")
    check_vfs_statx_putname(stat_c)

    old_kstat = (
        "\t\t\tif (!is_fuse) {\n"
        "\t\t\t\tstat->mnt_id = real_mount(path->mnt)->mnt_id;\n"
        "\t\t\t\tstat->result_mask |= STATX_SUS_KSTAT;\n"
        "\t\t\t}\n"
        "\t\t\tstat->mnt_id = real_mount(path->mnt)->mnt_id;\n"
        "\t\t\tstat->result_mask |= STATX_SUS_KSTAT_FUSE;"
    )
    new_kstat = (
        "\t\t\tif (!is_fuse) {\n"
        "\t\t\t\tstat->mnt_id = real_mount(path->mnt)->mnt_id;\n"
        "\t\t\t\tstat->result_mask |= STATX_SUS_KSTAT;\n"
        "\t\t\t} else {\n"
        "\t\t\t\tstat->mnt_id = real_mount(path->mnt)->mnt_id;\n"
        "\t\t\t\tstat->result_mask |= STATX_SUS_KSTAT_FUSE;\n"
        "\t\t\t}"
    )
    stat_c, changed = replace_once(stat_c, old_kstat, new_kstat, "fs/stat.c vfs_getattr_nosec else")
    if changed:
        stat_path.write_text(stat_c, encoding="utf-8")

    # 2. fs/proc/fd.c: IS_ERR(dpath)
    fd_path = tree / "fs/proc/fd.c"
    fd_c = fd_path.read_text(encoding="utf-8")
    old_fd_dpath = (
        "\t\t\tdpath = d_path(&file->f_path, pathname, PAGE_SIZE);\n"
        "\t\t\tif (!dpath) {\n"
        "\t\t\t\tgoto out_kfree;\n"
        "\t\t\t}"
    )
    new_fd_dpath = (
        "\t\t\tdpath = d_path(&file->f_path, pathname, PAGE_SIZE);\n"
        "\t\t\tif (IS_ERR(dpath)) {\n"
        "\t\t\t\tgoto out_kfree;\n"
        "\t\t\t}"
    )
    fd_c, changed = replace_once(fd_c, old_fd_dpath, new_fd_dpath, "fs/proc/fd.c IS_ERR(dpath)")
    if changed:
        fd_path.write_text(fd_c, encoding="utf-8")

    # 3. fs/notify/fdinfo.c: IS_ERR(dpath)
    fdinfo_path = tree / "fs/notify/fdinfo.c"
    fdinfo_c = fdinfo_path.read_text(encoding="utf-8")
    old_fdinfo_dpath = (
        "\t\t\t\tdpath = d_path(&file->f_path, pathname, PAGE_SIZE);\n"
        "\t\t\t\tif (!dpath) {\n"
        "\t\t\t\t\tgoto out_kfree;\n"
        "\t\t\t\t}"
    )
    new_fdinfo_dpath = (
        "\t\t\t\tdpath = d_path(&file->f_path, pathname, PAGE_SIZE);\n"
        "\t\t\t\tif (IS_ERR(dpath)) {\n"
        "\t\t\t\t\tgoto out_kfree;\n"
        "\t\t\t\t}"
    )
    fdinfo_c, changed = replace_once(
        fdinfo_c, old_fdinfo_dpath, new_fdinfo_dpath, "fs/notify/fdinfo.c IS_ERR(dpath)"
    )
    if changed:
        fdinfo_path.write_text(fdinfo_c, encoding="utf-8")

    # 4. fs/namespace.c: balance refcount on susfs_get_non_sus_vfsmnt_from_vfsmnt fallback
    ns_path = tree / "fs/namespace.c"
    ns_c = ns_path.read_text(encoding="utf-8")
    old_ns = (
        "\tif (!mnt->mnt.mnt_root || IS_ERR(mnt->mnt.mnt_root)) {\n"
        "\t\tmntput(&mnt->mnt);\n"
        "\t\tunlock_mount_hash();\n"
        "\t\treturn vfsmnt;\n"
        "\t}"
    )
    new_ns = (
        "\tif (!mnt->mnt.mnt_root || IS_ERR(mnt->mnt.mnt_root)) {\n"
        "\t\tmntput(&mnt->mnt);\n"
        "\t\tif (vfsmnt != &mnt->mnt && vfsmnt->mnt_root && !IS_ERR(vfsmnt->mnt_root)) {\n"
        "\t\t\tmntget(vfsmnt);\n"
        "\t\t\tdget(vfsmnt->mnt_root);\n"
        "\t\t}\n"
        "\t\tunlock_mount_hash();\n"
        "\t\treturn vfsmnt;\n"
        "\t}"
    )
    ns_c, changed = replace_once(
        ns_c, old_ns, new_ns, "fs/namespace.c susfs_get_non_sus_vfsmnt fallback refcount"
    )
    if changed:
        ns_path.write_text(ns_c, encoding="utf-8")

    # 5. security/selinux/hooks.c: guard size > 0 before str[size - 1]
    # Scoped to susfs_selinux_inode_setxattr() because upstream
    # selinux_inode_setxattr() carries the exact same block.
    hooks_path = tree / "security/selinux/hooks.c"
    hooks_c = hooks_path.read_text(encoding="utf-8")
    m_hooks = re.search(
        r"static int susfs_selinux_inode_setxattr\b.*?^}",
        hooks_c,
        re.MULTILINE | re.DOTALL,
    )
    if not m_hooks:
        sys.exit("ERROR: audit-fix: could not locate susfs_selinux_inode_setxattr() in security/selinux/hooks.c")
    fn_body = m_hooks.group(0)
    old_hooks = (
        "\t\t\tif (value) {\n"
        "\t\t\t\tconst char *str = value;\n"
        "\n"
        "\t\t\t\tif (str[size - 1] == '\\0')\n"
        "\t\t\t\t\taudit_size = size - 1;\n"
        "\t\t\t\telse\n"
        "\t\t\t\t\taudit_size = size;\n"
        "\t\t\t} else {"
    )
    new_hooks = (
        "\t\t\tif (value && size) {\n"
        "\t\t\t\tconst char *str = value;\n"
        "\n"
        "\t\t\t\tif (str[size - 1] == '\\0')\n"
        "\t\t\t\t\taudit_size = size - 1;\n"
        "\t\t\t\telse\n"
        "\t\t\t\t\taudit_size = size;\n"
        "\t\t\t} else {"
    )
    new_body, changed = replace_once(
        fn_body, old_hooks, new_hooks, "security/selinux/hooks.c susfs setxattr size>0 guard"
    )
    if changed:
        hooks_c = hooks_c[: m_hooks.start()] + new_body + hooks_c[m_hooks.end() :]
        hooks_path.write_text(hooks_c, encoding="utf-8")


if __name__ == "__main__":
    main()
