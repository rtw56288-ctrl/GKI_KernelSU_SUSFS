#!/usr/bin/env python3
"""Wrap ntsync_fix_perms_worker() xattr + i_mode updates in inode_lock(inode)
and check __vfs_setxattr_noperm() return value.

Usage: ntsync_audit_fix.py <kernel/common/drivers/misc/ntsync.c>
"""

import pathlib
import sys


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit("usage: ntsync_audit_fix.py <drivers/misc/ntsync.c>")
    p = pathlib.Path(sys.argv[1])
    if not p.is_file():
        print(f"  ntsync-fix: {p} not found, skipped")
        return
    t = p.read_text(encoding="utf-8")
    old = (
        "        if (inode) {\n"
        "#if LINUX_VERSION_CODE < KERNEL_VERSION(5,12,0)\n"
        "             __vfs_setxattr_noperm(path.dentry, \"security.selinux\", ctx, strlen(ctx) + 1, 0);\n"
        "#elif LINUX_VERSION_CODE < KERNEL_VERSION(6,3,0)\n"
        "            __vfs_setxattr_noperm(&init_user_ns, path.dentry, \"security.selinux\", ctx, strlen(ctx) + 1, 0);\n"
        "#else\n"
        "            __vfs_setxattr_noperm(&nop_mnt_idmap, path.dentry, \"security.selinux\", ctx, strlen(ctx) + 1, 0);\n"
        "#endif\n"
        "            inode->i_mode = (inode->i_mode & ~S_IALLUGO) | 0666;\n"
        "            pr_info(\"ntsync: Applied 0666 and gpu_device context\\n\");\n"
        "        }"
    )
    new = (
        "        if (inode) {\n"
        "            int err;\n"
        "            inode_lock(inode);\n"
        "#if LINUX_VERSION_CODE < KERNEL_VERSION(5,12,0)\n"
        "            err = __vfs_setxattr_noperm(path.dentry, \"security.selinux\", ctx, strlen(ctx) + 1, 0);\n"
        "#elif LINUX_VERSION_CODE < KERNEL_VERSION(6,3,0)\n"
        "            err = __vfs_setxattr_noperm(&init_user_ns, path.dentry, \"security.selinux\", ctx, strlen(ctx) + 1, 0);\n"
        "#else\n"
        "            err = __vfs_setxattr_noperm(&nop_mnt_idmap, path.dentry, \"security.selinux\", ctx, strlen(ctx) + 1, 0);\n"
        "#endif\n"
        "            inode->i_mode = (inode->i_mode & ~S_IALLUGO) | 0666;\n"
        "            inode_unlock(inode);\n"
        "            if (err)\n"
        "                pr_warn(\"ntsync: failed to set selinux xattr: %d\\n\", err);\n"
        "            else\n"
        "                pr_info(\"ntsync: Applied 0666 and gpu_device context\\n\");\n"
        "        }"
    )
    if new in t:
        print("  ntsync-fix: already applied")
        return
    if t.count(old) != 1:
        print(f"  ntsync-fix: WARNING anchor matched {t.count(old)}x, skipped")
        return
    p.write_text(t.replace(old, new, 1), encoding="utf-8")
    print("  ntsync-fix: inode_lock + return check applied")


if __name__ == "__main__":
    main()
