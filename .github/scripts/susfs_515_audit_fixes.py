#!/usr/bin/env python3
"""Apply audited SUSFS correctness, concurrency, memory & hot-path fixes
for android13-5.15 / android14-5.15 (all idempotent, strictly anchor-checked).

Covers:
  - fs/stat.c:
      * Fail-loud check that vfs_statx() calls putname(fname) after filename_lookup()
        (missing putname() leaks 4 KiB per stat() in names_cache on 5.15+).
      * Missing else in vfs_getattr_nosec() setting both STATX_SUS_KSTAT & _FUSE.
  - fs/proc/fd.c:
      * IS_ERR(dpath) instead of !dpath after d_path().
  - fs/notify/fdinfo.c:
      * IS_ERR(dpath) fix + drop broken anon_inode d_path/kern_path inside mark_mutex.
  - fs/namespace.c & fs/statfs.c:
      * Unlock mount_lock before mntput() in susfs_get_non_sus_vfsmnt_from_vfsmnt();
        return NULL if fallback vfsmnt cannot be pinned; check NULL in vfs_statfs().
      * Fast-skip susfs_get_non_sus_vfsmnt_from_vfsmnt() via susfs_is_mnt_id_ksu()
        defined in fs/namespace.c (avoids #include "mount.h" in fs/statfs.c, which
        otherwise changed vfs_statfs's genksyms ABI CRC!).
      * 5th-audit VFS: set VFSMOUNT_MNT_FLAGS_KSU_UNSHARED_MNT in the unshared
        allocator and clear it on clone_mnt()'s flags copy (mnt_id ida leak /
        wrong ida_free on the out_free path).
  - fs/namei.c:
      * path_openat(): guard !(file->f_mode & (FMODE_OPENED|FMODE_CREATED)), use nd->inode,
        return -ECHILD under LOOKUP_RCU instead of sleeping in getname_kernel()/srcu_read_lock().
      * lookup_fast() RCU: load d_backing_inode() once, check d_seq, drop bogus d_lookup_done().
      * link_path_walk(): use READ_ONCE(nd->inode) instead of double-reading d_inode.
      * lookup_one_qstr_excl() & __lookup_slow(): unconditional dput(dentry).
      * vfs_readlink(): check res >= 0 to match byte-count return.
      * Gate the remaining sus-path checks (lookup_dcache, lookup_one_qstr_excl,
        __lookup_slow, open_last_lookups) behind susfs_has_sus_path, single inode read.
  - fs/readdir.c:
      * Gate ilookup()/iput() behind static_branch_unlikely(&susfs_has_sus_path) and skip "."/"..".
  - fs/proc/task_mmu.c:
      * Gate susfs_sus_kstat_spoof_show_map_vma() behind susfs_is_current_app_uid().
  - security/selinux/*:
      * status.c: remove sequence-skipping early returns (broken seqlock / torn reads).
      * ss/services.c: restore NUL-mutated scontext2 on -ESTALE retry in BOTH
        copies (stock + susfs _core); flip likely->unlikely.
      * avc.c: static_branch_unlikely + guard susfs_ksu_sid != 0.
      * selinuxfs.c: check fake_status before selinux_kernel_status_page(), smp_load_acquire,
        READ_ONCE(ksu_selinux_hide_running).
      * hooks.c: size > 0 guard in susfs_selinux_inode_setxattr(); READ_ONCE(ksu_selinux_hide_running)
        ordered before current_uid() check.
  - fs/susfs.c:
      * do { ... } while (0) + SUSFS_LOGI_RL/SUSFS_LOGE_RL in #else (fixes ENABLE_LOG=n build!).
      * Shrink hash tables: SUS_AVD_ALLOWED_HLIST 16->10, SUS_KSTAT_HLIST 14->10,
        OPEN_REDIRECT_HLIST 14->10 (~744 KiB static .bss saved).
      * GFP_ATOMIC -> GFP_KERNEL under mutex in susfs_add_sus_avd_allowed_by_type().
      * DEFINE_STATIC_KEY_FALSE(susfs_has_sus_path) enabled on add_sus_path/loop.
      * if (unlikely(!inode)) return false; + fast uid < 10000 check before % 100000.
      * Guard all 4 kfree_rcu(old_bitmap, rcu) with if (old_bitmap), drop double grace period.
      * Add missing entry->target_ino checks in all 9 SUS_KSTAT/OPEN_REDIRECT lookups.
      * Fix susfs_open_redirect_spoof_vfs_readlink() returning 0 instead of len + signed buflen check.
      * Fix susfs_add_open_redirect() old reverse-entry lookup (use tmp_entry_target->redirected_*).
      * NUL-terminate userspace strings after copy_from_user().
      * Serialize fake_cmdline_or_bootconfig alloc with mutex + READ_ONCE() in reader.
      * Fix sdcard monitor mark leak, double-path_put, group leak on failure, and re-entry guard.
      * 5th-audit HIGH: NULL-check susfs_get_non_sus_vfsmnt_from_vfsmnt() in
        susfs_mark_inode_sus_kstat() (fuse + non-fuse); spoofed_size %u->%llu
        so the ENABLE_LOG=y build survives -Werror=format.

Usage: susfs_515_audit_fixes.py <kernel/common>
"""

import pathlib
import re
import sys


def replace_once(text: str, old: str, new: str, label: str) -> tuple[str, bool]:
    # NOTE: `new` may legitimately be "" (pure deletion, e.g. status.c).
    # "" is in every string, so the already-applied check must be
    # "old is gone" in that case, otherwise deletions silently never apply.
    if new and new in text:
        print(f"  audit-fix: {label}: already applied")
        return text, False
    if not new and old not in text:
        print(f"  audit-fix: {label}: already applied")
        return text, False
    count = text.count(old)
    if count != 1:
        sys.exit(f"ERROR: audit-fix anchor for {label} matched {count} time(s) (expected 1)")
    print(f"  audit-fix: {label}: applied")
    return text.replace(old, new, 1), True


def replace_exact_count(text: str, old: str, new: str, expected: int, label: str) -> tuple[str, bool]:
    count = text.count(old)
    if count == 0:
        if new in text:
            print(f"  audit-fix: {label}: already applied")
            return text, False
        sys.exit(f"ERROR: audit-fix anchor for {label} matched 0 times (expected {expected})")
    if count != expected:
        sys.exit(f"ERROR: audit-fix anchor for {label} matched {count} time(s) (expected {expected})")
    print(f"  audit-fix: {label}: applied ({expected}x)")
    return text.replace(old, new), True


def replace_in_function(text: str, fn_header: str, old: str, new: str, label: str) -> tuple[str, bool]:
    m = re.search(rf"{fn_header}\b.*?^}}", text, re.MULTILINE | re.DOTALL)
    if not m:
        sys.exit(f"ERROR: audit-fix: could not locate {fn_header} for {label}")
    body = m.group(0)
    new_body, changed = replace_once(body, old, new, label)
    if not changed:
        return text, False
    return text[: m.start()] + new_body + text[m.end() :], True


def check_vfs_statx_putname(stat_c: str) -> None:
    m = re.search(r"static int vfs_statx\b.*?^}", stat_c, re.MULTILINE | re.DOTALL)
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


def patch_stat(tree: pathlib.Path) -> None:
    p = tree / "fs/stat.c"
    t = p.read_text(encoding="utf-8")
    check_vfs_statx_putname(t)
    t, c = replace_once(
        t,
        "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
        "extern bool susfs_is_inode_sus_kstat(struct inode *inode, bool *out_is_fuse);\n"
        "extern void susfs_sus_kstat_spoof_generic_fillattr(struct inode *inode, struct kstat *stat, u32 result_mask);\n"
        "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_KSTAT",
        "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
        "extern struct static_key_false susfs_has_sus_kstat;\n"
        "extern bool susfs_is_inode_sus_kstat(struct inode *inode, bool *out_is_fuse);\n"
        "extern void susfs_sus_kstat_spoof_generic_fillattr(struct inode *inode, struct kstat *stat, u32 result_mask);\n"
        "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_KSTAT",
        "fs/stat.c extern susfs_has_sus_kstat",
    )
    if c:
        p.write_text(t, encoding="utf-8")
        t = p.read_text(encoding="utf-8")
    t, c = replace_once(
        t,
        "\tif (susfs_is_current_app_uid()) {\n"
        "\t\tbool is_fuse = false;\n"
        "\t\tif (susfs_is_inode_sus_kstat(d_backing_inode(path->dentry), &is_fuse)) {",
        "\tif (static_branch_unlikely(&susfs_has_sus_kstat) && susfs_is_current_app_uid()) {\n"
        "\t\tbool is_fuse = false;\n"
        "\t\tif (susfs_is_inode_sus_kstat(d_backing_inode(path->dentry), &is_fuse)) {",
        "fs/stat.c gate vfs_getattr_nosec with susfs_has_sus_kstat",
    )
    if c:
        p.write_text(t, encoding="utf-8")
        t = p.read_text(encoding="utf-8")
    t, c = replace_once(
        t,
        "\t\t\tif (!is_fuse) {\n"
        "\t\t\t\tstat->mnt_id = real_mount(path->mnt)->mnt_id;\n"
        "\t\t\t\tstat->result_mask |= STATX_SUS_KSTAT;\n"
        "\t\t\t}\n"
        "\t\t\tstat->mnt_id = real_mount(path->mnt)->mnt_id;\n"
        "\t\t\tstat->result_mask |= STATX_SUS_KSTAT_FUSE;",
        "\t\t\tif (!is_fuse) {\n"
        "\t\t\t\tstat->mnt_id = real_mount(path->mnt)->mnt_id;\n"
        "\t\t\t\tstat->result_mask |= STATX_SUS_KSTAT;\n"
        "\t\t\t} else {\n"
        "\t\t\t\tstat->mnt_id = real_mount(path->mnt)->mnt_id;\n"
        "\t\t\t\tstat->result_mask |= STATX_SUS_KSTAT_FUSE;\n"
        "\t\t\t}",
        "fs/stat.c vfs_getattr_nosec else",
    )
    if c:
        p.write_text(t, encoding="utf-8")


def patch_fd(tree: pathlib.Path) -> None:
    p = tree / "fs/proc/fd.c"
    t = p.read_text(encoding="utf-8")
    t, c = replace_once(
        t,
        "\t\t\tdpath = d_path(&file->f_path, pathname, PAGE_SIZE);\n"
        "\t\t\tif (!dpath) {\n"
        "\t\t\t\tgoto out_kfree;\n"
        "\t\t\t}",
        "\t\t\tdpath = d_path(&file->f_path, pathname, PAGE_SIZE);\n"
        "\t\t\tif (IS_ERR(dpath)) {\n"
        "\t\t\t\tgoto out_kfree;\n"
        "\t\t\t}",
        "fs/proc/fd.c IS_ERR(dpath)",
    )
    if c:
        p.write_text(t, encoding="utf-8")


def patch_fdinfo(tree: pathlib.Path) -> None:
    p = tree / "fs/notify/fdinfo.c"
    t = p.read_text(encoding="utf-8")
    old = (
        "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
        "\t\tif (likely(susfs_is_current_proc_umounted())) {\n"
        "\t\t\tstruct mount *mnt = real_mount(file->f_path.mnt);\n"
        "\t\t\tif (mnt->mnt_id >= DEFAULT_KSU_MNT_ID) {\n"
        "\t\t\t\tstruct path path;\n"
        "\t\t\t\tchar *pathname = kmalloc(PAGE_SIZE, GFP_KERNEL);\n"
        "\t\t\t\tchar *dpath;\n"
        "\t\t\t\tif (!pathname) {\n"
        "\t\t\t\t\tgoto orig_flow;\n"
        "\t\t\t\t}\n"
        "\t\t\t\tdpath = d_path(&file->f_path, pathname, PAGE_SIZE);\n"
        "\t\t\t\tif (!dpath) {\n"
        "\t\t\t\t\tgoto out_kfree;\n"
        "\t\t\t\t}\n"
        "\t\t\t\tif (kern_path(dpath, 0, &path)) {\n"
        "\t\t\t\t\tgoto out_kfree;\n"
        "\t\t\t\t}\n"
        "\t\t\t\tif (!d_backing_inode(path.dentry)) {\n"
        "\t\t\t\t\tgoto out_path_put;\n"
        "\t\t\t\t}\n"
        "\t\t\t\tseq_printf(m, \"inotify wd:%x ino:%lx sdev:%x mask:%x ignored_mask:0 \",\n"
        "\t\t\t\t\t\tinode_mark->wd, d_backing_inode(path.dentry)->i_ino, d_backing_inode(path.dentry)->i_sb->s_dev,\n"
        "\t\t\t\t\t\tinotify_mark_user_mask(mark));\n"
        "\t\t\t\tshow_mark_fhandle(m, d_backing_inode(path.dentry));\n"
        "\t\t\t\tseq_putc(m, '\\n');\n"
        "\t\t\t\tpath_put(&path);\n"
        "\t\t\t\tkfree(pathname);\n"
        "\t\t\t\tiput(inode);\n"
        "\t\t\t\treturn;\n"
        "out_path_put:\n"
        "\t\t\t\tpath_put(&path);\n"
        "out_kfree:\n"
        "\t\t\t\tkfree(pathname);\n"
        "\t\t\t}\n"
        "\t\t}\n"
        "orig_flow:\n"
        "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT"
    )
    new = (
        "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
        "\t\t/* Removed broken d_path/kern_path on inotify anon_inode fd inside mark_mutex. */\n"
        "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT"
    )
    t, c = replace_once(t, old, new, "fs/notify/fdinfo.c drop broken anon_inode d_path")
    if c:
        p.write_text(t, encoding="utf-8")


def patch_namespace_statfs(tree: pathlib.Path) -> None:
    ns_p = tree / "fs/namespace.c"
    ns = ns_p.read_text(encoding="utf-8")
    ns, c = replace_once(
        ns,
        "\tif (!mnt->mnt.mnt_root || IS_ERR(mnt->mnt.mnt_root)) {\n"
        "\t\tmntput(&mnt->mnt);\n"
        "\t\tunlock_mount_hash();\n"
        "\t\treturn vfsmnt;\n"
        "\t}",
        "\tif (!mnt->mnt.mnt_root || IS_ERR(mnt->mnt.mnt_root)) {\n"
        "\t\tunlock_mount_hash();\n"
        "\t\tmntput(&mnt->mnt);\n"
        "\t\tif (vfsmnt != &mnt->mnt && vfsmnt->mnt_root && !IS_ERR(vfsmnt->mnt_root)) {\n"
        "\t\t\tmntget(vfsmnt);\n"
        "\t\t\tdget(vfsmnt->mnt_root);\n"
        "\t\t\treturn vfsmnt;\n"
        "\t\t}\n"
        "\t\treturn NULL;\n"
        "\t}",
        "fs/namespace.c susfs_get_non_sus_vfsmnt unlock+refcount",
    )
    ns, c_helper = replace_once(
        ns,
        "/* - To retrieve the non sus vfsmount from vfsmount, takes a reference on &mnt->mnt and mnt->mnt.mnt_root */",
        "/* - Fast-path check for fs/statfs.c without pulling mount.h into genksyms CRC */\n"
        "bool susfs_is_mnt_id_ksu(struct vfsmount *vfsmnt) {\n"
        "\treturn real_mount(vfsmnt)->mnt_id >= DEFAULT_KSU_MNT_ID;\n"
        "}\n\n"
        "/* - To retrieve the non sus vfsmount from vfsmount, takes a reference on &mnt->mnt and mnt->mnt.mnt_root */",
        "fs/namespace.c add susfs_is_mnt_id_ksu helper",
    )
    if c or c_helper:
        ns_p.write_text(ns, encoding="utf-8")

    sf_p = tree / "fs/statfs.c"
    sf = sf_p.read_text(encoding="utf-8")
    # Do NOT include "mount.h" in fs/statfs.c: it expands struct mount/vfsmount
    # for genksyms and alters the exported vfs_statfs symbol CRC (breaks GKI ABI gate!).
    sf, c2 = replace_once(
        sf,
        "extern struct vfsmount *susfs_get_non_sus_vfsmnt_from_vfsmnt(struct vfsmount *vfsmnt);",
        "extern bool susfs_is_mnt_id_ksu(struct vfsmount *vfsmnt);\n"
        "extern struct vfsmount *susfs_get_non_sus_vfsmnt_from_vfsmnt(struct vfsmount *vfsmnt);",
        "fs/statfs.c extern susfs_is_mnt_id_ksu()",
    )
    if c2:
        sf_p.write_text(sf, encoding="utf-8")
        sf = sf_p.read_text(encoding="utf-8")
    sf, c2 = replace_once(
        sf,
        "\tif (likely(susfs_is_current_proc_umounted())) {\n"
        "\t\tstruct vfsmount *no_sus_vfsmnt = NULL;\n"
        "\t\tno_sus_vfsmnt = susfs_get_non_sus_vfsmnt_from_vfsmnt(path->mnt);\n"
        "\t\tif (path->mnt == no_sus_vfsmnt) {\n"
        "\t\t\tdput(no_sus_vfsmnt->mnt_root);\n"
        "\t\t\tmntput(no_sus_vfsmnt);\n"
        "\t\t\terror = statfs_by_dentry(path->dentry, buf);\n"
        "\t\t\tif (!error)\n"
        "\t\t\t\tbuf->f_flags = calculate_f_flags(path->mnt);\n"
        "\t\t\treturn error;\n"
        "\t\t}",
        "\tif (likely(susfs_is_current_proc_umounted()) &&\n"
        "\t    susfs_is_mnt_id_ksu(path->mnt)) {\n"
        "\t\tstruct vfsmount *no_sus_vfsmnt = susfs_get_non_sus_vfsmnt_from_vfsmnt(path->mnt);\n"
        "\t\tif (!no_sus_vfsmnt || path->mnt == no_sus_vfsmnt) {\n"
        "\t\t\tif (no_sus_vfsmnt) {\n"
        "\t\t\t\tdput(no_sus_vfsmnt->mnt_root);\n"
        "\t\t\t\tmntput(no_sus_vfsmnt);\n"
        "\t\t\t}\n"
        "\t\t\terror = statfs_by_dentry(path->dentry, buf);\n"
        "\t\t\tif (!error)\n"
        "\t\t\t\tbuf->f_flags = calculate_f_flags(path->mnt);\n"
        "\t\t\treturn error;\n"
        "\t\t}",
        "fs/statfs.c fast-skip + NULL check on susfs_get_non_sus_vfsmnt",
    )
    if c2:
        sf_p.write_text(sf, encoding="utf-8")

    # 5th-audit (VFS/refcount): clone_mnt() copies mnt_flags verbatim, so a
    # mount cloned from an unshared KSU mount via alloc_vfsmnt() (fresh ida
    # id) inherits VFSMOUNT_MNT_FLAGS_KSU_UNSHARED_MNT and mnt_free_id()
    # then leaks its ida id. Conversely the unshared alloc path only sets
    # the bit later in clone_mnt(), so the out_free: path (group-id alloc
    # failure before the copy) reaches mnt_free_id() with the bit clear and
    # ida_free()s old->mnt_id -- another mount's live id. Fix both ends:
    # set the bit in the unshared allocator, clear it on the flags copy
    # (the existing conditional re-set below restores it for real unshares).
    ns, c = replace_in_function(
        ns,
        r"static struct mount \*susfs_alloc_unshare_ksu_vfsmnt",
        "\tif (mnt) {\n"
        "\t\tmnt->mnt_id = old_mnt_id;\n",
        "\tif (mnt) {\n"
        "\t\tmnt->mnt_id = old_mnt_id;\n"
        "\t\tmnt->mnt.mnt_flags |= VFSMOUNT_MNT_FLAGS_KSU_UNSHARED_MNT;\n",
        "fs/namespace.c set KSU_UNSHARED flag in unshare allocator",
    )
    if c:
        ns_p.write_text(ns, encoding="utf-8")
    ns, c = replace_once(
        ns,
        "\tmnt->mnt.mnt_flags = old->mnt.mnt_flags;\n"
        "\tmnt->mnt.mnt_flags &= ~(MNT_WRITE_HOLD|MNT_MARKED|MNT_INTERNAL|MNT_UMOUNT);\n",
        "\tmnt->mnt.mnt_flags = old->mnt.mnt_flags;\n"
        "\tmnt->mnt.mnt_flags &= ~(MNT_WRITE_HOLD|MNT_MARKED|MNT_INTERNAL|MNT_UMOUNT);\n"
        "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
        "\tmnt->mnt.mnt_flags &= ~VFSMOUNT_MNT_FLAGS_KSU_UNSHARED_MNT;\n"
        "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n",
        "fs/namespace.c clear copied KSU_UNSHARED flag in clone_mnt",
    )
    if c:
        ns_p.write_text(ns, encoding="utf-8")


def patch_namei(tree: pathlib.Path) -> None:
    p = tree / "fs/namei.c"
    t = p.read_text(encoding="utf-8")
    changed = False

    t, c = replace_once(
        t,
        "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n"
        "extern __attribute__((hot)) bool susfs_is_inode_sus_path(struct inode *inode);\n"
        "extern const struct qstr susfs_fake_qstr_name;\n"
        "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_PATH",
        "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n"
        "extern struct static_key_false susfs_has_sus_path;\n"
        "extern __attribute__((hot)) bool susfs_is_inode_sus_path(struct inode *inode);\n"
        "extern const struct qstr susfs_fake_qstr_name;\n"
        "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_PATH",
        "fs/namei.c extern susfs_has_sus_path",
    )
    changed |= c

    # Unconditional dput in lookup_one_qstr_excl and __lookup_slow
    t, c = replace_exact_count(
        t,
        "\t\tif (!(flags & LOOKUP_RCU))\n"
        "\t\t\tdput(dentry);\n",
        "\t\tdput(dentry);\n",
        2,
        "fs/namei.c unconditional dput in lookup_one_qstr_excl/__lookup_slow",
    )
    changed |= c

    # lookup_fast RCU: single d_backing_inode + d_seq check + drop bogus d_lookup_done
    t, c = replace_once(
        t,
        "\t\tif (is_nd_state_lookup_last_and_open_last && dentry && !IS_ERR(dentry) && dentry->d_inode &&\n"
        "\t\t\tsusfs_is_inode_sus_path(dentry->d_inode))\n"
        "\t\t{\n"
        "\t\t\tif (d_in_lookup(dentry))\n"
        "\t\t\t\td_lookup_done(dentry);\n"
        "\t\t\t// no dput() here, __d_lookup_rcu() does not take the dentry->d_lockref.count\n"
        "\t\t\tdentry = NULL;\n"
        "\t\t}",
        "\t\tif (static_branch_unlikely(&susfs_has_sus_path) &&\n"
        "\t\t    is_nd_state_lookup_last_and_open_last && dentry && !IS_ERR(dentry)) {\n"
        "\t\t\tstruct inode *sus_inode = d_backing_inode(dentry);\n"
        "\t\t\tif (unlikely(read_seqcount_retry(&dentry->d_seq, seq)))\n"
        "\t\t\t\treturn ERR_PTR(-ECHILD);\n"
        "\t\t\tif (sus_inode && susfs_is_inode_sus_path(sus_inode))\n"
        "\t\t\t\tdentry = NULL;\n"
        "\t\t}",
        "fs/namei.c lookup_fast RCU single inode read + d_seq",
    )
    changed |= c

    # lookup_fast non-RCU: gate behind susfs_has_sus_path + drop dead d_lookup_done
    t, c = replace_once(
        t,
        "\t\tif (is_nd_state_lookup_last_and_open_last && dentry && !IS_ERR(dentry) && dentry->d_inode &&\n"
        "\t\t\tsusfs_is_inode_sus_path(dentry->d_inode))\n"
        "\t\t{\n"
        "\t\t\tif (d_in_lookup(dentry))\n"
        "\t\t\t\td_lookup_done(dentry);\n"
        "\t\t\tdput(dentry);\n"
        "\t\t\tdentry = NULL;\n"
        "\t\t}",
        "\t\tif (static_branch_unlikely(&susfs_has_sus_path) &&\n"
        "\t\t    is_nd_state_lookup_last_and_open_last && dentry && !IS_ERR(dentry)) {\n"
        "\t\t\tstruct inode *sus_inode = d_backing_inode(dentry);\n"
        "\t\t\tif (sus_inode && susfs_is_inode_sus_path(sus_inode)) {\n"
        "\t\t\t\tdput(dentry);\n"
        "\t\t\t\tdentry = NULL;\n"
        "\t\t\t}\n"
        "\t\t}",
        "fs/namei.c lookup_fast non-RCU static_key",
    )
    changed |= c

    # link_path_walk: gate behind susfs_has_sus_path + READ_ONCE(nd->inode)
    t, c = replace_once(
        t,
        "\t\tstruct dentry *dentry = nd->path.dentry;\n"
        "\n"
        "\t\tif (dentry->d_inode && susfs_is_inode_sus_path(dentry->d_inode)) {\n"
        "\t\t\t// - No need to dput() here\n"
        "\t\t\t// - return -ENOENT here since it is walking the sub path of sus path\n"
        "\t\t\treturn -ENOENT;\n"
        "\t\t}",
        "\t\tif (static_branch_unlikely(&susfs_has_sus_path)) {\n"
        "\t\t\tstruct inode *sus_inode = READ_ONCE(nd->inode);\n"
        "\t\t\tif (sus_inode && susfs_is_inode_sus_path(sus_inode))\n"
        "\t\t\t\treturn -ENOENT;\n"
        "\t\t}",
        "fs/namei.c link_path_walk READ_ONCE(nd->inode) + static_key",
    )
    changed |= c

    # path_openat: no sleeping in LOOKUP_RCU + guard FMODE_OPENED/CREATED
    t, c = replace_once(
        t,
        "\t\tif (!error && !is_nd_state_root_preset &&\n"
        "\t\t\tSUSFS_IS_INODE_OPEN_REDIRECT_WITHOUT_UID_CHECK(nd->path.dentry->d_inode))\n"
        "\t\t{\n"
        "\t\t\tfake_filename = susfs_open_redirect_spoof_do_sys_openat(nd->path.dentry->d_inode);\n"
        "\t\t\tif (fake_filename && !IS_ERR(fake_filename)) {\n"
        "\t\t\t\tconst char *new_s = NULL;\n"
        "\t\t\t\tterminate_walk(nd);\n"
        "\t\t\t\trestore_nameidata();\n"
        "\t\t\t\tset_nameidata(nd, old_dfd, fake_filename, NULL);\n"
        "\t\t\t\tnew_s = path_init(nd, flags);\n"
        "\t\t\t\twhile (!(error = link_path_walk(new_s, nd)) &&\n"
        "\t\t\t\t       (new_s = open_last_lookups(nd, file, op)) != NULL)\n"
        "\t\t\t\t\t;\n"
        "\t\t\t}\n"
        "\t\t}",
        "\t\tif (!error && !is_nd_state_root_preset &&\n"
        "\t\t    !(file->f_mode & (FMODE_OPENED | FMODE_CREATED))) {\n"
        "\t\t\tstruct inode *orig_inode = READ_ONCE(nd->inode);\n"
        "\t\t\tif (orig_inode &&\n"
        "\t\t\t    SUSFS_IS_INODE_OPEN_REDIRECT_WITHOUT_UID_CHECK(orig_inode)) {\n"
        "\t\t\t\tif (nd->flags & LOOKUP_RCU) {\n"
        "\t\t\t\t\terror = -ECHILD;\n"
        "\t\t\t\t\tgoto skip_open_redirect;\n"
        "\t\t\t\t}\n"
        "\t\t\t\tfake_filename = susfs_open_redirect_spoof_do_sys_openat(orig_inode);\n"
        "\t\t\t\tif (fake_filename && !IS_ERR(fake_filename)) {\n"
        "\t\t\t\t\tconst char *new_s = NULL;\n"
        "\t\t\t\t\tterminate_walk(nd);\n"
        "\t\t\t\t\trestore_nameidata();\n"
        "\t\t\t\t\tset_nameidata(nd, old_dfd, fake_filename, NULL);\n"
        "\t\t\t\t\tnew_s = path_init(nd, flags);\n"
        "\t\t\t\t\twhile (!(error = link_path_walk(new_s, nd)) &&\n"
        "\t\t\t\t\t       (new_s = open_last_lookups(nd, file, op)) != NULL)\n"
        "\t\t\t\t\t\t;\n"
        "\t\t\t\t}\n"
        "\t\t\t}\n"
        "\t\t}\n"
        "skip_open_redirect:",
        "fs/namei.c path_openat RCU sleep + FMODE_OPENED guard",
    )
    changed |= c

    # vfs_readlink: match byte-count return value (>= 0)
    t, c = replace_once(
        t,
        "\t\t\tif (SUSFS_IS_INODE_OPEN_REDIRECT(inode)) {\n"
        "\t\t\t\tres = susfs_open_redirect_spoof_vfs_readlink(inode, buffer, buflen);\n"
        "\t\t\t\tif (!res)\n"
        "\t\t\t\t\treturn res;\n"
        "\t\t\t}",
        "\t\t\tif (SUSFS_IS_INODE_OPEN_REDIRECT(inode)) {\n"
        "\t\t\t\tres = susfs_open_redirect_spoof_vfs_readlink(inode, buffer, buflen);\n"
        "\t\t\t\tif (res >= 0)\n"
        "\t\t\t\t\treturn res;\n"
        "\t\t\t}",
        "fs/namei.c vfs_readlink custom op res >= 0",
    )
    changed |= c

    t, c = replace_once(
        t,
        "\tif (SUSFS_IS_INODE_OPEN_REDIRECT(inode)) {\n"
        "\t\tres = susfs_open_redirect_spoof_vfs_readlink(inode, buffer, buflen);\n"
        "\t\tif (!res) {\n"
        "\t\t\tdo_delayed_call(&done);\n"
        "\t\t\treturn res;\n"
        "\t\t}\n"
        "\t}",
        "\tif (SUSFS_IS_INODE_OPEN_REDIRECT(inode)) {\n"
        "\t\tres = susfs_open_redirect_spoof_vfs_readlink(inode, buffer, buflen);\n"
        "\t\tif (res >= 0) {\n"
        "\t\t\tdo_delayed_call(&done);\n"
        "\t\t\treturn res;\n"
        "\t\t}\n"
        "\t}",
        "fs/namei.c vfs_readlink default op res >= 0",
    )
    changed |= c

    # Remaining sus-path sites missed by earlier rounds: gate behind
    # susfs_has_sus_path and read d_inode once (all slow paths, refs held;
    # behaviour unchanged when the key is enabled). lookup_dcache() runs on
    # every dcache lookup, so the gate matters there most.
    for old, new, label in [
        (
            "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n"
            "\tif (dentry && !IS_ERR(dentry) && dentry->d_inode && susfs_is_inode_sus_path(dentry->d_inode)) {\n"
            "\t\tif (d_in_lookup(dentry))\n"
            "\t\t\td_lookup_done(dentry);\n"
            "\t\tdput(dentry);\n"
            "\t\treturn NULL;\n"
            "\t}\n"
            "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_PATH",
            "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n"
            "\tif (static_branch_unlikely(&susfs_has_sus_path) && dentry && !IS_ERR(dentry)) {\n"
            "\t\tstruct inode *sus_inode = d_backing_inode(dentry);\n"
            "\t\tif (sus_inode && susfs_is_inode_sus_path(sus_inode)) {\n"
            "\t\t\tif (d_in_lookup(dentry))\n"
            "\t\t\t\td_lookup_done(dentry);\n"
            "\t\t\tdput(dentry);\n"
            "\t\t\treturn NULL;\n"
            "\t\t}\n"
            "\t}\n"
            "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_PATH",
            "fs/namei.c lookup_dcache static_key gate + single inode read",
        ),
        (
            "\tif (unlikely(dentry) && !IS_ERR(dentry) && dentry->d_inode && !found_sus_path && susfs_is_inode_sus_path(dentry->d_inode)) {\n"
            "\t\tif (d_in_lookup(dentry))\n"
            "\t\t\td_lookup_done(dentry);\n"
            "\t\tdput(dentry);\n"
            "\t\tdentry = d_alloc(base, &susfs_fake_qstr_name);\n"
            "\t\tfound_sus_path = true;\n"
            "\t\tgoto retry;\n"
            "\t}",
            "\tif (static_branch_unlikely(&susfs_has_sus_path) && unlikely(dentry) && !IS_ERR(dentry) && !found_sus_path) {\n"
            "\t\tstruct inode *sus_inode = d_backing_inode(dentry);\n"
            "\t\tif (sus_inode && susfs_is_inode_sus_path(sus_inode)) {\n"
            "\t\t\tif (d_in_lookup(dentry))\n"
            "\t\t\t\td_lookup_done(dentry);\n"
            "\t\t\tdput(dentry);\n"
            "\t\t\tdentry = d_alloc(base, &susfs_fake_qstr_name);\n"
            "\t\t\tfound_sus_path = true;\n"
            "\t\t\tgoto retry;\n"
            "\t\t}\n"
            "\t}",
            "fs/namei.c lookup_one_qstr_excl static_key gate + single inode read",
        ),
        (
            "\tif (is_nd_flags_lookup_last && !found_sus_path && dentry && !IS_ERR(dentry) && dentry->d_inode &&\n"
            "\t\tsusfs_is_inode_sus_path(dentry->d_inode))\n"
            "\t{\n"
            "\t\tif (d_in_lookup(dentry))\n"
            "\t\t\td_lookup_done(dentry);\n"
            "\t\tdput(dentry);\n"
            "\t\tdentry = d_alloc_parallel(dir, &susfs_fake_qstr_name, &wq);\n"
            "\t\tfound_sus_path = true;\n"
            "\t\tgoto retry;\n"
            "\t}",
            "\tif (static_branch_unlikely(&susfs_has_sus_path) && is_nd_flags_lookup_last && !found_sus_path && dentry && !IS_ERR(dentry)) {\n"
            "\t\tstruct inode *sus_inode = d_backing_inode(dentry);\n"
            "\t\tif (sus_inode && susfs_is_inode_sus_path(sus_inode)) {\n"
            "\t\t\tif (d_in_lookup(dentry))\n"
            "\t\t\t\td_lookup_done(dentry);\n"
            "\t\t\tdput(dentry);\n"
            "\t\t\tdentry = d_alloc_parallel(dir, &susfs_fake_qstr_name, &wq);\n"
            "\t\t\tfound_sus_path = true;\n"
            "\t\t\tgoto retry;\n"
            "\t\t}\n"
            "\t}",
            "fs/namei.c __lookup_slow static_key gate + single inode read",
        ),
        (
            "\tif (is_nd_state_open_last && dentry && !IS_ERR(dentry) && dentry->d_inode &&\n"
            "\t\tsusfs_is_inode_sus_path(dentry->d_inode))\n"
            "\t{\n"
            "\t\tif (d_in_lookup(dentry))\n"
            "\t\t\td_lookup_done(dentry);\n"
            "\t\tdput(dentry);\n"
            "\t\tdentry = NULL;\n"
            "\t\tfound_sus_path = true;\n"
            "\t}",
            "\tif (static_branch_unlikely(&susfs_has_sus_path) && is_nd_state_open_last && dentry && !IS_ERR(dentry)) {\n"
            "\t\tstruct inode *sus_inode = d_backing_inode(dentry);\n"
            "\t\tif (sus_inode && susfs_is_inode_sus_path(sus_inode)) {\n"
            "\t\t\tif (d_in_lookup(dentry))\n"
            "\t\t\t\td_lookup_done(dentry);\n"
            "\t\t\tdput(dentry);\n"
            "\t\t\tdentry = NULL;\n"
            "\t\t\tfound_sus_path = true;\n"
            "\t\t}\n"
            "\t}",
            "fs/namei.c open_last_lookups static_key gate + single inode read",
        ),
    ]:
        t, c = replace_once(t, old, new, label)
        changed |= c

    if changed:
        p.write_text(t, encoding="utf-8")


def patch_readdir(tree: pathlib.Path) -> None:
    p = tree / "fs/readdir.c"
    t = p.read_text(encoding="utf-8")
    changed = False

    t, c = replace_once(
        t,
        "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n"
        "extern __attribute__((hot)) bool susfs_is_inode_sus_path(struct inode *inode);\n"
        "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_PATH",
        "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n"
        "extern struct static_key_false susfs_has_sus_path;\n"
        "extern __attribute__((hot)) bool susfs_is_inode_sus_path(struct inode *inode);\n"
        "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_PATH",
        "fs/readdir.c extern susfs_has_sus_path",
    )
    changed |= c

    old_block = (
        "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n"
        "\tinode = ilookup(buf->sb, ino);\n"
        "\tif (!inode) {\n"
        "\t\tgoto orig_flow;\n"
        "\t}\n"
        "\tif (susfs_is_inode_sus_path(inode)) {\n"
        "\t\tiput(inode);\n"
        "\t\treturn 0;\n"
        "\t}\n"
        "\tiput(inode);\n"
        "orig_flow:\n"
        "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_PATH"
    )
    new_block = (
        "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n"
        "\tif (static_branch_unlikely(&susfs_has_sus_path) &&\n"
        "\t    !(namlen <= 2 && name[0] == '.' && (namlen == 1 || name[1] == '.'))) {\n"
        "\t\tinode = ilookup(buf->sb, ino);\n"
        "\t\tif (inode) {\n"
        "\t\t\tif (susfs_is_inode_sus_path(inode)) {\n"
        "\t\t\t\tiput(inode);\n"
        "\t\t\t\treturn 0;\n"
        "\t\t\t}\n"
        "\t\t\tiput(inode);\n"
        "\t\t}\n"
        "\t}\n"
        "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_PATH"
    )
    t, c = replace_exact_count(t, old_block, new_block, 5, "fs/readdir.c gate ilookup with static_key + skip dot")
    changed |= c

    if changed:
        p.write_text(t, encoding="utf-8")


def patch_task_mmu(tree: pathlib.Path) -> None:
    p = tree / "fs/proc/task_mmu.c"
    t = p.read_text(encoding="utf-8")
    t, c = replace_once(
        t,
        "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
        "\t\tsusfs_sus_kstat_spoof_show_map_vma(inode, &dev, &ino);\n"
        "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_KSTAT",
        "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
        "\t\tif (unlikely(susfs_is_current_app_uid()))\n"
        "\t\t\tsusfs_sus_kstat_spoof_show_map_vma(inode, &dev, &ino);\n"
        "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_KSTAT",
        "fs/proc/task_mmu.c gate show_map_vma kstat spoof to app UIDs",
    )
    if c:
        p.write_text(t, encoding="utf-8")


def patch_selinux(tree: pathlib.Path) -> None:
    # 1. status.c: remove sequence-skipping early returns (broken seqlock)
    st_p = tree / "security/selinux/status.c"
    st = st_p.read_text(encoding="utf-8")
    c_any = False
    st, c = replace_once(
        st,
        "#ifdef CONFIG_KSU_SUSFS\n"
        "\t\tif (susfs_is_current_ksu_domain()) {\n"
        "\t\t\tsmp_wmb();\n"
        "\t\t\tstatus->enforcing = enforcing;\n"
        "\t\t\tsmp_wmb();\n"
        "\t\t\tmutex_unlock(&state->status_lock);\n"
        "\t\t\treturn;\n"
        "\t\t}\n"
        "#endif // #ifdef CONFIG_KSU_SUSFS\n",
        "",
        "security/selinux/status.c remove broken setenforce seqlock bypass",
    )
    c_any |= c
    st, c = replace_once(
        st,
        "#ifdef CONFIG_KSU_SUSFS\n"
        "\t\tif (susfs_is_current_ksu_domain()) {\n"
        "\t\t\tsmp_wmb();\n"
        "\t\t\tstatus->policyload = seqno;\n"
        "\t\t\tstatus->deny_unknown = !security_get_allow_unknown(state);\n"
        "\t\t\tsmp_wmb();\n"
        "\t\t\tmutex_unlock(&state->status_lock);\n"
        "\t\t\treturn;\n"
        "\t\t}\n"
        "#endif // #ifdef CONFIG_KSU_SUSFS\n",
        "",
        "security/selinux/status.c remove broken policyload seqlock bypass",
    )
    c_any |= c
    if c_any:
        st_p.write_text(st, encoding="utf-8")

    # 2. ss/services.c: restore scontext2 on -ESTALE + flip likely->unlikely
    sv_p = tree / "security/selinux/ss/services.c"
    sv = sv_p.read_text(encoding="utf-8")
    c_any = False
    # The identical -ESTALE retry block exists TWICE after the SUSFS patch:
    # in stock security_context_to_sid_core() and in SUSFS's copy
    # susfs_security_context_to_sid_core(). Both parse a scontext2 buffer
    # that string_to_context_struct() NUL-mutates, so both copies need the
    # restore (same locals: scontext/scontext_len/scontext2). Anchor on 2.
    sv, c = replace_exact_count(
        sv,
        "\t\tcontext_destroy(&context);\n"
        "\t\tgoto retry;",
        "\t\tcontext_destroy(&context);\n"
        "\t\tmemcpy(scontext2, scontext, scontext_len);\n"
        "\t\tscontext2[scontext_len] = '\\0';\n"
        "\t\tgoto retry;",
        2,
        "security/selinux/ss/services.c restore scontext2 on -ESTALE",
    )
    c_any |= c
    sv, c = replace_once(
        sv,
        "\t\tif (likely(susfs_is_sus_type_rcu(typdatum->value)))",
        "\t\tif (unlikely(susfs_is_sus_type_rcu(typdatum->value)))",
        "security/selinux/ss/services.c fix inverted likely()",
    )
    c_any |= c
    if c_any:
        sv_p.write_text(sv, encoding="utf-8")

    # 3. avc.c: static_branch_unlikely + guard susfs_ksu_sid != 0
    avc_p = tree / "security/selinux/avc.c"
    avc = avc_p.read_text(encoding="utf-8")
    avc, c = replace_once(
        avc,
        "\tif (static_branch_likely(&susfs_is_avc_log_spoofing_enabled)) {\n"
        "\t\tif (unlikely(sad->tsid == susfs_ksu_sid)) {",
        "\tif (static_branch_unlikely(&susfs_is_avc_log_spoofing_enabled)) {\n"
        "\t\tif (unlikely(susfs_ksu_sid && sad->tsid == susfs_ksu_sid)) {",
        "security/selinux/avc.c guard susfs_ksu_sid != 0 + unlikely",
    )
    if c:
        avc_p.write_text(avc, encoding="utf-8")

    # 4. selinuxfs.c: fake_status acquire + check before status_page + READ_ONCE
    sfs_p = tree / "security/selinux/selinuxfs.c"
    sfs = sfs_p.read_text(encoding="utf-8")
    c_any = False
    sfs, c = replace_once(
        sfs,
        "\tstruct selinux_fs_info *fsi = file_inode(filp)->i_sb->s_fs_info;\n"
        "\tstruct page    *status = selinux_kernel_status_page(fsi->state);\n"
        "\n"
        "#ifdef CONFIG_KSU_SUSFS\n"
        "\tif (likely(current_uid().val >= 10000 && ksu_selinux_hide_running)) {\n"
        "\t\tvoid *data = fake_status;\n"
        "\t\tif (data) {\n"
        "\t\t\tfilp->private_data = data;\n"
        "\t\t\treturn 0;\n"
        "\t\t}\n"
        "\t}\n"
        "#endif // #ifdef CONFIG_KSU_SUSFS",
        "\tstruct selinux_fs_info *fsi = file_inode(filp)->i_sb->s_fs_info;\n"
        "\tstruct page    *status;\n"
        "\n"
        "#ifdef CONFIG_KSU_SUSFS\n"
        "\tif (READ_ONCE(ksu_selinux_hide_running) && current_uid().val >= 10000) {\n"
        "\t\tvoid *data = smp_load_acquire(&fake_status);\n"
        "\t\tif (data) {\n"
        "\t\t\tfilp->private_data = data;\n"
        "\t\t\treturn 0;\n"
        "\t\t}\n"
        "\t}\n"
        "#endif // #ifdef CONFIG_KSU_SUSFS\n"
        "\tstatus = selinux_kernel_status_page(fsi->state);",
        "security/selinux/selinuxfs.c fake_status acquire before status_page",
    )
    c_any |= c
    sfs, c = replace_exact_count(
        sfs,
        "likely(current_uid().val >= 10000 && ksu_selinux_hide_running)",
        "READ_ONCE(ksu_selinux_hide_running) && current_uid().val >= 10000",
        2,
        "security/selinux/selinuxfs.c READ_ONCE(ksu_selinux_hide_running)",
    )
    c_any |= c
    if c_any:
        sfs_p.write_text(sfs, encoding="utf-8")

    # 5. hooks.c: scoped size > 0 guard + READ_ONCE ordering
    hk_p = tree / "security/selinux/hooks.c"
    hk = hk_p.read_text(encoding="utf-8")
    c_any = False
    hk, c = replace_in_function(
        hk,
        "static int susfs_selinux_inode_setxattr",
        "\t\t\tif (value) {\n"
        "\t\t\t\tconst char *str = value;\n"
        "\n"
        "\t\t\t\tif (str[size - 1] == '\\0')\n"
        "\t\t\t\t\taudit_size = size - 1;\n"
        "\t\t\t\telse\n"
        "\t\t\t\t\taudit_size = size;\n"
        "\t\t\t} else {",
        "\t\t\tif (value && size) {\n"
        "\t\t\t\tconst char *str = value;\n"
        "\n"
        "\t\t\t\tif (str[size - 1] == '\\0')\n"
        "\t\t\t\t\taudit_size = size - 1;\n"
        "\t\t\t\telse\n"
        "\t\t\t\t\taudit_size = size;\n"
        "\t\t\t} else {",
        "security/selinux/hooks.c susfs setxattr size>0 guard",
    )
    c_any |= c
    hk, c = replace_exact_count(
        hk,
        "likely(current_uid().val >= 10000 && ksu_selinux_hide_running)",
        "READ_ONCE(ksu_selinux_hide_running) && current_uid().val >= 10000",
        2,
        "security/selinux/hooks.c inode_setxattr READ_ONCE",
    )
    c_any |= c
    hk, c = replace_once(
        hk,
        "\tif ((likely(!strcmp(name, \"current\") &&\n"
        "\t\t\t\tcurrent_uid().val >= 10000 &&\n"
        "\t\t\t\tksu_selinux_hide_running)))",
        "\tif (READ_ONCE(ksu_selinux_hide_running) &&\n"
        "\t    current_uid().val >= 10000 &&\n"
        "\t    !strcmp(name, \"current\"))",
        "security/selinux/hooks.c setprocattr READ_ONCE + fast order",
    )
    c_any |= c
    if c_any:
        hk_p.write_text(hk, encoding="utf-8")


def patch_susfs_c(tree: pathlib.Path) -> None:
    p = tree / "fs/susfs.c"
    t = p.read_text(encoding="utf-8")
    changed = False

    # 1. Fix SUSFS_LOG* macros + add *_RL no-ops in #else so ENABLE_LOG=n compiles
    t, c = replace_once(
        t,
        "#ifdef CONFIG_KSU_SUSFS_ENABLE_LOG\n"
        "DEFINE_STATIC_KEY_TRUE(susfs_is_log_enabled);\n"
        "#define SUSFS_LOGI(fmt, ...) if (static_branch_likely(&susfs_is_log_enabled)) pr_info(\"susfs:[%u][%d][%s] \" fmt, current_uid().val, current->pid, __func__, ##__VA_ARGS__)\n"
        "#define SUSFS_LOGE(fmt, ...) if (static_branch_likely(&susfs_is_log_enabled)) pr_err(\"susfs:[%u][%d][%s]\" fmt, current_uid().val, current->pid, __func__, ##__VA_ARGS__)\n"
        "#define SUSFS_LOGI_RL(fmt, ...) if (static_branch_likely(&susfs_is_log_enabled)) pr_info_ratelimited(\"susfs:[%u][%d][%s] \" fmt, current_uid().val, current->pid, __func__, ##__VA_ARGS__)\n"
        "#define SUSFS_LOGE_RL(fmt, ...) if (static_branch_likely(&susfs_is_log_enabled)) pr_err_ratelimited(\"susfs:[%u][%d][%s]\" fmt, current_uid().val, current->pid, __func__, ##__VA_ARGS__)\n"
        "#else\n"
        "#define SUSFS_LOGI(fmt, ...) \n"
        "#define SUSFS_LOGE(fmt, ...) \n"
        "#endif",
        "#ifdef CONFIG_KSU_SUSFS_ENABLE_LOG\n"
        "DEFINE_STATIC_KEY_TRUE(susfs_is_log_enabled);\n"
        "#define SUSFS_LOGI(fmt, ...) do { if (static_branch_likely(&susfs_is_log_enabled)) pr_info(\"susfs:[%u][%d][%s] \" fmt, current_uid().val, current->pid, __func__, ##__VA_ARGS__); } while (0)\n"
        "#define SUSFS_LOGE(fmt, ...) do { if (static_branch_likely(&susfs_is_log_enabled)) pr_err(\"susfs:[%u][%d][%s]\" fmt, current_uid().val, current->pid, __func__, ##__VA_ARGS__); } while (0)\n"
        "#define SUSFS_LOGI_RL(fmt, ...) do { if (static_branch_likely(&susfs_is_log_enabled)) pr_info_ratelimited(\"susfs:[%u][%d][%s] \" fmt, current_uid().val, current->pid, __func__, ##__VA_ARGS__); } while (0)\n"
        "#define SUSFS_LOGE_RL(fmt, ...) do { if (static_branch_likely(&susfs_is_log_enabled)) pr_err_ratelimited(\"susfs:[%u][%d][%s]\" fmt, current_uid().val, current->pid, __func__, ##__VA_ARGS__); } while (0)\n"
        "#else\n"
        "#define SUSFS_LOGI(fmt, ...) do { } while (0)\n"
        "#define SUSFS_LOGE(fmt, ...) do { } while (0)\n"
        "#define SUSFS_LOGI_RL(fmt, ...) do { } while (0)\n"
        "#define SUSFS_LOGE_RL(fmt, ...) do { } while (0)\n"
        "#endif",
        "fs/susfs.c fix SUSFS_LOG* do-while and _RL #else",
    )
    changed |= c

    # 2. Shrink oversized static hash tables (~744 KiB .bss saved)
    t, c = replace_once(
        t,
        "static DEFINE_HASHTABLE(SUS_AVD_ALLOWED_HLIST, 16);",
        "static DEFINE_HASHTABLE(SUS_AVD_ALLOWED_HLIST, 10);",
        "fs/susfs.c shrink SUS_AVD_ALLOWED_HLIST 16->10",
    )
    changed |= c
    t, c = replace_once(
        t,
        "static DEFINE_HASHTABLE(SUS_KSTAT_HLIST, 14);",
        "static DEFINE_HASHTABLE(SUS_KSTAT_HLIST, 10);",
        "fs/susfs.c shrink SUS_KSTAT_HLIST 14->10",
    )
    changed |= c
    t, c = replace_once(
        t,
        "static DEFINE_HASHTABLE(OPEN_REDIRECT_HLIST, 14);",
        "static DEFINE_HASHTABLE(OPEN_REDIRECT_HLIST, 10);",
        "fs/susfs.c shrink OPEN_REDIRECT_HLIST 14->10",
    )
    changed |= c

    # 3. GFP_ATOMIC -> GFP_KERNEL under mutex
    t, c = replace_in_function(
        t,
        "int susfs_add_sus_avd_allowed_by_type",
        "entry = kzalloc(sizeof(*entry), GFP_ATOMIC);",
        "entry = kzalloc(sizeof(*entry), GFP_KERNEL);",
        "fs/susfs.c GFP_KERNEL under mutex",
    )
    changed |= c

    # 4. DEFINE_STATIC_KEY_FALSE(susfs_has_sus_path) + enable on add_sus_path / loop
    t, c = replace_once(
        t,
        "/* sus_path */\n"
        "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n"
        "DEFINE_STATIC_SRCU(susfs_srcu_sus_path_loop);",
        "/* sus_path */\n"
        "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n"
        "DEFINE_STATIC_KEY_FALSE(susfs_has_sus_path);\n"
        "DEFINE_STATIC_SRCU(susfs_srcu_sus_path_loop);",
        "fs/susfs.c define susfs_has_sus_path static key",
    )
    changed |= c
    t, c = replace_once(
        t,
        "\t\tset_bit(AS_FLAGS_SUS_PATH, &fi->inode.i_mapping->flags);\n"
        "\t\tset_bit(AS_FLAGS_SUS_PATH, &inode->i_mapping->flags);\n"
        "\t\tSUSFS_LOGI(\"flagged AS_FLAGS_SUS_PATH on pathname: '%s', fi->nodeid:",
        "\t\tset_bit(AS_FLAGS_SUS_PATH, &fi->inode.i_mapping->flags);\n"
        "\t\tif (!static_key_enabled(&susfs_has_sus_path))\n"
        "\t\t\tstatic_branch_enable(&susfs_has_sus_path);\n"
        "\t\tSUSFS_LOGI(\"flagged AS_FLAGS_SUS_PATH on pathname: '%s', fi->nodeid:",
        "fs/susfs.c enable susfs_has_sus_path (fuse) + drop dup set_bit",
    )
    changed |= c
    t, c = replace_once(
        t,
        "\tset_bit(AS_FLAGS_SUS_PATH, &inode->i_mapping->flags);\n"
        "\tSUSFS_LOGI(\"flagged AS_FLAGS_SUS_PATH on pathname: '%s', ino:",
        "\tset_bit(AS_FLAGS_SUS_PATH, &inode->i_mapping->flags);\n"
        "\tif (!static_key_enabled(&susfs_has_sus_path))\n"
        "\t\tstatic_branch_enable(&susfs_has_sus_path);\n"
        "\tSUSFS_LOGI(\"flagged AS_FLAGS_SUS_PATH on pathname: '%s', ino:",
        "fs/susfs.c enable susfs_has_sus_path (non-fuse)",
    )
    changed |= c
    t, c = replace_once(
        t,
        "\tlist_add_tail_rcu(&new_list->list, &LH_SUS_PATH_LOOP);\n"
        "\tmutex_unlock(&susfs_mutex_lock_sus_path);",
        "\tlist_add_tail_rcu(&new_list->list, &LH_SUS_PATH_LOOP);\n"
        "\tif (!static_key_enabled(&susfs_has_sus_path))\n"
        "\t\tstatic_branch_enable(&susfs_has_sus_path);\n"
        "\tmutex_unlock(&susfs_mutex_lock_sus_path);",
        "fs/susfs.c enable susfs_has_sus_path (loop)",
    )
    changed |= c

    # 5. susfs_is_inode_sus_path: NULL check + fast uid < 10000 skip before modulo
    t, c = replace_once(
        t,
        "__attribute__((hot)) bool susfs_is_inode_sus_path(struct inode *inode)\n"
        "{\n"
        "\tuid_t uid = current_uid().val % 100000;\n"
        "\tstruct fuse_inode *fi = NULL;\n"
        "\n"
        "\tif (uid < 10000) {\n"
        "\t\treturn false;\n"
        "\t}",
        "__attribute__((hot)) bool susfs_is_inode_sus_path(struct inode *inode)\n"
        "{\n"
        "\tuid_t uid = current_uid().val;\n"
        "\tstruct fuse_inode *fi = NULL;\n"
        "\n"
        "\tif (unlikely(!inode) || uid < 10000)\n"
        "\t\treturn false;\n"
        "\tif (uid >= 100000) {\n"
        "\t\tuid %= 100000;\n"
        "\t\tif (uid < 10000)\n"
        "\t\t\treturn false;\n"
        "\t}",
        "fs/susfs.c susfs_is_inode_sus_path NULL + fast uid check",
    )
    changed |= c

    # 6. Guard all 4 kfree_rcu(old_bitmap, rcu) + remove double RCU grace period
    t, c = replace_exact_count(
        t,
        "\tsynchronize_rcu();\n"
        "\tkfree_rcu(old_bitmap, rcu);",
        "\tif (old_bitmap)\n"
        "\t\tkfree_rcu(old_bitmap, rcu);",
        4,
        "fs/susfs.c guard kfree_rcu(old_bitmap) + drop extra sync_rcu",
    )
    changed |= c

    # 7. Missing entry->target_ino checks in ALL 9 hash lookup functions
    hash_fixes = [
        (
            "\t\tif (entry->target_dev == target_dev &&\n"
            "\t\t\tentry->is_fuse == is_fuse)\n"
            "\t\t{\n"
            "\t\t\tSUSFS_LOGI(\"spoofing kstat for vfs_getattr_nosec",
            "\t\tif (entry->target_ino == target_ino &&\n"
            "\t\t\tentry->target_dev == target_dev &&\n"
            "\t\t\tentry->is_fuse == is_fuse)\n"
            "\t\t{\n"
            "\t\t\tSUSFS_LOGI(\"spoofing kstat for vfs_getattr_nosec",
            "fs/susfs.c target_ino in spoof_generic_fillattr",
        ),
        (
            "\t\tif (entry->target_dev == target_dev &&\n"
            "\t\t\tentry->is_fuse == is_fuse)\n"
            "\t\t{\n"
            "\t\t\tSUSFS_LOGI(\"spoofing kstat for show_map_vma",
            "\t\tif (entry->target_ino == target_ino &&\n"
            "\t\t\tentry->target_dev == target_dev &&\n"
            "\t\t\tentry->is_fuse == is_fuse)\n"
            "\t\t{\n"
            "\t\t\tSUSFS_LOGI(\"spoofing kstat for show_map_vma",
            "fs/susfs.c target_ino in spoof_show_map_vma",
        ),
        (
            "\t\tif (entry->target_dev == inode->i_sb->s_dev)\n"
            "\t\t{\n"
            "\t\t\tSUSFS_LOGI(\"spoofing kstat for vfs_statfs",
            "\t\tif (entry->target_ino == target_inode->i_ino &&\n"
            "\t\t\tentry->target_dev == inode->i_sb->s_dev &&\n"
            "\t\t\tentry->is_fuse == *is_fuse)\n"
            "\t\t{\n"
            "\t\t\tSUSFS_LOGI(\"spoofing kstat for vfs_statfs",
            "fs/susfs.c target_ino+is_fuse in spoof_vfs_statfs",
        ),
        (
            "\t\tif (entry->target_dev == *out_target_dev)\n"
            "\t\t{\n"
            "\t\t\tSUSFS_LOGI(\"spoofing kstat for inotify_fdinfo",
            "\t\tif (entry->target_ino == *out_target_ino &&\n"
            "\t\t\tentry->target_dev == *out_target_dev)\n"
            "\t\t{\n"
            "\t\t\tSUSFS_LOGI(\"spoofing kstat for inotify_fdinfo",
            "fs/susfs.c target_ino in spoof_inotify_fdinfo",
        ),
        (
            "\t\tif (entry->target_dev == target_dev)\n"
            "\t\t{\n"
            "\t\t\tSUSFS_LOGI(\"spoofing kstat for proc_fd_seq_show",
            "\t\tif (entry->target_ino == *out_target_ino &&\n"
            "\t\t\tentry->target_dev == target_dev)\n"
            "\t\t{\n"
            "\t\t\tSUSFS_LOGI(\"spoofing kstat for proc_fd_seq_show",
            "fs/susfs.c target_ino in spoof_proc_fd_seq_show",
        ),
        (
            "\t\tif (!entry->reversed_lookup_only &&\n"
            "\t\t\tentry->target_dev == inode->i_sb->s_dev)",
            "\t\tif (!entry->reversed_lookup_only &&\n"
            "\t\t\tentry->target_ino == inode->i_ino &&\n"
            "\t\t\tentry->target_dev == inode->i_sb->s_dev)",
            "fs/susfs.c target_ino in spoof_do_sys_openat",
        ),
        (
            "\t\tif (entry->reversed_lookup_only &&\n"
            "\t\t\tentry->target_dev == inode->i_sb->s_dev)\n"
            "\t\t{\n"
            "\t\t\tSUSFS_LOGI(\"spoof maps ino/dev/name",
            "\t\tif (entry->reversed_lookup_only &&\n"
            "\t\t\tentry->target_ino == inode->i_ino &&\n"
            "\t\t\tentry->target_dev == inode->i_sb->s_dev)\n"
            "\t\t{\n"
            "\t\t\tSUSFS_LOGI(\"spoof maps ino/dev/name",
            "fs/susfs.c target_ino in spoof_show_map_vma_srcu",
        ),
    ]
    for old, new, label in hash_fixes:
        t, c = replace_once(t, old, new, label)
        changed |= c

    # 8. spoof_vfs_readlink & spoof_do_proc_readlink (target_ino + buflen<=0 + return len)
    t, c = replace_once(
        t,
        "int susfs_open_redirect_spoof_vfs_readlink(struct inode *inode, char __user *buffer, int buflen) {\n"
        "\tstruct st_susfs_open_redirect_hlist *entry = NULL;\n"
        "\tint srcu_idx = srcu_read_lock(&susfs_srcu_open_redirect);\n"
        "\n"
        "\thash_for_each_possible_rcu(OPEN_REDIRECT_HLIST, entry, node, inode->i_ino) {\n"
        "\t\tif (entry->reversed_lookup_only &&\n"
        "\t\t\tentry->target_dev == inode->i_sb->s_dev)\n"
        "\t\t{\n"
        "\t\t\tSUSFS_LOGI(\"spoof path '%s' to '%s'\\n\",\n"
        "\t\t\t\t\tentry->info.target_pathname, entry->info.redirected_pathname);\n"
        "\t\t\tif (strlen(entry->info.redirected_pathname) >= buflen) {\n"
        "\t\t\t\tSUSFS_LOGE(\"buflen not big enough\\n\");\n"
        "\t\t\t\tsrcu_read_unlock(&susfs_srcu_open_redirect, srcu_idx);\n"
        "\t\t\t\treturn -ENAMETOOLONG;\n"
        "\t\t\t}\n"
        "\t\t\tif (copy_to_user(buffer, entry->info.redirected_pathname, strlen(entry->info.redirected_pathname))) {\n"
        "\t\t\t\tSUSFS_LOGE(\"copy_to_user() failed\\n\");\n"
        "\t\t\t\tsrcu_read_unlock(&susfs_srcu_open_redirect, srcu_idx);\n"
        "\t\t\t\treturn -EFAULT;\n"
        "\t\t\t}\n"
        "\t\t\tsrcu_read_unlock(&susfs_srcu_open_redirect, srcu_idx);\n"
        "\t\t\treturn 0;\n"
        "\t\t}\n"
        "\t}",
        "int susfs_open_redirect_spoof_vfs_readlink(struct inode *inode, char __user *buffer, int buflen) {\n"
        "\tstruct st_susfs_open_redirect_hlist *entry = NULL;\n"
        "\tint srcu_idx;\n"
        "\n"
        "\tif (buflen <= 0)\n"
        "\t\treturn -EINVAL;\n"
        "\tsrcu_idx = srcu_read_lock(&susfs_srcu_open_redirect);\n"
        "\thash_for_each_possible_rcu(OPEN_REDIRECT_HLIST, entry, node, inode->i_ino) {\n"
        "\t\tif (entry->reversed_lookup_only &&\n"
        "\t\t\tentry->target_ino == inode->i_ino &&\n"
        "\t\t\tentry->target_dev == inode->i_sb->s_dev)\n"
        "\t\t{\n"
        "\t\t\tsize_t len = strlen(entry->info.redirected_pathname);\n"
        "\t\t\tSUSFS_LOGI(\"spoof path '%s' to '%s'\\n\",\n"
        "\t\t\t\t\tentry->info.target_pathname, entry->info.redirected_pathname);\n"
        "\t\t\tif (len >= (size_t)buflen) {\n"
        "\t\t\t\tSUSFS_LOGE(\"buflen not big enough\\n\");\n"
        "\t\t\t\tsrcu_read_unlock(&susfs_srcu_open_redirect, srcu_idx);\n"
        "\t\t\t\treturn -ENAMETOOLONG;\n"
        "\t\t\t}\n"
        "\t\t\tif (copy_to_user(buffer, entry->info.redirected_pathname, len)) {\n"
        "\t\t\t\tSUSFS_LOGE(\"copy_to_user() failed\\n\");\n"
        "\t\t\t\tsrcu_read_unlock(&susfs_srcu_open_redirect, srcu_idx);\n"
        "\t\t\t\treturn -EFAULT;\n"
        "\t\t\t}\n"
        "\t\t\tsrcu_read_unlock(&susfs_srcu_open_redirect, srcu_idx);\n"
        "\t\t\treturn (int)len;\n"
        "\t\t}\n"
        "\t}",
        "fs/susfs.c fix spoof_vfs_readlink target_ino+buflen+return len",
    )
    changed |= c

    t, c = replace_once(
        t,
        "int susfs_open_redirect_spoof_do_proc_readlink(struct inode *inode, char *tmp_buf, int buflen) {\n"
        "\tstruct st_susfs_open_redirect_hlist *entry = NULL;\n"
        "\tint srcu_idx = srcu_read_lock(&susfs_srcu_open_redirect);\n"
        "\n"
        "\thash_for_each_possible_rcu(OPEN_REDIRECT_HLIST, entry, node, inode->i_ino) {\n"
        "\t\tif (entry->reversed_lookup_only &&\n"
        "\t\t\tentry->target_dev == inode->i_sb->s_dev)\n"
        "\t\t{\n"
        "\t\t\tSUSFS_LOGI(\"spoof path '%s' to '%s'\\n\",\n"
        "\t\t\t\t\tentry->info.target_pathname, entry->info.redirected_pathname);\n"
        "\t\t\tif (strlen(entry->info.redirected_pathname) >= buflen) {\n"
        "\t\t\t\tSUSFS_LOGE(\"buflen not big enough\\n\");\n"
        "\t\t\t\tsrcu_read_unlock(&susfs_srcu_open_redirect, srcu_idx);\n"
        "\t\t\t\treturn -ENAMETOOLONG;\n"
        "\t\t\t}\n"
        "\t\t\tstrscpy(tmp_buf, entry->info.redirected_pathname, SUSFS_MAX_LEN_PATHNAME - 1);\n"
        "\t\t\tsrcu_read_unlock(&susfs_srcu_open_redirect, srcu_idx);\n"
        "\t\t\treturn 0;\n"
        "\t\t}\n"
        "\t}",
        "int susfs_open_redirect_spoof_do_proc_readlink(struct inode *inode, char *tmp_buf, int buflen) {\n"
        "\tstruct st_susfs_open_redirect_hlist *entry = NULL;\n"
        "\tint srcu_idx;\n"
        "\n"
        "\tif (buflen <= 0)\n"
        "\t\treturn -EINVAL;\n"
        "\tsrcu_idx = srcu_read_lock(&susfs_srcu_open_redirect);\n"
        "\thash_for_each_possible_rcu(OPEN_REDIRECT_HLIST, entry, node, inode->i_ino) {\n"
        "\t\tif (entry->reversed_lookup_only &&\n"
        "\t\t\tentry->target_ino == inode->i_ino &&\n"
        "\t\t\tentry->target_dev == inode->i_sb->s_dev)\n"
        "\t\t{\n"
        "\t\t\tsize_t len = strlen(entry->info.redirected_pathname);\n"
        "\t\t\tSUSFS_LOGI(\"spoof path '%s' to '%s'\\n\",\n"
        "\t\t\t\t\tentry->info.target_pathname, entry->info.redirected_pathname);\n"
        "\t\t\tif (len >= (size_t)buflen) {\n"
        "\t\t\t\tSUSFS_LOGE(\"buflen not big enough\\n\");\n"
        "\t\t\t\tsrcu_read_unlock(&susfs_srcu_open_redirect, srcu_idx);\n"
        "\t\t\t\treturn -ENAMETOOLONG;\n"
        "\t\t\t}\n"
        "\t\t\tstrscpy(tmp_buf, entry->info.redirected_pathname, min_t(size_t, (size_t)buflen, SUSFS_MAX_LEN_PATHNAME));\n"
        "\t\t\tsrcu_read_unlock(&susfs_srcu_open_redirect, srcu_idx);\n"
        "\t\t\treturn 0;\n"
        "\t\t}\n"
        "\t}",
        "fs/susfs.c fix spoof_do_proc_readlink target_ino+buflen",
    )
    changed |= c

    # 9. susfs_add_open_redirect: delete OLD reverse entry on target update
    t, c = replace_once(
        t,
        "\t\thash_for_each_possible_safe(OPEN_REDIRECT_HLIST, tmp_entry_redirected, tmp_hlist_node, node, redirected_inode->i_ino) {\n"
        "\t\t\tif (!strcmp(tmp_entry_redirected->info.target_pathname, info.redirected_pathname)) {",
        "\t\thash_for_each_possible_safe(OPEN_REDIRECT_HLIST, tmp_entry_redirected, tmp_hlist_node, node, tmp_entry_target->redirected_ino) {\n"
        "\t\t\tif (tmp_entry_redirected->reversed_lookup_only &&\n"
        "\t\t\t    !strcmp(tmp_entry_redirected->info.target_pathname, tmp_entry_target->info.redirected_pathname)) {",
        "fs/susfs.c fix orphaned reverse entry in add_open_redirect",
    )
    changed |= c

    # 10. NUL-terminate userspace strings after copy_from_user()
    nul_fixes = [
        (
            "void susfs_add_sus_path",
            "\tif (copy_from_user(&info, (struct st_susfs_sus_path __user*)*user_info, sizeof(info))) {\n"
            "\t\tinfo.err = -EFAULT;\n"
            "\t\tgoto out_copy_to_user;\n"
            "\t}",
            "\tif (copy_from_user(&info, (struct st_susfs_sus_path __user*)*user_info, sizeof(info))) {\n"
            "\t\tinfo.err = -EFAULT;\n"
            "\t\tgoto out_copy_to_user;\n"
            "\t}\n"
            "\tinfo.target_pathname[sizeof(info.target_pathname) - 1] = '\\0';",
            "fs/susfs.c NUL-terminate add_sus_path",
        ),
        (
            "void susfs_add_sus_kstat",
            "\tif (copy_from_user(&info, (struct st_susfs_sus_kstat __user*)*user_info, sizeof(info))) {\n"
            "\t\tinfo.err = -EFAULT;\n"
            "\t\tgoto out_copy_to_user;\n"
            "\t}",
            "\tif (copy_from_user(&info, (struct st_susfs_sus_kstat __user*)*user_info, sizeof(info))) {\n"
            "\t\tinfo.err = -EFAULT;\n"
            "\t\tgoto out_copy_to_user;\n"
            "\t}\n"
            "\tinfo.target_pathname[sizeof(info.target_pathname) - 1] = '\\0';",
            "fs/susfs.c NUL-terminate add_sus_kstat",
        ),
        (
            "void susfs_update_sus_kstat",
            "\tif (copy_from_user(&info, (struct st_susfs_sus_kstat __user*)*user_info, sizeof(info))) {\n"
            "\t\tinfo.err = -EFAULT;\n"
            "\t\tgoto out_copy_to_user;\n"
            "\t}",
            "\tif (copy_from_user(&info, (struct st_susfs_sus_kstat __user*)*user_info, sizeof(info))) {\n"
            "\t\tinfo.err = -EFAULT;\n"
            "\t\tgoto out_copy_to_user;\n"
            "\t}\n"
            "\tinfo.target_pathname[sizeof(info.target_pathname) - 1] = '\\0';",
            "fs/susfs.c NUL-terminate update_sus_kstat",
        ),
        (
            "void susfs_set_uname",
            "\tif (copy_from_user(&info, (struct st_susfs_uname __user*)*user_info, sizeof(info))) {\n"
            "\t\tinfo.err = -EFAULT;\n"
            "\t\tgoto out_copy_to_user;\n"
            "\t}",
            "\tif (copy_from_user(&info, (struct st_susfs_uname __user*)*user_info, sizeof(info))) {\n"
            "\t\tinfo.err = -EFAULT;\n"
            "\t\tgoto out_copy_to_user;\n"
            "\t}\n"
            "\tinfo.release[sizeof(info.release) - 1] = '\\0';\n"
            "\tinfo.version[sizeof(info.version) - 1] = '\\0';",
            "fs/susfs.c NUL-terminate set_uname",
        ),
        (
            "void susfs_add_open_redirect",
            "\tif (copy_from_user(&info, (struct st_susfs_open_redirect __user*)*user_info, sizeof(info))) {\n"
            "\t\tinfo.err = -EFAULT;\n"
            "\t\tgoto out_copy_to_user;\n"
            "\t}",
            "\tif (copy_from_user(&info, (struct st_susfs_open_redirect __user*)*user_info, sizeof(info))) {\n"
            "\t\tinfo.err = -EFAULT;\n"
            "\t\tgoto out_copy_to_user;\n"
            "\t}\n"
            "\tinfo.target_pathname[sizeof(info.target_pathname) - 1] = '\\0';\n"
            "\tinfo.redirected_pathname[sizeof(info.redirected_pathname) - 1] = '\\0';",
            "fs/susfs.c NUL-terminate add_open_redirect",
        ),
        (
            "void susfs_add_sus_map",
            "\tif (copy_from_user(&info, (struct st_susfs_sus_map __user*)*user_info, sizeof(info))) {\n"
            "\t\tinfo.err = -EFAULT;\n"
            "\t\tgoto out_copy_to_user;\n"
            "\t}",
            "\tif (copy_from_user(&info, (struct st_susfs_sus_map __user*)*user_info, sizeof(info))) {\n"
            "\t\tinfo.err = -EFAULT;\n"
            "\t\tgoto out_copy_to_user;\n"
            "\t}\n"
            "\tinfo.target_pathname[sizeof(info.target_pathname) - 1] = '\\0';",
            "fs/susfs.c NUL-terminate add_sus_map",
        ),
    ]
    for fn, old, new, label in nul_fixes:
        t, c = replace_in_function(t, fn, old, new, label)
        changed |= c

    # 11. Serialize fake_cmdline_or_bootconfig alloc with mutex + READ_ONCE
    t, c = replace_once(
        t,
        "static char *fake_cmdline_or_bootconfig = NULL;\n"
        "DEFINE_STATIC_KEY_FALSE(susfs_is_fake_cmdline_or_bootconfig_buffer_set);\n"
        "static DEFINE_SEQLOCK(susfs_fake_cmdline_or_bootconfig_seqlock);",
        "static char *fake_cmdline_or_bootconfig = NULL;\n"
        "static DEFINE_MUTEX(susfs_mutex_lock_cmdline);\n"
        "DEFINE_STATIC_KEY_FALSE(susfs_is_fake_cmdline_or_bootconfig_buffer_set);\n"
        "static DEFINE_SEQLOCK(susfs_fake_cmdline_or_bootconfig_seqlock);",
        "fs/susfs.c add susfs_mutex_lock_cmdline",
    )
    changed |= c
    t, c = replace_once(
        t,
        "\tif (!fake_cmdline_or_bootconfig) {\n"
        "\t\tfake_cmdline_or_bootconfig = (char *)kzalloc(SUSFS_FAKE_CMDLINE_OR_BOOTCONFIG_SIZE, GFP_KERNEL);\n"
        "\t\tif (!fake_cmdline_or_bootconfig) {\n"
        "\t\t\tinfo->err = -ENOMEM;\n"
        "\t\t\tgoto out_copy_to_user;\n"
        "\t\t}\n"
        "\t}\n"
        "\n"
        "\twrite_seqlock(&susfs_fake_cmdline_or_bootconfig_seqlock);\n"
        "\tstrscpy(fake_cmdline_or_bootconfig,\n"
        "\t\t\tinfo->fake_cmdline_or_bootconfig,\n"
        "\t\t\tSUSFS_FAKE_CMDLINE_OR_BOOTCONFIG_SIZE - 1);\n"
        "\twrite_sequnlock(&susfs_fake_cmdline_or_bootconfig_seqlock);\n"
        "\n"
        "\tif (!static_key_enabled(&susfs_is_fake_cmdline_or_bootconfig_buffer_set))\n"
        "\t\tstatic_branch_enable(&susfs_is_fake_cmdline_or_bootconfig_buffer_set);",
        "\tmutex_lock(&susfs_mutex_lock_cmdline);\n"
        "\tif (!fake_cmdline_or_bootconfig) {\n"
        "\t\tchar *new_buf = (char *)kzalloc(SUSFS_FAKE_CMDLINE_OR_BOOTCONFIG_SIZE, GFP_KERNEL);\n"
        "\t\tif (!new_buf) {\n"
        "\t\t\tmutex_unlock(&susfs_mutex_lock_cmdline);\n"
        "\t\t\tinfo->err = -ENOMEM;\n"
        "\t\t\tgoto out_copy_to_user;\n"
        "\t\t}\n"
        "\t\tWRITE_ONCE(fake_cmdline_or_bootconfig, new_buf);\n"
        "\t}\n"
        "\n"
        "\twrite_seqlock(&susfs_fake_cmdline_or_bootconfig_seqlock);\n"
        "\tstrscpy(fake_cmdline_or_bootconfig,\n"
        "\t\t\tinfo->fake_cmdline_or_bootconfig,\n"
        "\t\t\tSUSFS_FAKE_CMDLINE_OR_BOOTCONFIG_SIZE - 1);\n"
        "\twrite_sequnlock(&susfs_fake_cmdline_or_bootconfig_seqlock);\n"
        "\n"
        "\tif (!static_key_enabled(&susfs_is_fake_cmdline_or_bootconfig_buffer_set))\n"
        "\t\tstatic_branch_enable(&susfs_is_fake_cmdline_or_bootconfig_buffer_set);\n"
        "\tmutex_unlock(&susfs_mutex_lock_cmdline);",
        "fs/susfs.c serialize fake_cmdline_or_bootconfig alloc",
    )
    changed |= c
    t, c = replace_once(
        t,
        "\tdo {\n"
        "\t\tseq = read_seqbegin(&susfs_fake_cmdline_or_bootconfig_seqlock);\n"
        "\t\tstrscpy(buf, fake_cmdline_or_bootconfig, SUSFS_FAKE_CMDLINE_OR_BOOTCONFIG_SIZE);\n"
        "\t} while (read_seqretry(&susfs_fake_cmdline_or_bootconfig_seqlock, seq));",
        "\t{\n"
        "\t\tchar *src = READ_ONCE(fake_cmdline_or_bootconfig);\n"
        "\t\tif (!src) { kfree(buf); return; }\n"
        "\t\tdo {\n"
        "\t\t\tseq = read_seqbegin(&susfs_fake_cmdline_or_bootconfig_seqlock);\n"
        "\t\t\tstrscpy(buf, src, SUSFS_FAKE_CMDLINE_OR_BOOTCONFIG_SIZE);\n"
        "\t\t} while (read_seqretry(&susfs_fake_cmdline_or_bootconfig_seqlock, seq));\n"
        "\t}",
        "fs/susfs.c READ_ONCE fake_cmdline_or_bootconfig",
    )
    changed |= c

    # 12. Fix sdcard monitor mark leak, missing .free_mark (NULL call crash
    # 5s after /data/media/0/Android is touched!), missing wait before group
    # destroy (UAF under KASAN_HW_TAGS), double path_put, group leak on fail,
    # and re-entry.
    t, c = replace_once(
        t,
        "\tgrp = xchg(&susfs_fsnotify_group, NULL);\n"
        "\tif (grp)\n"
        "\t\tfsnotify_destroy_group(grp);",
        "\tgrp = xchg(&susfs_fsnotify_group, NULL);\n"
        "\t{\n"
        "\t\tstruct fsnotify_mark *mark = xchg(&susfs_watch_dir_data_media_0.mark, NULL);\n"
        "\t\tif (mark) {\n"
        "\t\t\tif (grp)\n"
        "\t\t\t\tfsnotify_destroy_mark(mark, grp);\n"
        "\t\t\tfsnotify_put_mark(mark);\n"
        "\t\t}\n"
        "\t}\n"
        "\tfsnotify_wait_marks_destroyed();\n"
        "\tif (grp)\n"
        "\t\tfsnotify_destroy_group(grp);",
        "fs/susfs.c fix sdcard mark leak + wait_marks_destroyed in cleanup",
    )
    changed |= c
    t, c = replace_once(
        t,
        "static const struct fsnotify_ops fsnotify_ops = {\n"
        "\t.handle_inode_event = susfs_handle_sdcard_inode_event,\n"
        "};",
        "static void susfs_free_mark(struct fsnotify_mark *mark)\n"
        "{\n"
        "\tkfree(mark);\n"
        "}\n\n"
        "static const struct fsnotify_ops fsnotify_ops = {\n"
        "\t.handle_inode_event = susfs_handle_sdcard_inode_event,\n"
        "\t.free_mark = susfs_free_mark,\n"
        "};",
        "fs/susfs.c add CFI-safe .free_mark callback to fsnotify_ops",
    )
    changed |= c
    t, c = replace_once(
        t,
        "\tif (!wd->inode) {\n"
        "\t\tSUSFS_LOGE(\"wd->inode is NULL\\n\");\n"
        "\t\tpath_put(&wd->kpath);\n"
        "\t\treturn -ENOENT;\n"
        "\t}\n"
        "\tihold(wd->inode);\n"
        "\n"
        "\tret = add_mark_on_inode(wd->inode, wd->mask, &wd->mark);\n"
        "\tif (ret) {\n"
        "\t\tSUSFS_LOGE(\"add mark failed for %s (%d)\\n\", wd->path, ret);\n"
        "\t\tiput(wd->inode);\n"
        "\t\twd->inode = NULL;\n"
        "\t\tpath_put(&wd->kpath);\n"
        "\t\treturn ret;\n"
        "\t}",
        "\tif (!wd->inode) {\n"
        "\t\tSUSFS_LOGE(\"wd->inode is NULL\\n\");\n"
        "\t\tpath_put(&wd->kpath);\n"
        "\t\tmemset(&wd->kpath, 0, sizeof(wd->kpath));\n"
        "\t\treturn -ENOENT;\n"
        "\t}\n"
        "\tihold(wd->inode);\n"
        "\n"
        "\tret = add_mark_on_inode(wd->inode, wd->mask, &wd->mark);\n"
        "\tif (ret) {\n"
        "\t\tSUSFS_LOGE(\"add mark failed for %s (%d)\\n\", wd->path, ret);\n"
        "\t\tiput(wd->inode);\n"
        "\t\twd->inode = NULL;\n"
        "\t\tpath_put(&wd->kpath);\n"
        "\t\tmemset(&wd->kpath, 0, sizeof(wd->kpath));\n"
        "\t\treturn ret;\n"
        "\t}",
        "fs/susfs.c zero wd->kpath on watch_one_dir error",
    )
    changed |= c
    t, c = replace_once(
        t,
        "\tif (IS_ERR(susfs_fsnotify_group)) {\n"
        "\t\treturn PTR_ERR(susfs_fsnotify_group);\n"
        "\t}\n"
        "\n"
        "\tret = watch_one_dir(&susfs_watch_dir_data_media_0);\n"
        "\n"
        "\tSUSFS_LOGI(\"ret: %d\\n\", ret);",
        "\tif (IS_ERR(susfs_fsnotify_group)) {\n"
        "\t\tret = PTR_ERR(susfs_fsnotify_group);\n"
        "\t\tsusfs_fsnotify_group = NULL;\n"
        "\t\tif (static_key_enabled(&susfs_is_sdcard_android_data_not_decrypted))\n"
        "\t\t\tstatic_branch_disable(&susfs_is_sdcard_android_data_not_decrypted);\n"
        "\t\treturn ret;\n"
        "\t}\n"
        "\n"
        "\tret = watch_one_dir(&susfs_watch_dir_data_media_0);\n"
        "\tif (ret) {\n"
        "\t\tstruct fsnotify_group *grp = xchg(&susfs_fsnotify_group, NULL);\n"
        "\t\tfsnotify_wait_marks_destroyed();\n"
        "\t\tif (grp)\n"
        "\t\t\tfsnotify_destroy_group(grp);\n"
        "\t\tif (static_key_enabled(&susfs_is_sdcard_android_data_not_decrypted))\n"
        "\t\t\tstatic_branch_disable(&susfs_is_sdcard_android_data_not_decrypted);\n"
        "\t}\n"
        "\n"
        "\tSUSFS_LOGI(\"ret: %d\\n\", ret);",
        "fs/susfs.c clean up sdcard fsnotify group on failure",
    )
    changed |= c
    t, c = replace_once(
        t,
        "void susfs_start_sdcard_monitor_fn(void) {\n"
        "\tif (IS_ERR(kthread_run(susfs_sdcard_monitor_fn, NULL, \"susfs_sdcard_monitor\"))) {",
        "void susfs_start_sdcard_monitor_fn(void) {\n"
        "\tstatic atomic_t started = ATOMIC_INIT(0);\n"
        "\tif (atomic_cmpxchg(&started, 0, 1) != 0)\n"
        "\t\treturn;\n"
        "\tif (IS_ERR(kthread_run(susfs_sdcard_monitor_fn, NULL, \"susfs_sdcard_monitor\"))) {",
        "fs/susfs.c guard sdcard monitor re-entry",
    )
    changed |= c

    # 13. 5th-audit HIGH: susfs_get_non_sus_vfsmnt_from_vfsmnt() can now
    # return NULL (bad ancestor root); both call sites in
    # susfs_mark_inode_sus_kstat() dereferenced it unconditionally.
    # statfs.c already NULL-checks; do the same here (fuse + non-fuse).
    t, c = replace_once(
        t,
        "\t\tno_sus_vfsmnt = susfs_get_non_sus_vfsmnt_from_vfsmnt(path.mnt);\n"
        "\t\terr = statfs_by_dentry_wrapper(no_sus_vfsmnt->mnt_root, &new_entry->spoofed_kstatfs);",
        "\t\tno_sus_vfsmnt = susfs_get_non_sus_vfsmnt_from_vfsmnt(path.mnt);\n"
        "\t\tif (!no_sus_vfsmnt) {\n"
        "\t\t\terr = -EINVAL;\n"
        "\t\t\tgoto out_path_put_path;\n"
        "\t\t}\n"
        "\t\terr = statfs_by_dentry_wrapper(no_sus_vfsmnt->mnt_root, &new_entry->spoofed_kstatfs);",
        "fs/susfs.c NULL-check get_non_sus_vfsmnt (fuse)",
    )
    changed |= c
    t, c = replace_once(
        t,
        "\tno_sus_vfsmnt = susfs_get_non_sus_vfsmnt_from_vfsmnt(path.mnt);\n"
        "\terr = statfs_by_dentry_wrapper(no_sus_vfsmnt->mnt_root, &new_entry->spoofed_kstatfs);",
        "\tno_sus_vfsmnt = susfs_get_non_sus_vfsmnt_from_vfsmnt(path.mnt);\n"
        "\tif (!no_sus_vfsmnt) {\n"
        "\t\terr = -EINVAL;\n"
        "\t\tgoto out_path_put_path;\n"
        "\t}\n"
        "\terr = statfs_by_dentry_wrapper(no_sus_vfsmnt->mnt_root, &new_entry->spoofed_kstatfs);",
        "fs/susfs.c NULL-check get_non_sus_vfsmnt (non-fuse)",
    )
    changed |= c

    # 14. Pre-existing LOG=y build break: spoofed_size is `long long`
    # (include/linux/susfs.h) but both add/update kstat log lines print it
    # with %u -- hard error under -Werror=format. Invisible with
    # ENABLE_LOG=n because the macro discards its arguments.
    t, c = replace_exact_count(
        t,
        "spoofed_size: '%u'",
        "spoofed_size: '%llu'",
        2,
        "fs/susfs.c spoofed_size %u -> %llu in kstat logs",
    )
    changed |= c

    # 15. Round-6 perf optimizations (no security tradeoff):
    # (a) susfs_spoof_uname(): selective allowlist (root / ksu_domain /
    # allowlisted apps see real branded uname; regular apps see spoofed uname)
    # + bounded strscpy(min(sizeof(dst), sizeof(src))) inside seqlock so we
    # never OOB even if st_susfs_uname.{release,version} is 64B vs 65B.
    t, c = replace_once(
        t,
        "void susfs_spoof_uname(struct new_utsname* tmp) {\n"
        "\tunsigned seq;\n"
        "\n"
        "\tdo {\n"
        "\t\tseq = read_seqbegin(&susfs_uname_seqlock);\n"
        "\t\tstrscpy(tmp->release, my_uname.release, __NEW_UTS_LEN);\n"
        "\t\tstrscpy(tmp->version, my_uname.version, __NEW_UTS_LEN);\n"
        "\t} while (read_seqretry(&susfs_uname_seqlock, seq));\n"
        "}",
        "extern bool __ksu_is_allow_uid_for_current(uid_t uid);\n\n"
        "void susfs_spoof_uname(struct new_utsname* tmp) {\n"
        "\tunsigned seq;\n"
        "\tuid_t uid;\n"
        "\n"
        "\tif (unlikely(!tmp))\n"
        "\t\treturn;\n"
        "\n"
        "\tuid = current_uid().val;\n"
        "\tif (uid == 0 || susfs_is_current_ksu_domain())\n"
        "\t\treturn;\n"
        "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n"
        "\tif (susfs_is_uid_allowed_for_sus_path(uid))\n"
        "\t\treturn;\n"
        "#endif\n"
        "\tif (__ksu_is_allow_uid_for_current(uid))\n"
        "\t\treturn;\n"
        "\n"
        "\tdo {\n"
        "\t\tseq = read_seqbegin(&susfs_uname_seqlock);\n"
        "\t\tstrscpy(tmp->release, my_uname.release, min(sizeof(tmp->release), sizeof(my_uname.release)));\n"
        "\t\tstrscpy(tmp->version, my_uname.version, min(sizeof(tmp->version), sizeof(my_uname.version)));\n"
        "\t} while (read_seqretry(&susfs_uname_seqlock, seq));\n"
        "}",
        "fs/susfs.c susfs_spoof_uname allowlist + bounded strscpy inside seqlock",
    )
    changed |= c

    # (b) Guard run_sus_path_loop set_bit with test_bit (avoid dirtying shared cacheline)
    t, c = replace_once(
        t,
        "\t\t\t\tset_bit(AS_FLAGS_SUS_PATH, &fi->inode.i_mapping->flags);\n"
        "\t\t\t\tset_bit(AS_FLAGS_SUS_PATH, &inode->i_mapping->flags);",
        "\t\t\t\tif (!test_bit(AS_FLAGS_SUS_PATH, &fi->inode.i_mapping->flags))\n"
        "\t\t\t\t\tset_bit(AS_FLAGS_SUS_PATH, &fi->inode.i_mapping->flags);",
        "fs/susfs.c test_bit before set_bit in run_sus_path_loop (fuse)",
    )
    changed |= c
    t, c = replace_once(
        t,
        "\t\t\t} else {\n"
        "\t\t\t\tset_bit(AS_FLAGS_SUS_PATH, &inode->i_mapping->flags);",
        "\t\t\t} else {\n"
        "\t\t\t\tif (!test_bit(AS_FLAGS_SUS_PATH, &inode->i_mapping->flags))\n"
        "\t\t\t\t\tset_bit(AS_FLAGS_SUS_PATH, &inode->i_mapping->flags);",
        "fs/susfs.c test_bit before set_bit in run_sus_path_loop (non-fuse)",
    )
    changed |= c

    # (c) Drop unnecessary __GFP_ZERO on 65 KiB+ buffers immediately overwritten
    t, c = replace_exact_count(
        t,
        "kvmalloc(sizeof(*info), GFP_KERNEL | __GFP_ZERO)",
        "kvmalloc(sizeof(*info), GFP_KERNEL)",
        2,
        "fs/susfs.c drop __GFP_ZERO on 65KiB uid_filter info",
    )
    changed |= c
    t, c = replace_exact_count(
        t,
        "kvmalloc(app_str_len + 1, GFP_KERNEL | __GFP_ZERO)",
        "kvmalloc(app_str_len + 1, GFP_KERNEL)",
        4,
        "fs/susfs.c drop __GFP_ZERO on app_strings copy",
    )
    changed |= c

    # (d) Remove dead vfs_statfs() call in susfs_add_open_redirect() (field never read)
    t, c = replace_once(
        t,
        "\t(void)vfs_statfs(&target_path, &new_entry_target->spoofed_kstatfs);\n",
        "",
        "fs/susfs.c remove dead vfs_statfs in add_open_redirect",
    )
    changed |= c
    t, c = replace_once(
        t,
        "\tmemcpy(&new_entry_redirected->spoofed_kstatfs, &new_entry_target->spoofed_kstatfs, sizeof(struct kstatfs));\n",
        "",
        "fs/susfs.c remove dead spoofed_kstatfs memcpy in add_open_redirect",
    )
    changed |= c

    # (e) DEFINE_STATIC_KEY_FALSE(susfs_has_sus_kstat) for zero-cost vfs_getattr_nosec()
    t, c = replace_once(
        t,
        "/* sus_kstat */\n"
        "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
        "static DEFINE_MUTEX(susfs_mutex_lock_sus_kstat);",
        "/* sus_kstat */\n"
        "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
        "DEFINE_STATIC_KEY_FALSE(susfs_has_sus_kstat);\n"
        "static DEFINE_MUTEX(susfs_mutex_lock_sus_kstat);",
        "fs/susfs.c define susfs_has_sus_kstat static key",
    )
    changed |= c
    t, c = replace_once(
        t,
        "\t\tset_bit(AS_FLAGS_SUS_KSTAT, &fi->inode.i_mapping->flags);",
        "\t\tset_bit(AS_FLAGS_SUS_KSTAT, &fi->inode.i_mapping->flags);\n"
        "\t\tif (!static_key_enabled(&susfs_has_sus_kstat))\n"
        "\t\t\tstatic_branch_enable(&susfs_has_sus_kstat);",
        "fs/susfs.c enable susfs_has_sus_kstat (fuse)",
    )
    changed |= c
    t, c = replace_once(
        t,
        "\tset_bit(AS_FLAGS_SUS_KSTAT, &inode->i_mapping->flags);",
        "\tset_bit(AS_FLAGS_SUS_KSTAT, &inode->i_mapping->flags);\n"
        "\tif (!static_key_enabled(&susfs_has_sus_kstat))\n"
        "\t\tstatic_branch_enable(&susfs_has_sus_kstat);",
        "fs/susfs.c enable susfs_has_sus_kstat (non-fuse)",
    )
    changed |= c

    if changed:
        p.write_text(t, encoding="utf-8")


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit("usage: susfs_515_audit_fixes.py <kernel/common>")
    tree = pathlib.Path(sys.argv[1])
    patch_stat(tree)
    patch_fd(tree)
    patch_fdinfo(tree)
    patch_namespace_statfs(tree)
    patch_namei(tree)
    patch_readdir(tree)
    patch_task_mmu(tree)
    patch_selinux(tree)
    patch_susfs_c(tree)
    print("  audit-fix: ALL 5.15 SUSFS audit fixes complete!")


if __name__ == "__main__":
    main()
