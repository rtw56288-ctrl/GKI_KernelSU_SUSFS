#!/usr/bin/env python3
"""Apply audited correctness & safety fixes to KernelSU-Next (kernel/).

Because KernelSU-Next advances dynamically when commit_mode=latest, each fix
is idempotent and skips with a warning (rather than aborting) if upstream has
already changed or fixed that exact block.

Usage: ksun_audit_fixes.py <kernel/KernelSU-Next/kernel>
"""

import pathlib
import sys


def try_replace_once(path: pathlib.Path, old: str, new: str, label: str) -> None:
    if not path.is_file():
        print(f"  ksun-fix: {label}: file missing ({path.name}), skipped")
        return
    text = path.read_text(encoding="utf-8")
    if new and new in text:
        print(f"  ksun-fix: {label}: already applied")
        return
    count = text.count(old)
    if count == 0 and not new:
        print(f"  ksun-fix: {label}: already removed")
        return
    if count != 1:
        print(f"  ksun-fix: {label}: WARNING anchor matched {count}x (upstream changed?), skipped")
        return
    path.write_text(text.replace(old, new, 1), encoding="utf-8")
    print(f"  ksun-fix: {label}: applied")


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit("usage: ksun_audit_fixes.py <kernel/KernelSU-Next/kernel>")
    root = pathlib.Path(sys.argv[1])
    if not root.is_dir():
        sys.exit(f"ERROR: {root} does not exist")

    # 1. preinit/preinit.c: replace unsafe memset/memcpy on filename->name with getname_kernel()
    try_replace_once(
        root / "preinit/preinit.c",
        "    memset((void*)(*filename_ptr)->name, 0, strlen((*filename_ptr)->name));\n"
        "    memcpy((void*)(*filename_ptr)->name, (void*)fd_path, strlen(fd_path));",
        "    {\n"
        "        struct filename *new_fn = getname_kernel(fd_path);\n"
        "        if (IS_ERR(new_fn)) {\n"
        "            ksu_close_fd(fd);\n"
        "            return -EINVAL;\n"
        "        }\n"
        "        putname(*filename_ptr);\n"
        "        *filename_ptr = new_fn;\n"
        "    }",
        "preinit.c safe getname_kernel(fd_path)",
    )
    try_replace_once(
        root / "preinit/preinit.c",
        "        if (filename_ptr && *filename_ptr && !IS_ERR(*filename_ptr)) {\n"
        "            memset((void*)(*filename_ptr)->name, 0, strlen((*filename_ptr)->name));\n"
        "            memcpy((void*)(*filename_ptr)->name, INIT_PATH, strlen(INIT_PATH));\n"
        "        }",
        "        if (filename_ptr && *filename_ptr && !IS_ERR(*filename_ptr)) {\n"
        "            struct filename *new_fn = getname_kernel(INIT_PATH);\n"
        "            if (!IS_ERR(new_fn)) {\n"
        "                putname(*filename_ptr);\n"
        "                *filename_ptr = new_fn;\n"
        "            }\n"
        "        }",
        "preinit.c safe getname_kernel(INIT_PATH)",
    )

    # 2. policy/app_profile.c: fix CAP_DAC_READ_SEARCH bitmask + set_cred_ucounts return code
    try_replace_once(
        root / "policy/app_profile.c",
        "#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 14, 0)\n"
        "    if (set_cred_ucounts(cred)) {\n"
        "        goto out_abort_creds;\n"
        "    }\n"
        "#endif",
        "#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 14, 0)\n"
        "    ret = set_cred_ucounts(cred);\n"
        "    if (ret) {\n"
        "        goto out_abort_creds;\n"
        "    }\n"
        "#endif",
        "app_profile.c return set_cred_ucounts error",
    )
    try_replace_once(
        root / "policy/app_profile.c",
        "    u64 cap_for_ksud = profile->capabilities.effective | CAP_DAC_READ_SEARCH;",
        "    u64 cap_for_ksud = profile->capabilities.effective | (1ULL << CAP_DAC_READ_SEARCH);",
        "app_profile.c fix CAP_DAC_READ_SEARCH bitmask",
    )

    # 3. manager/pkg_observer.c: zero wd->kpath on error + guard ksu_observer_exit
    try_replace_once(
        root / "manager/pkg_observer.c",
        "\tif (ret) {\n"
        "\t\tpr_err(\"Add mark failed for %s (%d)\\n\", wd->path, ret);\n"
        "\t\tpath_put(&wd->kpath);\n"
        "\t\tiput(wd->inode);\n"
        "\t\twd->inode = NULL;\n"
        "\t\treturn ret;\n"
        "\t}",
        "\tif (ret) {\n"
        "\t\tpr_err(\"Add mark failed for %s (%d)\\n\", wd->path, ret);\n"
        "\t\tpath_put(&wd->kpath);\n"
        "\t\tmemset(&wd->kpath, 0, sizeof(wd->kpath));\n"
        "\t\tiput(wd->inode);\n"
        "\t\twd->inode = NULL;\n"
        "\t\treturn ret;\n"
        "\t}",
        "pkg_observer.c zero wd->kpath on add_mark error",
    )
    try_replace_once(
        root / "manager/pkg_observer.c",
        "\tif (IS_ERR(ksu_fsnotify_group))\n"
        "\t\treturn PTR_ERR(ksu_fsnotify_group);",
        "\tif (IS_ERR(ksu_fsnotify_group)) {\n"
        "\t\tint err = PTR_ERR(ksu_fsnotify_group);\n"
        "\t\tksu_fsnotify_group = NULL;\n"
        "\t\treturn err;\n"
        "\t}",
        "pkg_observer.c clear ERR_PTR on alloc fail",
    )
    try_replace_once(
        root / "manager/pkg_observer.c",
        "\tfsnotify_wait_marks_destroyed();\n"
        "\t// Wait for mark callbacks before module code is freed.\n"
        "\tfsnotify_destroy_group(ksu_fsnotify_group);",
        "\tfsnotify_wait_marks_destroyed();\n"
        "\t// Wait for mark callbacks before module code is freed.\n"
        "\tif (ksu_fsnotify_group)\n"
        "\t\tfsnotify_destroy_group(ksu_fsnotify_group);",
        "pkg_observer.c guard NULL ksu_fsnotify_group in exit",
    )

    # 4. selinux/sepolicy.c: only record AVTAB_ALLOWED for avd->allowed spoofing
    try_replace_once(
        root / "selinux/sepolicy.c",
        "#ifdef CONFIG_KSU_SUSFS\n"
        "        susfs_add_sus_avd_allowed_by_type(src->value, tgt->value, cls->value, node->datum.u.data);\n"
        "#endif // #ifdef CONFIG_KSU_SUSFS",
        "#ifdef CONFIG_KSU_SUSFS\n"
        "        if (effect == AVTAB_ALLOWED)\n"
        "            susfs_add_sus_avd_allowed_by_type(src->value, tgt->value, cls->value, node->datum.u.data);\n"
        "#endif // #ifdef CONFIG_KSU_SUSFS",
        "sepolicy.c guard AVTAB_ALLOWED",
    )

    # 5. feature/sucompat.c: move memcpy after escape_with_root_profile + emit pending_sucompat on error
    try_replace_once(
        root / "feature/sucompat.c",
        "    memcpy((void *)filename->name, ksud_path, sizeof(ksud_path));\n"
        "\n"
        "    ret = escape_with_root_profile();\n"
        "    if (ret) {\n"
        "        pr_err(\"escape_with_root_profile() failed: %d\\n\", ret);\n"
        "        return -EINVAL;\n"
        "    }\n"
        "\n"
        "    ksu_sulog_emit_pending(pending_sucompat, ret, GFP_KERNEL);",
        "    ret = escape_with_root_profile();\n"
        "    if (ret) {\n"
        "        pr_err(\"escape_with_root_profile() failed: %d\\n\", ret);\n"
        "        ksu_sulog_emit_pending(pending_sucompat, ret, GFP_KERNEL);\n"
        "        return -EINVAL;\n"
        "    }\n"
        "\n"
        "    memcpy((void *)filename->name, ksud_path, sizeof(ksud_path));\n"
        "    ksu_sulog_emit_pending(pending_sucompat, ret, GFP_KERNEL);",
        "sucompat.c avoid leak/mutation on escape fail",
    )
    try_replace_once(
        root / "feature/sucompat.c",
        "    filename = *filename_ptr;\n"
        "    if (IS_ERR(filename))\n"
        "        return -EINVAL;",
        "    filename = *filename_ptr;\n"
        "    if (IS_ERR(filename) || !filename->name)\n"
        "        return -EINVAL;",
        "sucompat.c check filename->name NULL",
    )

    # 6. supercall/dispatch.c: NUL-terminate info.release/version in CMD_SUSFS_SET_UNAME
    try_replace_once(
        root / "supercall/dispatch.c",
        "            if (!copy_from_user(&info, (struct st_susfs_uname __user *)*arg, sizeof(info))) {\n"
        "                if (strcmp(info.release, \"default\") || strcmp(info.version, \"default\")) {",
        "            if (!copy_from_user(&info, (struct st_susfs_uname __user *)*arg, sizeof(info))) {\n"
        "                info.release[sizeof(info.release) - 1] = '\\0';\n"
        "                info.version[sizeof(info.version) - 1] = '\\0';\n"
        "                if (strcmp(info.release, \"default\") || strcmp(info.version, \"default\")) {",
        "dispatch.c NUL-terminate CMD_SUSFS_SET_UNAME",
    )

    # 7. manager/throne_tracker.c: don't poison cached_manager_apk_path before verification
    try_replace_once(
        root / "manager/throne_tracker.c",
        "\t\tif (maybe_manager_apk_dir(my_ctx->parent_dir)) {\n"
        "\t\t\tsnprintf(candidate_path, DATA_PATH_LEN, \"%s/%.*s\", my_ctx->parent_dir, namelen, name);\n"
        "\t\t\tstrcpy(cached_manager_apk_path, candidate_path);\n"
        "\t\t}",
        "\t\tif (maybe_manager_apk_dir(my_ctx->parent_dir)) {\n"
        "\t\t\tsnprintf(candidate_path, DATA_PATH_LEN, \"%s/%.*s\", my_ctx->parent_dir, namelen, name);\n"
        "\t\t}",
        "throne_tracker.c stop poisoning cached_manager_apk_path",
    )

    # 8. feature/selinux_hide.c: smp_store_release(fake_status) + CEXPR_L2H2 typo fix
    try_replace_once(
        root / "feature/selinux_hide.c",
        "    fake_status = new_page;",
        "    smp_store_release(&fake_status, new_page);",
        "selinux_hide.c smp_store_release(fake_status)",
    )
    try_replace_once(
        root / "feature/selinux_hide.c",
        "            case CEXPR_L2H2:\n"
        "                l1 = &(scontext->range.level[0]);\n"
        "                l2 = &(tcontext->range.level[1]);",
        "            case CEXPR_L2H2:\n"
        "                l1 = &(tcontext->range.level[0]);\n"
        "                l2 = &(tcontext->range.level[1]);",
        "selinux_hide.c fix CEXPR_L2H2 typo",
    )

    # 9. manager/apk_sign.c: fast ZIP EOCD scan (1-2 reads instead of up to 65536x 2-byte reads)
    try_replace_once(
        root / "manager/apk_sign.c",
        "#include <linux/slab.h>\n",
        "#include <linux/slab.h>\n#include <linux/mm.h>\n",
        "apk_sign.c include linux/mm.h for kvmalloc",
    )
    try_replace_once(
        root / "manager/apk_sign.c",
        "\t// https://en.wikipedia.org/wiki/Zip_(file_format)#End_of_central_directory_record_(EOCD)\n"
        "\tfor (i = 0;; ++i) {\n"
        "\t\tunsigned short comment_size;\n"
        "\t\tu32 magic;\n"
        "\t\tpos = file_size - i - 2;\n"
        "\t\tif (!read_exact(fp, &comment_size, sizeof(comment_size), &pos, file_size))\n"
        "\t\t\tgoto clean;\n"
        "\t\tif (comment_size == i) {\n"
        "\t\t\tpos -= 22;\n"
        "\t\t\tif (!read_exact(fp, &magic, sizeof(magic), &pos, file_size))\n"
        "\t\t\t\tgoto clean;\n"
        "\t\t\tif (magic == 0x06054b50) {\n"
        "\t\t\t\teocd_offset = pos - sizeof(magic);\n"
        "\t\t\t\tbreak;\n"
        "\t\t\t}\n"
        "\t\t}\n"
        "\t\tif (i == 0xffff) {\n"
        "\t\t\tpr_info(\"error: cannot find eocd\\n\");\n"
        "\t\t\tgoto clean;\n"
        "\t\t}\n"
        "\t}",
        "\t// Fast ZIP EOCD scan: check last 22 bytes first, else single tail read\n"
        "\tif (file_size < 22) {\n"
        "\t\tpr_info(\"error: cannot find eocd\\n\");\n"
        "\t\tgoto clean;\n"
        "\t}\n"
        "\t{\n"
        "\t\tsize_t tail_len = (size_t)min_t(loff_t, file_size, 65557);\n"
        "\t\tunsigned char *tail = kvmalloc(tail_len, GFP_KERNEL);\n"
        "\t\tbool found_eocd = false;\n"
        "\t\tloff_t tail_off = file_size - tail_len;\n"
        "\t\tif (!tail)\n"
        "\t\t\tgoto clean;\n"
        "\t\tpos = tail_off;\n"
        "\t\tif (read_exact(fp, tail, tail_len, &pos, file_size)) {\n"
        "\t\t\tfor (i = 0; i <= 0xffff && (size_t)(i + 22) <= tail_len; ++i) {\n"
        "\t\t\t\tsize_t off = tail_len - i - 22;\n"
        "\t\t\t\tu16 comment_size = (u16)tail[off + 20] | ((u16)tail[off + 21] << 8);\n"
        "\t\t\t\tu32 magic = (u32)tail[off] | ((u32)tail[off + 1] << 8) |\n"
        "\t\t\t\t\t    ((u32)tail[off + 2] << 16) | ((u32)tail[off + 3] << 24);\n"
        "\t\t\t\tif (comment_size == (u16)i && magic == 0x06054b50) {\n"
        "\t\t\t\t\teocd_offset = tail_off + off;\n"
        "\t\t\t\t\tfound_eocd = true;\n"
        "\t\t\t\t\tbreak;\n"
        "\t\t\t\t}\n"
        "\t\t\t}\n"
        "\t\t}\n"
        "\t\tkvfree(tail);\n"
        "\t\tif (!found_eocd) {\n"
        "\t\t\tpr_info(\"error: cannot find eocd\\n\");\n"
        "\t\t\tgoto clean;\n"
        "\t\t}\n"
        "\t}",
        "apk_sign.c fast tail-buffered ZIP EOCD scan",
    )

    # 10. manager/throne_tracker.c: buffered packages.list read instead of 1-byte reads
    try_replace_once(
        root / "manager/throne_tracker.c",
        "#include <linux/slab.h>\n",
        "#include <linux/slab.h>\n#include <linux/mm.h>\n",
        "throne_tracker.c include linux/mm.h for kvmalloc",
    )
    try_replace_once(
        root / "manager/throne_tracker.c",
        "\tchar chr = 0;\n"
        "\tloff_t pos = 0;\n"
        "\tloff_t line_start = 0;\n"
        "\tchar buf[KSU_MAX_PACKAGE_NAME];\n"
        "\tfor (;;) {\n"
        "\t\tssize_t count = kernel_read(fp, &chr, sizeof(chr), &pos);\n"
        "\t\tif (count != sizeof(chr))\n"
        "\t\t\tbreak;\n"
        "\t\tif (chr != '\\n')\n"
        "\t\t\tcontinue;\n"
        "\n"
        "\t\tcount = kernel_read(fp, buf, sizeof(buf) - 1, &line_start);\n"
        "\t\tif (count <= 0) {\n"
        "\t\t\tbreak;\n"
        "\t\t}\n"
        "\t\tbuf[count] = '\\0';\n"
        "\n"
        "\t\tstruct uid_data *data = kzalloc(sizeof(*data), GFP_KERNEL);\n"
        "\t\tif (!data) {\n"
        "\t\t\tfilp_close(fp, 0);\n"
        "\t\t\tgoto out;\n"
        "\t\t}\n"
        "\n"
        "\t\tchar *tmp = buf;\n"
        "\t\tconst char *delim = \" \";\n"
        "\t\tchar *package = strsep(&tmp, delim);\n"
        "\t\tchar *uid = strsep(&tmp, delim);\n"
        "\t\tif (!uid || !package) {\n"
        "\t\t\tkfree(data);\n"
        "\t\t\tpr_err(\"update_uid: package or uid is NULL!\\n\");\n"
        "\t\t\tbreak;\n"
        "\t\t}\n"
        "\n"
        "\t\tu32 res;\n"
        "\t\tif (kstrtou32(uid, 10, &res)) {\n"
        "\t\t\tkfree(data);\n"
        "\t\t\tpr_err(\"update_uid: uid parse err\\n\");\n"
        "\t\t\tbreak;\n"
        "\t\t}\n"
        "\t\tdata->uid = res;\n"
        "\t\tstrscpy(data->package, package, sizeof(data->package));\n"
        "\t\tlist_add_tail(&data->list, &uid_list);\n"
        "\t\t// reset line start\n"
        "\t\tline_start = pos;\n"
        "\t}",
        "\tloff_t fsize = i_size_read(file_inode(fp));\n"
        "\tif (fsize <= 0 || fsize > (4 << 20)) {\n"
        "\t\tfilp_close(fp, 0);\n"
        "\t\tgoto out;\n"
        "\t}\n"
        "\tchar *fbuf = kvmalloc((size_t)fsize + 1, GFP_KERNEL);\n"
        "\tif (!fbuf) {\n"
        "\t\tfilp_close(fp, 0);\n"
        "\t\tgoto out;\n"
        "\t}\n"
        "\tloff_t pos = 0;\n"
        "\tssize_t total = 0;\n"
        "\twhile (total < fsize) {\n"
        "\t\tssize_t r = kernel_read(fp, fbuf + total, (size_t)(fsize - total), &pos);\n"
        "\t\tif (r <= 0)\n"
        "\t\t\tbreak;\n"
        "\t\ttotal += r;\n"
        "\t}\n"
        "\tfbuf[total] = '\\0';\n"
        "\tchar *cursor = fbuf;\n"
        "\tchar *line;\n"
        "\twhile ((line = strsep(&cursor, \"\\n\")) != NULL) {\n"
        "\t\tif (!*line)\n"
        "\t\t\tcontinue;\n"
        "\t\tchar *tmp = line;\n"
        "\t\tchar *package = strsep(&tmp, \" \");\n"
        "\t\tchar *uid = strsep(&tmp, \" \");\n"
        "\t\tif (!uid || !package) {\n"
        "\t\t\tpr_err(\"update_uid: package or uid is NULL!\\n\");\n"
        "\t\t\tbreak;\n"
        "\t\t}\n"
        "\t\tu32 res;\n"
        "\t\tif (kstrtou32(uid, 10, &res)) {\n"
        "\t\t\tpr_err(\"update_uid: uid parse err\\n\");\n"
        "\t\t\tbreak;\n"
        "\t\t}\n"
        "\t\tstruct uid_data *data = kzalloc(sizeof(*data), GFP_KERNEL);\n"
        "\t\tif (!data) {\n"
        "\t\t\tkvfree(fbuf);\n"
        "\t\t\tfilp_close(fp, 0);\n"
        "\t\t\tgoto out;\n"
        "\t\t}\n"
        "\t\tdata->uid = res;\n"
        "\t\tstrscpy(data->package, package, sizeof(data->package));\n"
        "\t\tlist_add_tail(&data->list, &uid_list);\n"
        "\t}\n"
        "\tkvfree(fbuf);",
        "throne_tracker.c buffered packages.list read",
    )

    # 11. feature/sucompat.c: strcmp (no OOB past NUL) + check no_su before strlen + pr_debug
    try_replace_once(
        root / "feature/sucompat.c",
        "            size_t len = strlen(filename->name);\n"
        "            if (likely(!ksu_is_zygote_or_adbd(filename->name, len)) &&\n"
        "                        !susfs_is_current_proc_no_su())\n"
        "            {\n"
        "                pr_info(\"susfs: mark no sucompat checks for pid: '%d', exec: '%s'\\n\", current->pid, filename->name);",
        "            if (!susfs_is_current_proc_no_su() &&\n"
        "                likely(!ksu_is_zygote_or_adbd(filename->name, strlen(filename->name))))\n"
        "            {\n"
        "                pr_debug(\"susfs: mark no sucompat checks for pid: '%d', exec: '%s'\\n\", current->pid, filename->name);",
        "sucompat.c skip strlen when no_su + pr_debug",
    )
    for fn_old, fn_new, lbl in [
        ("memcmp(filename->name, su_path, sizeof(su_path))", "strcmp(filename->name, su_path)", "sucompat.c execve strcmp"),
        ("memcmp((*filename)->name, su_path, sizeof(su_path))", "strcmp((*filename)->name, su_path)", "sucompat.c faccessat/stat strcmp"),
    ]:
        p_su = root / "feature/sucompat.c"
        if p_su.is_file():
            txt = p_su.read_text(encoding="utf-8")
            if fn_old in txt:
                p_su.write_text(txt.replace(fn_old, fn_new), encoding="utf-8")
                print(f"  ksun-fix: {lbl}: applied ({txt.count(fn_old)}x)")

    # 12. sulog/event.c: cap arg loop (DoS fix) + GFP_KERNEL in sleepable dump
    try_replace_once(
        root / "sulog/event.c",
        "#define KSU_SULOG_MAX_ARG_STRINGS 0x7FFFFFFF",
        "#define KSU_SULOG_MAX_ARG_STRINGS 256",
        "sulog/event.c cap KSU_SULOG_MAX_ARG_STRINGS to 256",
    )
    try_replace_once(
        root / "sulog/event.c",
        "    local_buf = kmalloc(sizeof(compat_sulog_buf), GFP_ATOMIC);",
        "    local_buf = kmalloc(sizeof(compat_sulog_buf), GFP_KERNEL);",
        "sulog/event.c GFP_KERNEL in compat_dump",
    )

    # 13. feature/adb_root.c: drop strstr + pr_info spam on every execve
    try_replace_once(
        root / "feature/adb_root.c",
        "    if (strstr(filename, \"adbd\"))\n"
        "        pr_info(\"is_exec_adbd() => filename: %s\\n\", filename);\n\n",
        "",
        "adb_root.c remove strstr+pr_info on every execve",
    )

    # 14. hook/setuid_hook.c: cache current_cred() once instead of 3x
    try_replace_once(
        root / "hook/setuid_hook.c",
        "int ksu_handle_setresuid(uid_t ruid, uid_t euid, uid_t suid)\n"
        "{\n"
        "    uid_t cur_uid = current_uid().val;\n"
        "\n"
        "    if (cur_uid != 0)\n"
        "        return 0;\n"
        "\n"
        "    // We only interest in process spwaned by zygote or zygote_next\n"
        "    if (susfs_is_sid_equal(current_cred(), susfs_zygote_sid))\n"
        "        return handle_zygote_setresuid(ruid);\n"
        "\n"
        "    if (susfs_is_sid_equal(current_cred(), susfs_zygote_next_sid))\n"
        "        return handle_zygote_next_setresuid(ruid);\n"
        "\n"
        "    return 0;\n"
        "}",
        "int ksu_handle_setresuid(uid_t ruid, uid_t euid, uid_t suid)\n"
        "{\n"
        "    const struct cred *cred = current_cred();\n"
        "\n"
        "    if (cred->uid.val != 0)\n"
        "        return 0;\n"
        "\n"
        "    // We only interest in process spwaned by zygote or zygote_next\n"
        "    if (susfs_is_sid_equal(cred, susfs_zygote_sid))\n"
        "        return handle_zygote_setresuid(ruid);\n"
        "\n"
        "    if (susfs_is_sid_equal(cred, susfs_zygote_next_sid))\n"
        "        return handle_zygote_next_setresuid(ruid);\n"
        "\n"
        "    return 0;\n"
        "}",
        "setuid_hook.c cache current_cred() once",
    )

    # 15. extras.c: pr_debug instead of pr_info inside slow_avc_audit
    try_replace_once(
        root / "extras.c",
        "\t\tpr_info(\"avc_spoof/slow_avc_audit: replacing su_sid: %u with priv_app_sid: %u\\n\", su_sid, priv_app_sid);",
        "\t\tpr_debug(\"avc_spoof/slow_avc_audit: replacing su_sid: %u with priv_app_sid: %u\\n\", su_sid, priv_app_sid);",
        "extras.c pr_debug in slow_avc_audit",
    )

    # 16. runtime/ksud.h + runtime/ksud_integration.c: align ksu_handle_sys_read()
    # signature with fs/read_write.c (1-arg call from SUSFS 5.15 patch).
    try_replace_once(
        root / "runtime/ksud.h",
        "void ksu_handle_sys_read(unsigned int fd, char __user **buf_ptr, size_t *count_ptr);",
        "void ksu_handle_sys_read(unsigned int fd);",
        "ksud.h align ksu_handle_sys_read signature",
    )
    try_replace_once(
        root / "runtime/ksud_integration.c",
        "void ksu_handle_sys_read(unsigned int fd, char __user **buf_ptr, size_t *count_ptr)\n",
        "void ksu_handle_sys_read(unsigned int fd)\n",
        "ksud_integration.c align ksu_handle_sys_read definition",
    )
    try_replace_once(
        root / "runtime/ksud_integration.c",
        "    ksu_handle_sys_read(fd, NULL, NULL);",
        "    ksu_handle_sys_read(fd);",
        "ksud_integration.c align ksu_handle_sys_read call site",
    )

    # 17. selinux/selinux.c: prevent SECSID_NULL (0) from matching uninitialized
    # cached susfs_*_sid before susfs_set_batch_sid() runs during early boot.
    try_replace_once(
        root / "selinux/selinux.c",
        "bool susfs_is_current_zygote_domain(void) {\n"
        "    return unlikely(current_sid() == susfs_zygote_sid);\n"
        "}\n\n"
        "bool susfs_is_current_zygote_next_domain(void) {\n"
        "    return unlikely(current_sid() == susfs_zygote_next_sid);\n"
        "}\n\n"
        "bool susfs_is_current_ksu_domain(void) {\n"
        "    return unlikely(current_sid() == susfs_ksu_sid);\n"
        "}\n\n"
        "bool susfs_is_current_init_domain(void) {\n"
        "    return unlikely(current_sid() == susfs_init_sid);\n"
        "}",
        "bool susfs_is_current_zygote_domain(void) {\n"
        "    if (unlikely(!susfs_zygote_sid))\n"
        "        return false;\n"
        "    return unlikely(current_sid() == susfs_zygote_sid);\n"
        "}\n\n"
        "bool susfs_is_current_zygote_next_domain(void) {\n"
        "    if (unlikely(!susfs_zygote_next_sid))\n"
        "        return false;\n"
        "    return unlikely(current_sid() == susfs_zygote_next_sid);\n"
        "}\n\n"
        "bool susfs_is_current_ksu_domain(void) {\n"
        "    if (unlikely(!susfs_ksu_sid))\n"
        "        return false;\n"
        "    return unlikely(current_sid() == susfs_ksu_sid);\n"
        "}\n\n"
        "bool susfs_is_current_init_domain(void) {\n"
        "    if (unlikely(!susfs_init_sid))\n"
        "        return false;\n"
        "    return unlikely(current_sid() == susfs_init_sid);\n"
        "}",
        "selinux.c guard uninitialized susfs_*_sid == 0",
    )


if __name__ == "__main__":
    main()
