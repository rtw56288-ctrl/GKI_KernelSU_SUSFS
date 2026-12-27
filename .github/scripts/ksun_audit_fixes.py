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
    if new in text:
        print(f"  ksun-fix: {label}: already applied")
        return
    count = text.count(old)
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


if __name__ == "__main__":
    main()
