use super::*;
use tempfile::TempDir;

#[test]
fn test_thunar_uca_xml_upsert_and_strip_preserves_user_actions() {
    let user_xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<actions>\n\
<action>\n\
\t<icon>utilities-terminal</icon>\n\
\t<name>Open Terminal Here</name>\n\
\t<unique-id>1700000000000000-1</unique-id>\n\
\t<command>exo-open --working-directory %f --launch TerminalEmulator</command>\n\
\t<directories/>\n\
</action>\n\
</actions>\n";

    let real_home = RealUserHome::from_path("/home/alice");
    let app_paths = AppPaths::from_root("/opt/OpenBoxSync.AppImage.home");
    let blocks = thunar::render_thunar_action_blocks(
        Path::new("/opt/OpenBoxSync.AppImage"),
        &app_paths,
        &real_home,
    );

    let merged = upsert_openboxsync_thunar_actions(Some(user_xml), &blocks);
    assert!(merged.contains("<unique-id>openboxsync-copy-box-link</unique-id>"));
    assert!(merged.contains("<unique-id>openboxsync-open-on-box-web</unique-id>"));
    assert!(merged.contains("<unique-id>openboxsync-keep-offline</unique-id>"));
    assert!(merged.contains("<unique-id>openboxsync-make-online-only</unique-id>"));
    assert!(merged.contains("<unique-id>openboxsync-unsync-from-pc</unique-id>"));
    assert!(merged.contains("<unique-id>openboxsync-show-unsynced-here</unique-id>"));
    assert!(merged.contains("<unique-id>openboxsync-refresh-from-box</unique-id>"));
    assert!(merged.contains("<unique-id>openboxsync-open-folders-ui</unique-id>"));
    // Submenu items must NOT duplicate the `OpenBoxSync:` prefix inside `<submenu>OpenBoxSync</submenu>`
    assert!(merged.contains("<name>Copy Box Link</name>"));
    assert!(!merged.contains("<name>OpenBoxSync: Copy Box Link</name>"));
    // Cross-theme verified icon names (never Breeze-only `link` or `folder-cloud`)
    assert!(merged.contains("<icon>insert-link</icon>"));
    assert!(merged.contains("<icon>go-jump</icon>"));
    assert!(merged.contains("<icon>openboxsync</icon>"));
    assert!(!merged.contains("<icon>folder-cloud</icon>"));
    assert!(merged.contains("/bin/sh -c "));
    assert!(merged.contains("share-link --notify -- "));
    assert!(merged.contains("open-web --notify -- "));
    assert!(merged.contains("pin --notify -- "));
    assert!(merged.contains("unpin --notify -- "));
    assert!(merged.contains("unsync --notify -- "));
    assert!(merged.contains("refresh --notify -- "));
    assert!(!merged.contains(" && "));
    assert!(!merged.contains("openboxsync-make-subfolder-online-only"));
    assert!(!merged.contains("openboxsync-restore-subfolder-local"));
    assert!(merged.contains("Open Terminal Here"));
    assert!(merged.contains("1700000000000000-1"));

    // Re-upserting is idempotent (never duplicates unique-ids)
    let moved_blocks = thunar::render_thunar_action_blocks(
        Path::new("/opt/Moved/OpenBoxSync.AppImage"),
        &app_paths,
        &real_home,
    );
    let remerged = upsert_openboxsync_thunar_actions(Some(&merged), &moved_blocks);
    assert_eq!(
        remerged
            .matches("<unique-id>openboxsync-keep-offline</unique-id>")
            .count(),
        1
    );
    assert!(remerged.contains("/opt/Moved/OpenBoxSync.AppImage"));

    let (stripped, count) = strip_openboxsync_thunar_actions(&remerged);
    assert_eq!(count, 8);
    assert!(!stripped.contains("openboxsync-"));
    assert_eq!(stripped, user_xml);
}

#[test]
fn test_render_kde_service_menu_uses_unified_smart_notify_actions() {
    let real_home = RealUserHome::from_path("/home/alice");
    let app_paths = AppPaths::from_root("/opt/OpenBoxSync.AppImage.home");
    let rendered = render_kde_service_menu(
        Path::new("/opt/OpenBoxSync.AppImage"),
        &app_paths,
        &real_home,
        None,
    );
    assert!(rendered.contains("X-KDE-Protocols=file\n"));
    assert!(
        !rendered.contains("X-KDE-Protocols=file;"),
        "trailing semicolon breaks KF6 KConfigGroup::readEntry(X-KDE-Protocols, QStringList)"
    );
    assert!(rendered.contains("X-KDE-Priority=TopLevel\n"));
    assert!(rendered.contains("MimeType=application/octet-stream;all/allfiles;inode/directory;\n"));
    assert!(rendered.contains(
        "Actions=CopyBoxLink;OpenOnBoxWeb;KeepOffline;MakeOnlineOnly;UnsyncFromPc;ShowUnsyncedHere;RefreshFromBox;OpenFoldersUi;"
    ));
    assert!(rendered.contains("Name=Copy Box Link\n"));
    assert!(rendered.contains("Exec=/opt/OpenBoxSync.AppImage share-link --notify -- %F\n"));
    assert!(rendered.contains("Name=Open on Box Website\n"));
    assert!(rendered.contains("Exec=/opt/OpenBoxSync.AppImage open-web --notify -- %F\n"));
    assert!(rendered.contains("Name=Keep on This PC (Offline)\n"));
    assert!(rendered.contains("Exec=/opt/OpenBoxSync.AppImage pin --notify -- %F\n"));
    assert!(rendered.contains("Name=Keep Online-Only (0 B Here)\n"));
    assert!(rendered.contains("Exec=/opt/OpenBoxSync.AppImage unpin --notify -- %F\n"));
    assert!(rendered.contains("Name=Unsync from This PC (Keep on Box)\n"));
    assert!(rendered.contains("Exec=/opt/OpenBoxSync.AppImage unsync --notify -- %F\n"));
    assert!(rendered.contains("Name=Show Unsynced Box Folders Here...\n"));
    assert!(rendered.contains("Exec=/opt/OpenBoxSync.AppImage --ui --cloud-here -- %f\n"));
    assert!(rendered.contains("Name=Refresh from Box\n"));
    assert!(rendered.contains("Exec=/opt/OpenBoxSync.AppImage refresh --notify -- %F\n"));
    assert!(rendered.contains("Name=Open OpenBoxSync Folders & Cache...\n"));
    assert!(rendered.contains("Exec=/opt/OpenBoxSync.AppImage --ui --folders -- %f\n"));
    assert!(!rendered.contains("MakeSubfolderOnlineOnly"));
    assert!(!rendered.contains("RestoreSubfolderLocal"));
}

#[test]
fn test_opt_in_badges_install_heal_and_uninstall_zero_leftovers_in_isolated_home() {
    let tmp = TempDir::new().unwrap();
    let fake_home_dir = tmp.path().join("real-home");
    fs::create_dir_all(&fake_home_dir).unwrap();
    let real_home = RealUserHome::from_path(&fake_home_dir);

    let state_dir = tmp.path().join("OpenBoxSync-x86_64.AppImage.home");
    let app_paths = AppPaths::from_root(&state_dir);
    app_paths.ensure_dirs().unwrap();
    let store = StateStore::open_in_app_paths(&app_paths).unwrap();

    let fake_exec = tmp.path().join("OpenBoxSync-x86_64.AppImage");
    fs::write(&fake_exec, b"#!/bin/sh\n").unwrap();
    let fake_so = tmp.path().join("openboxsync-dolphin-badges.so");
    fs::write(&fake_so, b"\x7fELF-mock-dolphin-plugin").unwrap();
    let all_caps = HostFileManagerCapabilities::all_detected_and_ready();

    // 1. Before opt-in: zero files in `real_home`, heal is a strict no-op.
    assert!(!heal_file_manager_badges_with_caps(
        Some(&store),
        &app_paths,
        &real_home,
        false,
        Some(&fake_exec),
        false,
        &all_caps,
    )
    .unwrap());
    let initial =
        query_file_manager_badges_status_with_caps(Some(&store), &app_paths, &real_home, &all_caps);
    assert!(!initial.enabled);
    assert!(!initial.dolphin_plugin_binary_installed);
    assert!(fs::read_dir(&fake_home_dir).unwrap().next().is_none());

    // 2. Opt-in install with `--all` (including mock Dolphin KF6 .so)
    let opts = BadgesInstallOptions {
        refresh_desktop_caches: false,
        dolphin_plugin_so_override: Some(fake_so),
        install_all_targets: true,
    };
    let rep = install_file_manager_badges_with_caps(
        Some(&store),
        &app_paths,
        &real_home,
        &fake_exec,
        &opts,
        &all_caps,
    )
    .unwrap();
    #[cfg(not(windows))]
    {
        assert!(rep.dolphin_plugin_installed);
        assert!(rep.status.dolphin_plugin_binary_installed);
        assert!(icons::app_icon_svg_path(&real_home).is_file());
    }
    #[cfg(windows)]
    {
        assert!(!rep.dolphin_plugin_installed);
        assert!(!rep.status.dolphin_plugin_binary_installed);
        assert!(!fake_home_dir.join(".local/share/kio").exists());
        assert!(!fake_home_dir.join(".local/share/nautilus-python").exists());
        assert!(windows_explorer_manifest_path(&real_home).is_file());
    }
    assert!(rep.status.enabled);
    assert!(store.file_manager_badges_enabled().unwrap());
    for t in &rep.status.targets {
        assert!(t.installed, "target {} should be installed", t.id);
    }

    // Simulate Python file manager creating `__pycache__/openboxsync_badges.cpython-312.pyc`
    #[cfg(not(windows))]
    {
        let pycache_dir = fake_home_dir.join(".local/share/nautilus-python/extensions/__pycache__");
        fs::create_dir_all(&pycache_dir).unwrap();
        fs::write(
            pycache_dir.join("openboxsync_badges.cpython-312.pyc"),
            b"bytecode",
        )
        .unwrap();
    }

    // Moving AppImage triggers self-heal when enabled
    let moved_exec = tmp.path().join("Moved-OpenBoxSync-x86_64.AppImage");
    fs::write(&moved_exec, b"#!/bin/sh\n").unwrap();
    assert!(heal_file_manager_badges_with_caps(
        Some(&store),
        &app_paths,
        &real_home,
        true,
        Some(&moved_exec),
        false,
        &all_caps,
    )
    .unwrap());

    // Same version + same exec_path + same caps is a fast no-op on subsequent startups
    assert!(!heal_file_manager_badges_with_caps(
        Some(&store),
        &app_paths,
        &real_home,
        true,
        Some(&moved_exec),
        false,
        &all_caps,
    )
    .unwrap());

    // Older `app_version` in `badges.json` triggers automatic refresh
    let cfg_file = badges_config_path(&real_home);
    let mut stale_cfg: BadgesRuntimeConfig =
        serde_json::from_str(&fs::read_to_string(&cfg_file).unwrap()).unwrap();
    stale_cfg.app_version = "0.3.0".to_string();
    fs::write(&cfg_file, serde_json::to_vec_pretty(&stale_cfg).unwrap()).unwrap();
    assert!(heal_file_manager_badges_with_caps(
        Some(&store),
        &app_paths,
        &real_home,
        true,
        Some(&moved_exec),
        false,
        &all_caps,
    )
    .unwrap());

    // Older schema `version` (`4` -> `5`) also triggers automatic self-heal
    let mut stale_ver_cfg: BadgesRuntimeConfig =
        serde_json::from_str(&fs::read_to_string(&cfg_file).unwrap()).unwrap();
    stale_ver_cfg.version = 4;
    fs::write(
        &cfg_file,
        serde_json::to_vec_pretty(&stale_ver_cfg).unwrap(),
    )
    .unwrap();
    assert!(heal_file_manager_badges_with_caps(
        Some(&store),
        &app_paths,
        &real_home,
        true,
        Some(&moved_exec),
        false,
        &all_caps,
    )
    .unwrap());
    let healed_cfg: BadgesRuntimeConfig =
        serde_json::from_str(&fs::read_to_string(&cfg_file).unwrap()).unwrap();
    assert_eq!(healed_cfg.version, BADGES_CONFIG_SCHEMA_VERSION);
    #[cfg(not(windows))]
    {
        let kde_after = fs::read_to_string(
            fake_home_dir.join(".local/share/kio/servicemenus/openboxsync.desktop"),
        )
        .unwrap();
        assert!(kde_after.contains("Name=Copy Box Link"));
        assert!(kde_after.contains("Name=Open on Box Website"));
    }
    #[cfg(windows)]
    {
        assert!(windows_explorer_manifest_path(&real_home).is_file());
        assert!(!fake_home_dir.join(".local/share/kio").exists());
    }

    // 3. Uninstall: 100% of files, pycache, icons, and empty directories in `real_home` are removed!
    let unrep = uninstall_file_manager_badges(Some(&store), &app_paths, &real_home, false).unwrap();
    assert!(!unrep.status.enabled);
    assert!(!unrep.status.dolphin_plugin_binary_installed);
    assert!(!store.file_manager_badges_enabled().unwrap());

    let leftovers: Vec<_> = fs::read_dir(&fake_home_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert!(
        leftovers.is_empty(),
        "expected zero leftovers in isolated RealUserHome after uninstall, found: {leftovers:?}"
    );
}

#[cfg(not(windows))]
#[test]
fn test_detected_only_install_nemo_fallback_transition_and_startup_healing_for_new_file_manager() {
    let tmp = TempDir::new().unwrap();
    let fake_home_dir = tmp.path().join("ubuntu-mint-home");
    fs::create_dir_all(&fake_home_dir).unwrap();
    let real_home = RealUserHome::from_path(&fake_home_dir);

    let state_dir = tmp.path().join("state");
    let app_paths = AppPaths::from_root(&state_dir);
    app_paths.ensure_dirs().unwrap();
    let store = StateStore::open_in_app_paths(&app_paths).unwrap();
    let fake_exec = tmp.path().join("openboxsync");
    fs::write(&fake_exec, b"#!/bin/sh\n").unwrap();

    // 1. Fresh Linux Mint (Nemo only, WITHOUT `nemo-python` yet):
    //    must install ONLY Nemo (Python ext + native `.nemo_action` fallback) + icons,
    //    and MUST NOT create Dolphin, Nautilus, Caja, or Thunar files!
    let mint_no_py = HostFileManagerCapabilities {
        nemo_installed: true,
        nemo_python_available: false,
        python3_available: true,
        gio_available: true,
        ..HostFileManagerCapabilities::default()
    };
    let rep1 = install_file_manager_badges_with_caps(
        Some(&store),
        &app_paths,
        &real_home,
        &fake_exec,
        &BadgesInstallOptions::default(),
        &mint_no_py,
    )
    .unwrap();
    assert!(gtk_fm::nemo_ext_path(&real_home).is_file());
    assert!(gtk_fm::has_any_native_nemo_action(&real_home));
    assert!(!kde::kde_service_menu_path(&real_home).exists());
    assert!(!gtk_fm::nautilus_ext_path(&real_home).exists());
    assert!(!gtk_fm::caja_ext_path(&real_home).exists());
    assert!(!thunar::thunar_uca_path(&real_home).exists());
    let nemo_t1 = rep1.status.targets.iter().find(|t| t.id == "nemo").unwrap();
    assert!(nemo_t1.installed && nemo_t1.detected && nemo_t1.ready);
    assert!(nemo_t1
        .note
        .as_deref()
        .is_some_and(|n| n.contains("nemo-python")));

    // 2. Later, user installs `nemo-python` AND also installs XFCE `thunar`:
    //    daemon startup healing detects the new capability signature, automatically removes the
    //    duplicate native `.nemo_action` files, and installs Thunar `uca.xml` + shared helper!
    let mint_with_py_and_thunar = HostFileManagerCapabilities {
        nemo_installed: true,
        nemo_python_available: true,
        thunar_installed: true,
        python3_available: true,
        gio_available: true,
        ..HostFileManagerCapabilities::default()
    };
    assert!(
        heal_file_manager_badges_with_caps(
            Some(&store),
            &app_paths,
            &real_home,
            true,
            Some(&fake_exec),
            false,
            &mint_with_py_and_thunar,
        )
        .unwrap(),
        "startup healing must detect newly installed nemo-python and Thunar"
    );
    assert!(gtk_fm::nemo_ext_path(&real_home).is_file());
    assert!(
        !gtk_fm::has_any_native_nemo_action(&real_home),
        "native .nemo_action files must be removed once nemo-python is detected to prevent duplicate menus"
    );
    assert!(thunar::thunar_uca_path(&real_home).is_file());
    assert!(gtk_fm::shared_helper_py_path(&real_home).is_file());
    assert!(!kde::kde_service_menu_path(&real_home).exists());
    assert!(!gtk_fm::nautilus_ext_path(&real_home).exists());

    // Subsequent startup with same capabilities is a strict no-op.
    assert!(!heal_file_manager_badges_with_caps(
        Some(&store),
        &app_paths,
        &real_home,
        true,
        Some(&fake_exec),
        false,
        &mint_with_py_and_thunar,
    )
    .unwrap());

    // 3. Uninstall removes everything across Nemo, Thunar, icons, and config with 0 leftovers!
    uninstall_file_manager_badges(Some(&store), &app_paths, &real_home, false).unwrap();
    assert!(
        fs::read_dir(&fake_home_dir).unwrap().next().is_none(),
        "uninstall must leave zero leftovers in real_home"
    );
}

#[test]
fn test_qt_plugin_path_prepend_and_remove_preserves_other_entries() {
    let dir = Path::new("/home/tester/.local/lib/qt6/plugins");
    assert_eq!(
        kde::prepend_qt_plugin_dir(None, dir),
        "/home/tester/.local/lib/qt6/plugins"
    );
    assert_eq!(
        kde::prepend_qt_plugin_dir(Some("/opt/custom/plugins:/usr/lib/qt6/plugins"), dir),
        "/home/tester/.local/lib/qt6/plugins:/opt/custom/plugins:/usr/lib/qt6/plugins"
    );
    // Idempotent when already present
    assert_eq!(
        kde::prepend_qt_plugin_dir(
            Some("/opt/custom/plugins:/home/tester/.local/lib/qt6/plugins"),
            dir
        ),
        "/home/tester/.local/lib/qt6/plugins:/opt/custom/plugins"
    );

    assert_eq!(
        kde::remove_qt_plugin_dir(Some("/home/tester/.local/lib/qt6/plugins"), dir),
        None
    );
    assert_eq!(
        kde::remove_qt_plugin_dir(
            Some("/home/tester/.local/lib/qt6/plugins:/opt/custom/plugins"),
            dir
        ),
        Some("/opt/custom/plugins".to_string())
    );
}

#[test]
fn test_render_nemo_action_files_escapes_percent_in_paths_while_preserving_token() {
    let real_home = RealUserHome::from_path("/home/alice");
    let app_paths = AppPaths::from_root("/opt/state%P/home");
    let actions = render_nemo_action_files(
        Path::new("/opt/100%F/OpenBoxSync%p.AppImage"),
        &app_paths,
        &real_home,
    );
    assert_eq!(actions.len(), NEMO_NATIVE_ACTION_FILENAMES.len());
    for (name, content) in actions {
        let exec_line = content
            .lines()
            .find(|l| l.starts_with("Exec="))
            .unwrap_or_else(|| panic!("missing Exec= in {name}"));
        assert!(
            exec_line.contains("100%%F/OpenBoxSync%%p.AppImage"),
            "{name}: expected escaped %% in AppImage path, got: {exec_line}"
        );
        assert!(
            exec_line.contains("state%%P/home"),
            "{name}: expected escaped %% in state path, got: {exec_line}"
        );
        assert!(
            !exec_line.contains("100%F") && !exec_line.contains("state%P"),
            "{name}: unescaped % token in Exec= path: {exec_line}"
        );
        assert!(
            exec_line.ends_with(" sh %F"),
            "{name}: trailing Nemo placeholder %F must remain unescaped: {exec_line}"
        );
    }
}
