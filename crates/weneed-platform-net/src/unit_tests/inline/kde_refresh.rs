// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Check the configuration visible to KIO at notification time without a live desktop.
use super::ownership::plan_for;
use super::*;

struct KdeCommands {
    desktop: MockLinuxRunner,
    use_kf5: bool,
    reject_https: bool,
    observed: Mutex<Vec<HashMap<String, String>>>,
}

impl KdeCommands {
    fn new(use_kf5: bool, reject_https: bool) -> Arc<Self> {
        Arc::new(Self {
            desktop: MockLinuxRunner::kde(),
            use_kf5,
            reject_https,
            observed: Mutex::default(),
        })
    }

    fn state(&self) -> HashMap<String, String> {
        self.desktop.kde.lock().expect("proxy settings").clone()
    }
}

impl CommandRunner for KdeCommands {
    fn env_var(&self, name: &str) -> Option<String> {
        self.desktop.env_var(name)
    }

    fn run(&self, program: &str, args: &[&str]) -> io::Result<CmdOutput> {
        let command = match program {
            "kreadconfig6" | "kwriteconfig6" if self.use_kf5 => {
                return Err(io::Error::from(io::ErrorKind::NotFound));
            }
            "kreadconfig5" if self.use_kf5 => "kreadconfig6",
            "kwriteconfig5" if self.use_kf5 => "kwriteconfig6",
            "dbus-send" => {
                self.desktop.run(program, args)?;
                self.observed
                    .lock()
                    .expect("notification history")
                    .push(self.state());
                // Exercise both failure modes of the optional session command.
                if self.use_kf5 {
                    return Err(io::Error::from(io::ErrorKind::NotFound));
                }
                return Ok(CmdOutput {
                    success: false,
                    ..Default::default()
                });
            }
            other => other,
        };
        if command == "kwriteconfig6"
            && self.reject_https
            && args.windows(2).any(|pair| pair == ["--key", "httpsProxy"])
        {
            return Ok(CmdOutput {
                success: false,
                ..Default::default()
            });
        }
        self.desktop.run(command, args)
    }
}

#[test]
fn session_signal_failure_keeps_the_applied_and_restored_snapshots() {
    for platform in [TunHostPlatform::Linux, TunHostPlatform::FreeBsd] {
        for use_kf5 in [true, false] {
            let runner = KdeCommands::new(use_kf5, false);
            let original = runner.state();
            let plan = plan_for(platform, "http", 19080);
            let mut guard =
                SystemProxyGuard::apply_gnome_kde_with_runner(&plan, runner.clone(), None)
                    .expect("an unavailable session bus cannot undo persisted settings");
            let applied = runner.state();
            assert_eq!(applied["ProxyType"], "1");
            assert_eq!(applied["httpProxy"], "http://127.0.0.1:19080");
            assert_eq!(applied["httpsProxy"], applied["httpProxy"]);
            guard.restore();
            drop(guard);
            assert_eq!(runner.state(), original);
            assert_eq!(
                *runner.observed.lock().expect("signals"),
                [applied, original]
            );
        }
    }
}

#[test]
fn failed_write_notifies_only_after_rollback() {
    let runner = KdeCommands::new(false, true);
    let original = runner.state();
    let plan = plan_for(TunHostPlatform::Linux, "http", 19080);
    let error = SystemProxyGuard::apply_gnome_kde_with_runner(&plan, runner.clone(), None)
        .err()
        .expect("reject a partial KDE update");
    assert!(error.to_string().contains("httpsProxy"), "{error}");
    assert_eq!(runner.state(), original);
    assert_eq!(*runner.observed.lock().expect("signals"), [original]);
}
