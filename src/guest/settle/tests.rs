use super::*;
use std::{path::PathBuf, process::Stdio};

const USER: u32 = 4242;

// Stands for /proc, with the test's own programs shown as the guest user's.
struct Listing(tempfile::TempDir);
impl Listing {
    fn status(&self, pid: u32) -> PathBuf {
        self.0.path().join(pid.to_string())
    }
    fn show(&self, pid: u32, parent: u32, uid: u32, state: &str) {
        std::fs::create_dir(self.status(pid)).unwrap();
        let status = format!(
            "Name:\tprogram\nState:\t{state}\nPPid:\t{parent}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"
        );
        std::fs::write(self.status(pid).join("status"), status).unwrap();
    }
    // Runs `script` with its own listing entry as $1.
    async fn program(&self, script: &str) -> tokio::process::Child {
        let ready = self.0.path().join("ready");
        let script = format!(
            "entry={}/$$\n{script}\n: > {}\nwhile :; do sleep 0.05; done",
            self.0.path().display(),
            ready.display()
        );
        let child = tokio::process::Command::new("/bin/sh")
            .args(["-c", &script])
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        while !ready.exists() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        std::fs::remove_file(ready).unwrap();
        child
    }
}

#[tokio::test]
async fn a_program_is_asked_to_end_before_its_children_and_has_time_to_save() {
    let listing = Listing(tempfile::tempdir().unwrap());
    let saved = listing.0.path().join("saved");
    // Like a browser, it saves with the help of a child, which must not have been ended first.
    let mut child = listing.program("trap 'exit 1' TERM").await;
    let mut browser = listing
        .program(&format!(
            "trap 'sleep 0.3; kill -0 {pid} && echo cookies > {saved}; rm -r {root}/{pid} $entry; exit 0' TERM",
            pid = child.id().unwrap(),
            saved = saved.display(),
            root = listing.0.path().display(),
        ))
        .await;
    let mut other = listing.program("").await;
    listing.show(browser.id().unwrap(), 1, USER, "S (sleeping)");
    listing.show(
        child.id().unwrap(),
        browser.id().unwrap(),
        USER,
        "S (sleeping)",
    );
    listing.show(other.id().unwrap(), 1, 0, "S (sleeping)");
    listing.show(1, 0, USER, "Z (zombie)");
    std::fs::create_dir(listing.0.path().join("sys")).unwrap();

    let began = Instant::now();
    programs(listing.0.path(), USER).await.unwrap();
    assert!(began.elapsed() < TOP);
    assert_eq!(std::fs::read_to_string(saved).unwrap(), "cookies\n");
    assert!(browser.wait().await.unwrap().success());
    assert!(child.try_wait().unwrap().is_none());
    assert!(
        other.try_wait().unwrap().is_none(),
        "another user's program"
    );
}

#[tokio::test]
async fn a_program_that_ignores_the_request_delays_a_stop_by_a_bounded_time() {
    let listing = Listing(tempfile::tempdir().unwrap());
    let mut stubborn = listing.program("trap '' TERM").await;
    listing.show(stubborn.id().unwrap(), 1, USER, "S (sleeping)");
    let began = Instant::now();
    programs(listing.0.path(), USER).await.unwrap();
    let took = began.elapsed();
    assert!((TOP + REST..TOP + REST * 3).contains(&took), "{took:?}");
    assert!(stubborn.try_wait().unwrap().is_none());
}
