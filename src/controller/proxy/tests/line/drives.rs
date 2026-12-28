use super::*;
use crate::{
    controller::drives::{Drives, Moved, in_order_of_return},
    drive::FILE,
};
use std::path::{Path, PathBuf};

const OTHER: &str = "system:serviceaccount:dekopon:other";
const DISK_GIB: u64 = 4;

fn keep_disks(controller: &mut Controller, files: &Path, gib: u64) {
    let root = files.join("drives");
    std::fs::create_dir(&root).unwrap();
    controller.drives = Some(Drives::open(&root).unwrap());
    let config = Arc::get_mut(&mut controller.config).unwrap();
    config.jails.as_mut().unwrap().drives_host_path = Some(root);
    config.budget.disks = std::num::NonZeroU64::new(gib);
    config.budget.memory = std::num::NonZeroU64::new(1152 * 8).unwrap();
    config.budget.per_caller.running = std::num::NonZeroU32::new(8).unwrap();
    config.auth.subjects.push(OTHER.into());
}
async fn keeping(gib: u64) -> Stack {
    Stack::with(|controller, files| keep_disks(controller, files, gib)).await
}
impl Stack {
    fn root(&self) -> PathBuf {
        self.f._files.path().join("drives")
    }
    fn drives(&self) -> Vec<PathBuf> {
        let entries = std::fs::read_dir(self.root()).unwrap();
        entries.map(|entry| entry.unwrap().path()).collect()
    }
    fn drive(&self, subject: &str, vm: &str) -> PathBuf {
        let (profile, name) = vm.split_once('.').unwrap();
        let key = Key::of(subject, profile, name);
        self.f.controller.drives.as_ref().unwrap().directory(&key)
    }
    // What a jail and its guest leave on the disk.
    fn write(&self, vm: &str) -> PathBuf {
        let file = self.drive(SUBJECT, vm).join(FILE);
        std::fs::write(&file, "x".repeat(3 << 20)).unwrap();
        file
    }
    fn used(&self, vm: &str, at: u64) {
        let (profile, name) = vm.split_once('.').unwrap();
        let key = Key::of(SUBJECT, profile, name);
        let drives = self.f.controller.drives.as_ref().unwrap();
        let at = std::time::UNIX_EPOCH + Duration::from_secs(at);
        drives.touch(&key, at).unwrap();
    }
    fn end_vm(&self, vm: &str) -> JoinHandle<TestResponse> {
        let client = Arc::clone(&self.client);
        let path = format!("/v1/sessions/{vm}/stop");
        tokio::spawn(async move { client.post(path).send().await })
    }
    async fn run(&self, vm: &str) {
        executed(self.command(vm, "run"), "run").await;
    }
    async fn stopped(&self, vm: &str) {
        answer(self.end_vm(vm))
            .await
            .assert_status(StatusCode::NO_CONTENT);
    }
    async fn listed(&self) -> Value {
        let listed = self.client.get("/v1/sessions").send().await;
        listed.0.into_body().into_json().await.unwrap()
    }
    async fn stopped_names(&self) -> Vec<String> {
        let listed = self.listed().await;
        let stopped = listed["stopped"].as_array().unwrap().iter();
        stopped
            .map(|vm| vm["name"].as_str().unwrap().to_owned())
            .collect()
    }
    fn pods_made(&self) -> Vec<Value> {
        let captured = self.f.captured.lock().unwrap();
        let made = captured.iter().filter(|made| made["kind"] == "Pod");
        made.cloned().collect()
    }
    // The bytes a jail gives a disk before its first start.
    fn grow(&self, vm: &str, gib: u64) {
        let file = std::fs::File::create(self.drive(SUBJECT, vm).join(FILE)).unwrap();
        file.set_len(gib << 30).unwrap();
    }
    async fn refused_for_disk(&self, vm: &str, most: u64, held: u64, needed: u64) {
        let refused = answer(self.command(vm, "refused")).await;
        refused.assert_status(StatusCode::BAD_REQUEST);
        refused
            .assert_json(json!({"outcome":"not_executed","reason":"quota","message":format!(
                "This machine's VM disks may use {most} MiB, and running VMs and stopped ones whose disk cannot be deleted now hold {held}; this one needs {needed}. No disk was deleted. Send it again in a minute, and tell the operator if it is refused twice."
            )}))
            .await;
    }
    async fn restart(&mut self) {
        self.f.restart().await;
        let token = self.auth.token(&self.auth.claims(), "ec");
        let endpoint = self.f.api_endpoint(&self.auth).await;
        self.client = Arc::new(
            TestClient::new(endpoint).default_header("Authorization", format!("Bearer {token}")),
        );
    }
    // Restarts the runner as if the operator had changed its file.
    async fn restart_with(&mut self, change: impl FnOnce(&mut Config)) {
        self.client = Arc::new(TestClient::new(
            poem::endpoint::make_sync(|_| "").map_to_response().boxed(),
        ));
        let controller = Arc::get_mut(&mut self.f.controller).unwrap();
        change(Arc::get_mut(&mut controller.config).unwrap());
        self.restart().await;
    }
}
fn volume(pod: &Value) -> &str {
    let volumes = pod["spec"]["volumes"].as_array().unwrap().iter();
    let mut drives = volumes.filter(|volume| volume["name"] == "drive");
    let path = drives.next().unwrap()["hostPath"]["path"].as_str().unwrap();
    assert!(drives.next().is_none());
    path
}

#[tokio::test]
async fn a_stopped_vm_starts_again_on_its_own_disk_and_a_closed_one_on_a_new_one() {
    let s = keeping(40).await;
    s.run(VM).await;
    let first = s.pods_made().remove(0);
    let directory = s.drive(SUBJECT, VM);
    assert_eq!(Path::new(volume(&first)), directory);
    let jail = &first["spec"]["containers"][0];
    let args = jail["args"].as_array().unwrap();
    assert_eq!(args[args.len() - 2..], [json!("--drive"), json!("/drive")]);
    assert!(
        jail["volumeMounts"]
            .as_array()
            .unwrap()
            .contains(&json!({"name":"drive","mountPath":"/drive"}))
    );
    assert!(
        first["spec"]["volumes"]
            .as_array()
            .unwrap()
            .contains(&json!({"name":"runtime","emptyDir":{"sizeLimit":"64Mi"}}))
    );
    let mode = std::os::unix::fs::PermissionsExt::mode(
        &std::fs::metadata(&directory).unwrap().permissions(),
    );
    assert_eq!(
        mode & 0o7777,
        0o2770,
        "the jail makes files as root that its VMM and its disk check open as the group"
    );
    let disk = s.write(VM);
    let listed = s.listed().await;
    assert_eq!(listed["stopped"], json!([]));
    assert_eq!(listed["sessions"][0]["diskMiB"], 4096);
    assert_eq!(listed["sessions"][0]["diskUsedMiB"], 3);

    s.stopped(VM).await;
    assert!(s.f.pods.lock().unwrap().is_empty());
    let mut listed = s.listed().await;
    let idle = listed["stopped"][0]["idleSeconds"].take();
    assert!(idle.as_u64().unwrap() < 5);
    listed.as_object_mut().unwrap().remove("profiles").unwrap();
    assert_eq!(
        listed,
        json!({"sessions":[],"stopped":[
            {"name":"default","profile":"travel","diskMiB":4096,"diskUsedMiB":3,"idleSeconds":null}
        ],"budget":{"memoryMiB":9216,"memoryInUseMiB":0,"sessionsInUse":0,"maxSessions":8}})
    );
    s.stopped(VM).await;

    s.run(VM).await;
    assert_eq!(volume(&s.pods_made()[1]), volume(&first));
    assert!(disk.exists());
    assert_eq!(s.listed().await["stopped"], json!([]));

    for running in [true, false] {
        if !running {
            s.run(VM).await;
            s.write(VM);
            s.stopped(VM).await;
        }
        answer(s.close(VM))
            .await
            .assert_status(StatusCode::NO_CONTENT);
        assert!(s.drives().is_empty(), "running: {running}");
        assert_eq!(s.listed().await["stopped"], json!([]));
        answer(s.close(VM))
            .await
            .assert_status(StatusCode::NOT_FOUND);
    }
    s.run(VM).await;
    assert!(!disk.exists());
    let id = s.id(VM);
    s.f.age(&id, 300);
    s.f.controller.reap(now()).await;
    assert_eq!(
        *s.f.graces.lock().unwrap(),
        [20, 1, 20, 20],
        "stop, close, stop, idle: a guest whose disk stays has time to write it"
    );
    s.stop().await;
}

#[tokio::test]
async fn a_runner_killed_after_a_stopped_vms_pod_ends_lists_its_disk_as_stopped() {
    for pod_is_gone in [true, false] {
        let mut s = keeping(40).await;
        s.run(VM).await;
        let disk = s.write(VM);
        s.f.lingers.store(true, Ordering::SeqCst);
        let stop = s.end_vm(VM);
        until(|| {
            let pods = s.f.pods.lock().unwrap();
            let pod = pods.values().next().unwrap();
            !pod["metadata"]["deletionTimestamp"].is_null()
        })
        .await;
        stop.abort();
        if pod_is_gone {
            s.f.pods.lock().unwrap().clear();
        }
        s.restart().await;
        if !pod_is_gone {
            let listed = s.listed().await;
            assert_eq!(listed["sessions"][0]["state"], "down");
            assert_eq!(listed["stopped"], json!([]), "its pod may still write");
            s.f.pods.lock().unwrap().clear();
            s.f.controller.reap(now()).await;
        }
        assert_eq!(s.stopped_names().await, ["default"]);
        assert_eq!(s.listed().await["sessions"], json!([]));
        s.f.lingers.store(false, Ordering::SeqCst);
        s.run(VM).await;
        assert!(disk.exists());
        s.stop().await;
    }
}

#[tokio::test]
async fn two_callers_with_one_name_never_start_on_each_others_disk() {
    let mut s = keeping(40).await;
    s.run(VM).await;
    let (_connected, caller) = Caller::connect();
    let theirs = s.f.exec_as(OTHER, VM, caller).await;
    assert!(theirs.is_ok());
    let made = s.pods_made();
    assert_eq!(Path::new(volume(&made[0])), s.drive(SUBJECT, VM));
    assert_eq!(Path::new(volume(&made[1])), s.drive(OTHER, VM));
    assert_ne!(volume(&made[0]), volume(&made[1]));
    s.f.controller.stop(OTHER, VM).await.ok().unwrap();
    s.stopped(VM).await;
    assert_eq!(
        s.stopped_names().await,
        ["default"],
        "only the caller's own"
    );

    // Only the record beside a disk says whose it is.
    let (mine, theirs) = (s.drive(SUBJECT, VM), s.drive(OTHER, VM));
    std::fs::remove_dir_all(&theirs).unwrap();
    std::fs::rename(&mine, &theirs).unwrap();
    s.restart().await;
    let (_connected, caller) = Caller::connect();
    let refused = s.f.exec_as(OTHER, VM, caller).await;
    assert!(matches!(refused, Err(Error::Disk(_))));
    assert_eq!(s.pods_made().len(), 2);
    assert!(
        theirs.exists(),
        "a disk nobody can account for is left alone"
    );
    s.stop().await;
}

#[tokio::test]
async fn a_disk_that_needs_room_takes_the_least_recently_used_stopped_one_and_never_a_running_one()
{
    let s = keeping(4 * DISK_GIB).await;
    for (vm, at) in [("travel.a", 300), ("travel.b", 100), ("travel.c", 200)] {
        s.run(vm).await;
        s.stopped(vm).await;
        s.used(vm, at);
    }
    s.run("travel.running").await;
    s.used("travel.running", 1);
    assert_eq!(s.stopped_names().await, ["a", "b", "c"]);

    s.run("travel.new").await;
    assert_eq!(s.stopped_names().await, ["a", "c"]);
    assert!(!s.drive(SUBJECT, "travel.b").exists());

    // Something still holds the older of the two.
    let held = std::fs::File::open(s.drive(SUBJECT, "travel.c")).unwrap();
    held.lock().unwrap();
    s.run("travel.newer").await;
    assert_eq!(s.stopped_names().await, ["c"]);
    drop(held);
    s.run("travel.newest").await;
    assert_eq!(s.stopped_names().await, [""; 0]);
    assert_eq!(s.drives().len(), 4);

    let refused = answer(s.command("travel.last", "refused")).await;
    refused.assert_status(StatusCode::BAD_REQUEST);
    let refused = refused.0.into_body().into_json::<Value>().await.unwrap();
    assert_eq!(refused["reason"], "quota");
    let message = refused["message"].as_str().unwrap();
    assert!(
        message.starts_with("This machine's VM disks may use 16384 MiB and running VMs hold 16384, which is not deleted for room; this one needs 4096. Yours: "),
        "{message}"
    );
    assert_eq!(s.drives().len(), 4);
    assert!(!s.ran().contains(&"refused".to_owned()));
    s.stop().await;
}

#[tokio::test]
async fn a_vm_that_was_admitted_and_never_started_takes_no_room_from_a_stopped_one() {
    #[derive(Clone, Copy, Debug)]
    enum Unstarted {
        LoginNotChecked,
        CallerGone,
    }
    for unstarted in [Unstarted::LoginNotChecked, Unstarted::CallerGone] {
        let s = keeping(2 * DISK_GIB).await;
        for vm in ["travel.a", "travel.b"] {
            s.run(vm).await;
            s.stopped(vm).await;
        }
        let admitted = match unstarted {
            Unstarted::LoginNotChecked => {
                let vm = s.f.controller.claim(SUBJECT, "travel.c", Use::Command);
                Some(vm.unwrap())
            }
            Unstarted::CallerGone => {
                let (connected, caller) = Caller::connect();
                drop(connected);
                let gone = s.f.exec_as(SUBJECT, "travel.c", caller).await;
                assert!(matches!(gone, Err(Error::HungUp)));
                None
            }
        };
        assert_eq!(s.f.controller.sessions.lock().unwrap().len(), 1);
        s.run("travel.b").await;
        assert_eq!(s.stopped_names().await, ["a"], "{unstarted:?}");
        assert!(!s.drive(SUBJECT, "travel.c").exists());

        // Once it does start, it needs the room.
        drop(admitted);
        s.run("travel.c").await;
        assert_eq!(s.stopped_names().await, [""; 0], "{unstarted:?}");
        assert!(s.drive(SUBJECT, "travel.b").exists());
        assert_eq!(s.drives().len(), 2);
        s.stop().await;
    }
}

#[tokio::test]
async fn a_start_that_cannot_get_enough_room_deletes_nobodys_disk() {
    let mut s = keeping(2 * DISK_GIB).await;
    for (vm, at) in [("travel.a", 100), ("travel.b", 200)] {
        s.run(vm).await;
        s.stopped(vm).await;
        s.used(vm, at);
    }
    let record = |s: &Stack, vm| {
        let record = s.drive(SUBJECT, vm).join("drive.json");
        std::fs::metadata(record).unwrap().modified().unwrap()
    };
    let before = [record(&s, "travel.a"), record(&s, "travel.b")];
    s.restart_with(|config| {
        config.shapes.0[0].1.disk = std::num::NonZeroU32::new(8192).unwrap();
    })
    .await;
    for held in ["travel.a", "travel.b"] {
        let lock = std::fs::File::open(s.drive(SUBJECT, held)).unwrap();
        lock.lock().unwrap();
        s.refused_for_disk("travel.big", 8192, 4096, 8192).await;
        assert_eq!(s.stopped_names().await, ["a", "b"], "{held} is held");
        assert_eq!(s.drives().len(), 2);
        assert_eq!(s.listed().await["sessions"], json!([]));
    }
    let mode = |mode| {
        let mode = std::os::unix::fs::PermissionsExt::from_mode(mode);
        std::fs::set_permissions(s.root(), mode).unwrap();
    };
    mode(0o500);
    s.refused_for_disk("travel.big", 8192, 8192, 8192).await;
    mode(0o700);
    assert_eq!(
        s.stopped_names().await,
        ["a", "b"],
        "neither can be renamed"
    );
    assert_eq!([record(&s, "travel.a"), record(&s, "travel.b")], before);
    s.run("travel.big").await;
    assert_eq!(s.drives(), [s.drive(SUBJECT, "travel.big")]);
    s.stop().await;
}

#[tokio::test]
async fn a_disk_of_another_image_needs_no_room_to_start() {
    let s = keeping(DISK_GIB).await;
    s.run(VM).await;
    s.stopped(VM).await;
    let disk = s.write(VM);
    let record = s.drive(SUBJECT, VM).join("drive.json");
    let written = std::fs::read_to_string(&record).unwrap();
    let mut outdated: Value = serde_json::from_str(&written).unwrap();
    outdated["image"] = json!(format!("sha256:{}", "d".repeat(64)));
    std::fs::write(&record, outdated.to_string()).unwrap();
    std::fs::create_dir(s.root().join("0".repeat(64))).unwrap();

    let vm = s.f.controller.claim(SUBJECT, VM, Use::Command).unwrap();
    s.f.controller.attach(&vm.key).unwrap();
    assert!(disk.exists());
    assert_eq!(s.drives().len(), 2);
    drop(vm);
    s.stop().await;
}

#[test]
fn a_disk_taken_for_room_comes_back_as_it_was_when_the_start_fails_after_all() {
    let root = tempfile::tempdir().unwrap();
    let drives = Drives::open(root.path()).unwrap();
    let key = Key::of(SUBJECT, "travel", "a");
    let image = format!("guest@sha256:{}", "a".repeat(64));
    drives.create(&key, &image, 4096).unwrap();
    let file = drives.directory(&key).join(FILE);
    std::fs::write(&file, "files").unwrap();
    let used = std::time::UNIX_EPOCH + Duration::from_secs(100);
    drives.touch(&key, used).unwrap();

    let new = Key::of(SUBJECT, "travel", "new");
    let moved = drives.make_way(&key, &new).unwrap();
    assert!(drives.find(&key).unwrap().is_none());
    moved.restore();
    assert_eq!(drives.find(&key).unwrap().unwrap().last_used(), 100);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "files");
    let moved = drives.make_way(&key, &new).unwrap();
    moved.delete().unwrap().clear();
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
}

#[tokio::test]
async fn a_runner_killed_while_it_makes_room_loses_no_disk_that_nothing_replaced() {
    for new_exists in [false, true] {
        let mut s = keeping(2 * DISK_GIB).await;
        for (vm, at) in [("travel.a", 100), ("travel.b", 200)] {
            s.run(vm).await;
            s.stopped(vm).await;
            s.write(vm);
            s.used(vm, at);
        }
        s.restart_with(|config| {
            config.shapes.0[0].1.disk = std::num::NonZeroU32::new(8192).unwrap();
        })
        .await;
        {
            let controller = &s.f.controller;
            let vm = controller.claim(SUBJECT, "travel.big", Use::Command);
            let vm = vm.unwrap();
            let drives = controller.drives.as_ref().unwrap();
            let sessions = controller.sessions.lock().unwrap();
            let new = sessions[&vm.key].drive.as_ref().unwrap();
            let mut moved = Vec::new();
            if new_exists {
                controller.make_ready(drives, &sessions, new, &mut moved)
            } else {
                controller.make_room(drives, &sessions, new, &mut moved)
            }
            .unwrap();
            assert_eq!(moved.len(), 2);
        }
        assert!(!s.drive(SUBJECT, "travel.a").exists());
        assert!(!s.drive(SUBJECT, "travel.b").exists());

        s.restart().await;
        if new_exists {
            assert_eq!(s.drives(), [s.drive(SUBJECT, "travel.big")]);
            assert_eq!(s.stopped_names().await, ["big"]);
        } else {
            assert_eq!(s.stopped_names().await, ["a", "b"]);
            assert_eq!(s.drives().len(), 2);
            let drives = s.f.controller.drives.as_ref().unwrap();
            for (name, used) in [("a", 100), ("b", 200)] {
                let key = Key::of(SUBJECT, "travel", name);
                assert_eq!(drives.find(&key).unwrap().unwrap().last_used(), used);
                let file = std::fs::read(drives.directory(&key).join(FILE)).unwrap();
                assert_eq!(file, "x".repeat(3 << 20).as_bytes());
            }
            s.run("travel.a").await;
            assert_eq!(s.stopped_names().await, ["b"]);
        }
        s.stop().await;
    }
}

fn made(drives: &Drives, name: &str, files: &str) -> Key {
    let key = Key::of(SUBJECT, "travel", name);
    let image = format!("guest@sha256:{}", "a".repeat(64));
    drives.create(&key, &image, 4096).unwrap();
    std::fs::write(drives.directory(&key).join(FILE), files).unwrap();
    key
}
fn files(drives: &Drives, key: &Key) -> String {
    std::fs::read_to_string(drives.directory(key).join(FILE)).unwrap()
}

#[test]
fn a_runner_killed_while_it_puts_disks_back_puts_the_rest_back_at_its_next_start() {
    for back in 0..=3 {
        let root = tempfile::tempdir().unwrap();
        let drives = Drives::open(root.path()).unwrap();
        let own = made(&drives, "own", "own");
        let others = ["a", "b"].map(|name| made(&drives, name, name));
        let mut moved = vec![drives.make_way(&own, &own).unwrap()];
        moved.extend(others.iter().map(|key| drives.make_way(key, &own).unwrap()));
        in_order_of_return(moved)
            .into_iter()
            .take(back)
            .for_each(Moved::restore);

        let drives = Drives::open(root.path()).unwrap();
        assert_eq!(files(&drives, &own), "own", "{back} were back");
        for (key, name) in others.iter().zip(["a", "b"]) {
            assert_eq!(files(&drives, key), name, "{back} were back");
        }
        assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 3);
    }
}

#[test]
fn a_moved_disk_never_replaces_a_newer_one_of_its_vm_and_an_unreadable_one_is_left() {
    let root = tempfile::tempdir().unwrap();
    let drives = Drives::open(root.path()).unwrap();
    let new = Key::of(SUBJECT, "travel", "new");
    let key = made(&drives, "a", "old");
    drop(drives.make_way(&key, &new).unwrap());
    made(&drives, "a", "newer");
    let drives = Drives::open(root.path()).unwrap();
    assert_eq!(files(&drives, &key), "newer");
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 1);

    std::fs::write(drives.directory(&key).join("drive.json"), "{").unwrap();
    drop(drives.make_way(&key, &new).unwrap());
    let drives = Drives::open(root.path()).unwrap();
    assert!(!drives.directory(&key).exists());
    let left = std::fs::read_dir(root.path()).unwrap().next().unwrap();
    let left = left.unwrap().path().join(FILE);
    assert_eq!(std::fs::read_to_string(left).unwrap(), "newer");
}

#[tokio::test]
async fn a_disk_whose_record_cannot_be_read_stays_and_still_counts() {
    let mut s = keeping(2 * DISK_GIB).await;
    for vm in ["travel.a", "travel.lost"] {
        s.run(vm).await;
        s.stopped(vm).await;
    }
    // Reading a directory fails as a bad block does: with an I/O error, not as a missing file.
    let lost = s.drive(SUBJECT, "travel.lost");
    std::fs::remove_file(lost.join("drive.json")).unwrap();
    std::fs::create_dir(lost.join("drive.json")).unwrap();
    for restart in [false, true] {
        if restart {
            s.restart().await;
        }
        s.refused_for_disk("travel.new", 8192, 8192, 4096).await;
        assert_eq!(s.stopped_names().await, ["a"], "restart: {restart}");
    }
    s.run("travel.a").await;
    s.stopped("travel.a").await;

    s.grow("travel.lost", DISK_GIB);
    s.run("travel.new").await;
    assert_eq!(s.stopped_names().await, [""; 0], "its file has the size");
    assert!(lost.join(FILE).exists());
    answer(s.command("travel.lost", "refused"))
        .await
        .assert_status(StatusCode::BAD_GATEWAY);
    s.stop().await;
}

#[tokio::test]
async fn a_running_vm_found_with_an_unreadable_record_still_has_its_disk() {
    for size_is_known in [true, false] {
        let mut s = keeping(3 * DISK_GIB).await;
        s.run(VM).await;
        if size_is_known {
            s.grow(VM, DISK_GIB);
        }
        let record = s.drive(SUBJECT, VM).join("drive.json");
        let written = std::fs::read(&record).unwrap();
        std::fs::remove_file(&record).unwrap();
        std::fs::create_dir(&record).unwrap();
        s.restart().await;
        let mib = if size_is_known { 4096 } else { 12288 };
        assert_eq!(s.listed().await["sessions"][0]["diskMiB"], mib);
        std::fs::remove_dir(&record).unwrap();
        std::fs::write(&record, written).unwrap();
        assert_eq!(s.listed().await["stopped"], json!([]), "its VM runs");
        s.stopped(VM).await;
        assert_eq!(s.stopped_names().await, ["default"]);
        s.stop().await;
    }
}

#[tokio::test]
async fn a_runner_killed_before_a_stop_is_recorded_still_knows_which_vm_was_used_last() {
    #[derive(Clone, Copy, Debug)]
    enum Last {
        Command,
        CopyIn,
        CutShort,
    }
    for last in [Last::Command, Last::CopyIn, Last::CutShort] {
        let mut s = keeping(2 * DISK_GIB).await;
        s.run("travel.a").await;
        // This request never gets to say that it ended.
        let cut_short = matches!(last, Last::CutShort).then(|| {
            let vm = s.f.controller.claim(SUBJECT, "travel.a", Use::Command);
            vm.unwrap()
        });
        s.run("travel.b").await;
        s.stopped("travel.b").await;
        s.used("travel.a", 100);
        s.used("travel.b", 200);
        match last {
            Last::Command => s.run("travel.a").await,
            Last::CopyIn => {
                s.gate.add_permits(1);
                answer(s.put("travel.a"))
                    .await
                    .assert_status(StatusCode::NO_CONTENT);
            }
            Last::CutShort => {}
        }
        s.f.lingers.store(true, Ordering::SeqCst);
        let stop = s.end_vm("travel.a");
        until(|| {
            let pods = s.f.pods.lock().unwrap();
            let mut pods = pods.values();
            pods.any(|pod| !pod["metadata"]["deletionTimestamp"].is_null())
        })
        .await;
        stop.abort();
        s.f.pods.lock().unwrap().clear();
        s.f.lingers.store(false, Ordering::SeqCst);
        s.restart().await;
        assert_eq!(s.stopped_names().await, ["a", "b"]);
        s.run("travel.new").await;
        assert_eq!(s.stopped_names().await, ["a"], "{last:?}");
        drop(cut_short);
        s.stop().await;
    }
}

#[tokio::test]
async fn a_command_waits_for_the_last_pod_to_leave_the_disk_and_makes_no_second_pod_before() {
    for closed in [false, true] {
        let s = keeping(40).await;
        s.run(VM).await;
        let disk = s.write(VM);
        s.f.lingers.store(true, Ordering::SeqCst);
        let ending = if closed { s.close(VM) } else { s.end_vm(VM) };
        until(|| {
            let sessions = s.f.controller.sessions.lock().unwrap();
            sessions.values().all(Session::is_retiring)
        })
        .await;
        let late = s.client.post(format!("/v1/sessions/{VM}/exec"));
        let late = late
            .body_json(&json!({"argv":["late"],"deadlineMs":1000}))
            .send()
            .await;
        late.assert_status_is_ok();
        late.assert_json(
            json!({"outcome":"not_executed","reason":"still_starting","message":
            "the VM is still stopping and has not started again; send it again in a minute"}),
        )
        .await;

        let next = s.command(VM, "next");
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!next.is_finished());
        assert_eq!(s.pods_made().len(), 1);
        s.f.pods.lock().unwrap().clear();
        answer(ending).await.assert_status(StatusCode::NO_CONTENT);
        executed(next, "next").await;
        assert_eq!(s.pods_made().len(), 2);
        assert_eq!(disk.exists(), !closed);
        assert_eq!(s.ran(), ["run", "next"]);
        s.stop().await;
    }
}

#[tokio::test]
async fn an_end_the_caller_did_not_ask_for_keeps_the_disk() {
    let mut s = keeping(40).await;
    s.run(VM).await;
    let disk = s.write(VM);
    for (idle, reason) in [(true, "idle"), (false, "max_seconds")] {
        let id = s.id(VM);
        if idle {
            s.f.age(&id, 300);
        } else {
            let mut sessions = s.f.controller.sessions.lock().unwrap();
            sessions.get_mut(&id).unwrap().created = 0;
        }
        s.f.controller.reap(now()).await;
        assert_eq!(s.listed().await["sessions"][0]["reason"], reason);
        s.run(VM).await;
        assert!(disk.exists(), "{reason}");
    }

    *s.f.pod_status.lock().unwrap() = Some(json!({"phase":"Failed"}));
    refused_with(s.command(VM, "a"), "boot_failure").await;
    s.f.controller.reap(now()).await;
    assert_eq!(s.stopped_names().await, ["default"]);
    refused_with(s.command(VM, "b"), "boot_failure").await;
    *s.f.pod_status.lock().unwrap() = None;
    assert!(disk.exists());

    s.run(VM).await;
    s.restart_with(|config| {
        let jails = config.jails.as_mut().unwrap();
        jails.image = format!("runner@sha256:{}", "b".repeat(64));
    })
    .await;
    s.f.controller.reap(now()).await;
    assert!(s.f.pods.lock().unwrap().is_empty());
    assert_eq!(s.stopped_names().await, ["default"]);
    assert!(disk.exists());
    s.stop().await;
}

#[tokio::test]
async fn a_changed_image_keeps_both_a_stopped_disk_and_one_still_in_use() {
    let mut s = keeping(40).await;
    s.run(VM).await;
    s.run("travel.stopped").await;
    s.stopped("travel.stopped").await;
    s.run("big.stopped").await;
    s.stopped("big.stopped").await;
    let running = s.write(VM);
    let stopped = s.write("travel.stopped");
    let mut big = None;
    s.restart_with(|config| {
        config.profiles.0[0].1.image = format!("moved/guest@sha256:{}", "0".repeat(64));
        big = config.profiles.0.pop();
    })
    .await;
    assert_eq!(
        s.drives().len(),
        3,
        "the same digest, and a profile that is gone"
    );
    s.restart_with(|config| {
        config.profiles.0[0].1.image = format!("guest@sha256:{}", "c".repeat(64));
        config.profiles.0.extend(big);
    })
    .await;
    assert_eq!(s.stopped_names().await, ["stopped", "stopped"]);
    s.stopped(VM).await;
    for vm in [VM, "travel.stopped"] {
        s.run(vm).await;
    }
    assert!(running.exists());
    assert!(stopped.exists());
    answer(s.close(VM))
        .await
        .assert_status(StatusCode::NO_CONTENT);
    assert!(!running.exists());
    assert!(stopped.exists());
    s.stop().await;
}

#[tokio::test]
async fn a_drive_keeps_the_size_it_was_made_with() {
    let mut s = keeping(40).await;
    let config = |s: &Stack| {
        let captured = s.f.captured.lock().unwrap();
        let secret = captured.last().unwrap()["data"]["config.json"].clone();
        let jail = STANDARD.decode(secret.as_str().unwrap()).unwrap();
        serde_json::from_slice::<Value>(&jail).unwrap()
    };
    s.run(VM).await;
    s.stopped(VM).await;
    s.restart_with(|config| {
        config.profiles.0[0].1.image = format!("guest@sha256:{}", "c".repeat(64));
        config.shapes.0[0].1.disk = std::num::NonZeroU32::new(8192).unwrap();
    })
    .await;
    for (vm, mib) in [(VM, 4096), ("travel.new", 8192)] {
        s.run(vm).await;
        let jail = config(&s);
        assert_eq!(jail["shapes"]["pw-1c1g"]["diskMiB"], mib);
        assert!(jail["jails"].get("drivesHostPath").is_none());
        let listed = s.listed().await;
        let mut listed = listed["sessions"].as_array().unwrap().iter();
        assert!(listed.any(|vm| vm["diskMiB"] == mib));
    }
    s.stop().await;
}

#[tokio::test]
async fn copying_out_starts_a_stopped_vm_unless_it_needs_a_login() {
    let mut s = keeping(40).await;
    let refused = async |s: &Stack, status: StatusCode, reason: &str| {
        let refused = answer(s.get(VM)).await;
        refused.assert_status(status);
        let refused = refused.0.into_body().into_json::<Value>().await.unwrap();
        assert_eq!(refused["reason"], reason);
    };
    refused(&s, StatusCode::NOT_FOUND, "not_running").await;
    s.run(VM).await;
    s.stopped(VM).await;
    let original = s.write(VM);
    for digest in ["c", "d"] {
        s.restart_with(|config| {
            config.profiles.0[0].1.image = format!("guest@sha256:{}", digest.repeat(64));
        })
        .await;
    }
    s.gate.add_permits(1);
    let copied = answer(s.get(VM)).await;
    assert!(original.exists());
    copied.assert_status_is_ok();
    copied.assert_text("abcdef").await;
    assert_eq!(s.pods_made().len(), 2);
    s.stopped(VM).await;

    s.restart_with(|config| {
        config.profiles.0[0].1.preconditions = crate::preconditions::tests::required();
    })
    .await;
    refused(&s, StatusCode::CONFLICT, "needs_command").await;
    let disk = s.write(VM);
    refused_with(s.command(VM, "without a login"), "precondition_failed").await;
    assert_eq!(s.pods_made().len(), 2);
    assert!(disk.exists());
    assert_eq!(s.stopped_names().await, ["default"]);
    s.stop().await;
}

#[tokio::test]
async fn a_start_refused_for_its_login_deletes_nobodys_disk_for_room() {
    let mut s = keeping(DISK_GIB).await;
    s.run("big.kept").await;
    s.stopped("big.kept").await;
    s.restart_with(|config| {
        config.profiles.0[0].1.preconditions = crate::preconditions::tests::required();
    })
    .await;
    refused_with(s.command(VM, "without a login"), "precondition_failed").await;
    assert_eq!(s.stopped_names().await, ["kept"]);
    assert_eq!(s.drives().len(), 1);
    s.stop().await;
}

#[tokio::test]
async fn a_jail_that_cannot_use_its_disk_says_so_and_the_disk_stays() {
    let s = keeping(40).await;
    for (fault, said) in [
        ("held", "an earlier VM still holds its disk"),
        (
            "damaged",
            "close the VM to start again with an empty one, which deletes its files",
        ),
    ] {
        *s.f.pod_status.lock().unwrap() = Some(json!({"phase":"Failed","containerStatuses":[{
            "name":"jail","ready":false,"restartCount":0,"image":"","imageID":"",
            "state":{"terminated":{"exitCode":1,"message":json!({"drive":fault}).to_string()}}
        }]}));
        let refused = answer(s.command(VM, "a")).await;
        refused.assert_status_is_ok();
        let refused = refused.0.into_body().into_json::<Value>().await.unwrap();
        assert_eq!(refused["reason"], "boot_failure");
        let message = refused["message"].as_str().unwrap();
        assert!(message.contains(said), "{message}");
        s.f.controller.reap(now()).await;
        assert_eq!(s.stopped_names().await, ["default"]);
    }
    s.stop().await;
}

#[tokio::test]
async fn a_stop_is_refused_when_it_would_lose_the_files_or_names_no_vm() {
    let s = Stack::new().await;
    s.run(VM).await;
    let refused = answer(s.end_vm(VM)).await;
    refused.assert_status(StatusCode::CONFLICT);
    refused
        .assert_json(json!({"error":"disk_not_kept","message":
            "this VM's disk is not kept, so a stop would delete its files; copy out what you need, then close it with DELETE"}))
        .await;
    assert_eq!(s.f.pods.lock().unwrap().len(), 1);
    assert!(s.listed().await.get("stopped").is_none());
    s.stop().await;

    let s = keeping(40).await;
    for vm in [VM, "travel", "gone.default"] {
        let refused = answer(s.end_vm(vm)).await;
        refused.assert_status(StatusCode::NOT_FOUND);
        refused
            .assert_json(json!({"error":"unknown_session","message":
                "you have no VM by this name, or it is being closed; GET /v1/sessions lists yours"}))
            .await;
    }
    s.stop().await;
}

#[tokio::test]
async fn a_stop_ends_the_running_command_and_a_close_still_deletes_a_stopping_vms_disk() {
    let s = keeping(40).await;
    let running = s.command(VM, HELD);
    until(|| s.ran() == [HELD]).await;
    s.f.lingers.store(true, Ordering::SeqCst);
    let stop = s.end_vm(VM);
    unknown(
        running,
        "the VM was stopped or closed, so the command may have run; look before you send it again",
    )
    .await;
    let close = s.close(VM);
    until(|| {
        let sessions = s.f.controller.sessions.lock().unwrap();
        !sessions.values().any(Session::keeps_its_disk)
    })
    .await;
    answer(s.end_vm(VM))
        .await
        .assert_status(StatusCode::NOT_FOUND);
    s.f.pods.lock().unwrap().clear();
    answer(close).await.assert_status(StatusCode::NO_CONTENT);
    answer(stop).await.assert_status(StatusCode::NO_CONTENT);
    assert!(s.drives().is_empty());
    s.stop().await;
}

#[tokio::test]
async fn a_disk_half_made_or_half_deleted_when_the_runner_died_is_cleared_at_its_next_start() {
    let mut s = keeping(40).await;
    s.run(VM).await;
    s.stopped(VM).await;
    for left in [".new-1", ".gone-1"] {
        std::fs::create_dir(s.root().join(left)).unwrap();
        std::fs::write(s.root().join(left).join(FILE), "x").unwrap();
    }
    std::fs::create_dir(s.root().join("lost+found")).unwrap();
    s.restart().await;
    let mut left = s.drives();
    left.sort();
    assert_eq!(left, [s.drive(SUBJECT, VM), s.root().join("lost+found")]);
    s.stop().await;
}

#[tokio::test]
async fn a_vm_from_before_a_restart_still_takes_commands_and_copies_both_ways() {
    let mut s = Stack::new().await;
    executed(s.command(VM, "before"), "before").await;
    s.restart().await;
    s.gate.add_permits(2);
    let command = answer(s.command(VM, "after")).await.0.status();
    let out = answer(s.get(VM)).await.0.status();
    let copied_in = answer(s.put(VM)).await.0.status();
    assert_eq!(
        [command, out, copied_in],
        [StatusCode::OK, StatusCode::OK, StatusCode::NO_CONTENT]
    );
    assert_eq!(s.ran(), ["before", "after"]);
    assert_eq!(s.f.pods.lock().unwrap().len(), 1);
    assert_eq!(s.pods_made().len(), 1);
    s.stop().await;
}
