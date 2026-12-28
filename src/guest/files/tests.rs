use super::{super::tests::guest, *};
use crate::guest::Guest;
use tokio::io::{DuplexStream, duplex};

// The test binary stands in for the agent: this ignored test is what the worker process runs.
pub(in crate::guest) fn worker() -> Worker {
    Worker {
        program: std::env::current_exe().unwrap(),
        args: &["--exact", "guest::files::tests::copy_worker", "--ignored"],
    }
}
#[test]
#[ignore = "runs as the child of every test that copies a file"]
fn copy_worker() {
    // Without a peer on standard input there is no copy to do.
    let _ended = work();
}

async fn ask(guest: &Guest, copy: &Copy) -> (CopyReply, DuplexStream) {
    let (mut client, server) = duplex(64 * 1024);
    // Every caller drives the guest and the client together.
    let guest = Guest {
        home: guest.home.clone(),
        identity: None,
        exec: tokio::sync::Mutex::new(None),
        copies: worker(),
    };
    tokio::spawn(async move {
        let _served = guest.serve(server).await;
    });
    write_frame(&mut client, copy).await.unwrap();
    let reply = read_frame(&mut client).await.unwrap();
    (serde_json::from_slice(&reply).unwrap(), client)
}
async fn end(mut client: DuplexStream) {
    let mut rest = Vec::new();
    client.read_to_end(&mut rest).await.unwrap();
    assert!(rest.is_empty());
}
pub(in crate::guest) async fn put(guest: &Guest, path: &str, bytes: &[u8]) -> Result<(), Refused> {
    let copy = Copy::In {
        path: path.into(),
        bytes: bytes.len() as u64,
    };
    let (reply, mut client) = ask(guest, &copy).await;
    match reply {
        CopyReply::Ready => client.write_all(bytes).await.unwrap(),
        CopyReply::NotExecuted(refused) => return Err(refused),
        other => panic!("{other:?}"),
    }
    let reply = read_frame(&mut client).await.unwrap();
    end(client).await;
    match serde_json::from_slice(&reply).unwrap() {
        CopyReply::Written => Ok(()),
        CopyReply::NotExecuted(refused) => Err(refused),
        other => panic!("{other:?}"),
    }
}
pub(in crate::guest) async fn get(
    guest: &Guest,
    path: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, Refused> {
    let copy = Copy::Out {
        path: path.into(),
        max_bytes,
    };
    match ask(guest, &copy).await {
        (CopyReply::File { bytes, sha256 }, mut client) => {
            let mut file = Vec::new();
            client.read_to_end(&mut file).await.unwrap();
            assert_eq!(file.len() as u64, bytes);
            assert_eq!(sha256, hash(&file));
            Ok(file)
        }
        (CopyReply::NotExecuted(refused), client) => {
            end(client).await;
            Err(refused)
        }
        (other, _) => panic!("{other:?}"),
    }
}
fn hash(bytes: &[u8]) -> String {
    let digest = aws_lc_rs::digest::digest(&SHA256, bytes);
    digest.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}
async fn entries(guest: &Guest, path: &str) -> Result<Vec<Entry>, Refused> {
    let copy = Copy::Out {
        path: path.into(),
        max_bytes: 0,
    };
    match ask(guest, &copy).await.0 {
        CopyReply::Directory(directory) => Ok(directory.entries),
        CopyReply::NotExecuted(refused) => Err(refused),
        other => panic!("{other:?}"),
    }
}
fn names(home: &Path) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(home)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}
fn random(len: usize) -> Vec<u8> {
    let mut bytes = vec![0; len];
    aws_lc_rs::rand::fill(&mut bytes).unwrap();
    bytes
}
async fn eventually(what: &str, mut holds: impl FnMut() -> bool) {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while !holds() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what}"));
}

#[tokio::test]
async fn eight_mebibytes_of_random_bytes_go_in_and_out_unchanged() {
    let (_dir, guest) = guest();
    let sent = random(8 * 1024 * 1024);
    put(&guest, "random", &sent).await.unwrap();
    assert!(get(&guest, "random", sent.len() as u64).await.unwrap() == sent);
    assert_eq!(names(&guest.home), ["random"]);
}

#[tokio::test]
async fn an_empty_file_goes_in_and_out_and_a_file_over_the_limit_is_refused_with_both_numbers() {
    let (_dir, guest) = guest();
    put(&guest, "empty", b"").await.unwrap();
    assert_eq!(get(&guest, "empty", 0).await.unwrap(), b"");
    put(&guest, "four", b"four").await.unwrap();
    assert_eq!(get(&guest, "four", 4).await.unwrap(), b"four");
    let refused = get(&guest, "four", 3).await.unwrap_err();
    assert_eq!(
        refused,
        Refused::FileTooLarge {
            bytes: 4,
            max_bytes: 3
        }
    );
}

#[tokio::test]
async fn a_copy_that_breaks_off_leaves_the_old_file_and_nothing_beside_it() {
    let (_dir, guest) = guest();
    put(&guest, "file", b"old").await.unwrap();
    let copy = Copy::In {
        path: "file".into(),
        bytes: 1024 * 1024,
    };
    let (reply, mut client) = ask(&guest, &copy).await;
    assert_eq!(reply, CopyReply::Ready);
    client.write_all(&[7; 200_000]).await.unwrap();
    eventually("the copy goes beside its target", || {
        names(&guest.home).len() == 2
    })
    .await;
    assert_eq!(fs::read(guest.home.join("file")).unwrap(), b"old");
    drop(client);
    eventually("an unfinished copy stayed behind", || {
        names(&guest.home) == ["file"]
    })
    .await;
    assert_eq!(fs::read(guest.home.join("file")).unwrap(), b"old");
}

#[tokio::test]
async fn a_file_copied_over_another_keeps_its_mode_and_a_link_keeps_pointing_at_it() {
    let (_dir, guest) = guest();
    let script = guest.home.join("script");
    put(&guest, "script", b"old").await.unwrap();
    fs::set_permissions(&script, Permissions::from_mode(0o750)).unwrap();
    std::os::unix::fs::symlink("script", guest.home.join("link")).unwrap();
    put(&guest, "link", b"new").await.unwrap();
    assert_eq!(fs::read(&script).unwrap(), b"new");
    let mode = fs::metadata(&script).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o750);
    let link = fs::symlink_metadata(guest.home.join("link")).unwrap();
    assert!(link.file_type().is_symlink());
}

// CI runs as an ordinary user too. In a VM the worker is uid 1000, and KVM PR guest asks it for
// root's files.
#[tokio::test]
async fn the_kernel_refuses_paths_outside_the_users_reach_however_they_are_named() {
    let (_dir, guest) = guest();
    let closed = guest.home.join("closed");
    fs::create_dir(&closed).unwrap();
    fs::write(closed.join("secret"), b"secret").unwrap();
    let work = guest.home.join("work");
    fs::create_dir(&work).unwrap();
    std::os::unix::fs::symlink(closed.join("secret"), work.join("link")).unwrap();
    fs::set_permissions(&closed, Permissions::from_mode(0o0)).unwrap();
    let absolute = closed.join("secret");
    let paths = [
        absolute.to_str().unwrap(),
        "closed/secret",
        "work/../closed/secret",
        "work/link",
    ];
    for path in paths {
        assert_eq!(
            get(&guest, path, 100).await,
            Err(Refused::Forbidden),
            "{path}"
        );
        assert_eq!(
            put(&guest, path, b"mine").await,
            Err(Refused::Forbidden),
            "{path}"
        );
    }
    assert_eq!(entries(&guest, "closed").await, Err(Refused::Forbidden));
    fs::set_permissions(&closed, Permissions::from_mode(0o700)).unwrap();
    assert_eq!(fs::read(&absolute).unwrap(), b"secret");
    assert_eq!(names(&closed), ["secret"]);
}

#[tokio::test]
async fn a_copy_without_a_file_to_read_or_a_place_to_write_is_refused_at_once() {
    let (_dir, guest) = guest();
    fs::create_dir(guest.home.join("directory")).unwrap();
    std::os::unix::fs::symlink("nowhere", guest.home.join("dangling")).unwrap();
    let pipe = std::process::Command::new("mkfifo")
        .arg(guest.home.join("pipe"))
        .status()
        .unwrap();
    assert!(pipe.success());
    assert_eq!(get(&guest, "missing", 9).await, Err(Refused::NotFound));
    assert_eq!(get(&guest, "dangling", 9).await, Err(Refused::NotFound));
    assert_eq!(get(&guest, "pipe", 9).await, Err(Refused::NotAFile));
    for (path, refused) in [
        ("missing/file", Refused::NotFound),
        ("dangling", Refused::NotFound),
        ("pipe", Refused::NotAFile),
        ("directory", Refused::NotAFile),
    ] {
        assert_eq!(put(&guest, path, b"x").await, Err(refused), "{path}");
    }
}

#[tokio::test]
async fn a_directory_lists_its_own_entries_with_their_sizes_and_hashes_nothing() {
    let (_dir, guest) = guest();
    let directory = guest.home.join("directory");
    fs::create_dir_all(directory.join("nested")).unwrap();
    fs::write(directory.join("nested/deeper"), b"deeper").unwrap();
    fs::write(directory.join("file"), b"abc").unwrap();
    // One the user may not read lists all the same, so its bytes were not asked for.
    fs::set_permissions(directory.join("file"), Permissions::from_mode(0o0)).unwrap();
    std::os::unix::fs::symlink("file", directory.join("link")).unwrap();
    let mut listed = entries(&guest, "directory").await.unwrap();
    for entry in &mut listed {
        if entry.kind == Kind::Directory {
            entry.bytes = 0;
        }
    }
    let entry = |name: &str, kind, bytes| Entry {
        name: name.into(),
        kind,
        bytes,
    };
    assert_eq!(
        listed,
        [
            entry("file", Kind::File, 3),
            entry("link", Kind::Link, 4),
            entry("nested", Kind::Directory, 0),
        ]
    );
}

#[tokio::test]
async fn a_directory_whose_listing_would_pass_the_frame_cap_is_refused() {
    let (_dir, guest) = guest();
    let directory = guest.home.join("directory");
    fs::create_dir(&directory).unwrap();
    for n in 0..4200 {
        fs::write(directory.join(format!("{n:0>220}")), b"").unwrap();
    }
    assert_eq!(
        entries(&guest, "directory").await,
        Err(Refused::DirectoryTooLarge)
    );
}
