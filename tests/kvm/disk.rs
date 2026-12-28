use super::*;
use std::time::Instant;

const DISK: &str = "/drive/scratch.ext4";
const KEPT: &str = "kept-by-a-stopped-vm";
const WRITE: &str = r#"set -eu
echo kept-by-a-stopped-vm > file
echo installed > /tmp/system-change
python3 - <<'PY'
import zipfile
dist = 'kept_package-1.0.dist-info'
files = {
    'kept_package.py': 'VALUE = "kept"\n',
    f'{dist}/METADATA': 'Metadata-Version: 2.1\nName: kept-package\nVersion: 1.0\n',
    f'{dist}/WHEEL': 'Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n',
}
files[f'{dist}/RECORD'] = ''.join(f'{name},,\n' for name in [*files, f'{dist}/RECORD'])
with zipfile.ZipFile('kept_package-1.0-py3-none-any.whl', 'w') as wheel:
    for name, content in files.items():
        wheel.writestr(name, content)
PY
uv --offline venv .venv
uv --offline pip install ./kept_package-1.0-py3-none-any.whl
mkdir site; echo '<title>site</title>' > site/index.html"#;
const SITE: &str = "set -eu
setsid -f python3 -m http.server 8000 --bind 127.0.0.1 --directory site > /dev/null 2>&1
curl --silent --retry 20 --retry-delay 1 --retry-connrefused http://127.0.0.1:8000/ > /dev/null
browse open http://127.0.0.1:8000/ > /dev/null";
const FILL: &str = "! dd if=/dev/zero of=big bs=1M 2> /dev/null; sync";
const SPACE_DEADLINE: Duration = Duration::from_secs(10);
const HOLDERS: &str = r#"python3 -c '
import glob, os
unread = set()
def look(how, path):
    try:
        return how(path)
    except PermissionError:
        unread.add(path.split("/")[2])
    except OSError:
        pass
    return ""
def text(path):
    with open(path, errors="replace") as file:
        return file.read()
holders = []
for proc in glob.glob("/proc/[0-9]*"):
    names = [look(os.readlink, f"{proc}/fd/{fd}") for fd in look(os.listdir, proc + "/fd")]
    names += look(text, proc + "/maps").splitlines()
    if any(name.endswith("/big (deleted)") for name in names):
        holders.append(proc + " " + repr(look(text, proc + "/cmdline")))
print(len(unread), *holders, sep="\n")
'"#;

fn disk_config(issuer: &str) -> Value {
    let mut value: Value =
        serde_yaml_ng::from_str(include_str!("../../examples/vm-runner.yaml")).unwrap();
    value["shapes"]["kept"] = json!({"vcpus":1,"memoryMiB":512,"diskMiB":1024});
    let profile = &mut value["profiles"]["travel"];
    profile["image"] = std::env::var("KVM_GUEST_IMAGE").unwrap().into();
    profile["shape"] = json!("kept");
    value["auth"]["issuers"] = json!([{"issuer":issuer}]);
    value["jails"] = json!({
        "namespace":"test", "image":format!("vm-runner@sha256:{}", "a".repeat(64)), "imageCacheHostPath":"/images",
        "controllerAudience":"vm-runner-jail", "controllerSubject":"system:serviceaccount:test:controller",
        "tokenFile":"/unused"
    });
    value
}

// One jail to a container, so each start is a run of its own; KVM_DRIVE says which.
#[tokio::test]
#[ignore = "ci/kvm-pr-guest.sh runs it three times over one /drive"]
async fn a_kept_disk_brings_back_a_file_a_package_and_a_cookie_and_starts_when_full() {
    let start = std::env::var("KVM_DRIVE").unwrap();
    let mut peers = JoinSet::new();
    let (issuer, token) = controller(&mut peers).await;
    let mut value = disk_config(&issuer);
    site::declare(&mut value["profiles"]["travel"]);
    let made_up = site::Site::start(&mut peers).await;
    let drive = ["--drive", "/drive"];
    let (_config, mut child, ready) = jail(&value, &drive, Some(&made_up), &mut peers).await;
    let api = api();
    ready.await.expect("jail exited before ready");
    let person = format!("person-{start}");
    let login = site::login(&person);
    site::sign_in(&api, &token, &person, &login).await;
    let run = |script: &str| {
        let script = script.to_owned();
        let (api, token) = (&api, &token);
        async move {
            let result = exec_for(api, token, &script, LONGEST_MS).await;
            result["stdout"].as_str().unwrap().trim().to_owned()
        }
    };

    match start.as_str() {
        "1" => {
            run(WRITE).await;
            run(SITE).await;
            run("browse eval \"document.cookie = 'kept=yes; max-age=86400'\"").await;
            site::the_browser_is_signed_in_and_its_cookies_do_not_say_how(&api, &token, &person)
                .await;
        }
        "2" => {
            kept(&run).await;
            run(SITE).await;
            assert_eq!(run("browse eval document.cookie").await, "\"kept=yes\"");
            let size = mib(&run, "size").await;
            println!("df -h / size={size}M of a 1024 MiB disk");
            assert!((900..=1024).contains(&size), "{size}");
            run(FILL).await;
            assert!(mib(&run, "avail").await < 5);
            delete_big(&run).await;
            run(FILL).await;
        }
        "3" => {
            kept(&run).await;
            assert!(mib(&run, "avail").await < 5);
            delete_big(&run).await;
        }
        other => panic!("KVM_DRIVE={other}"),
    }

    if start == "2" {
        child.kill().await.unwrap();
    } else {
        assert!(end(child).await.success());
    }
    stop(peers).await;
    assert!(on_disk(KEPT).await, "the search must find what is there");
    for secret in [&login, &site::session("")] {
        assert!(
            !on_disk(secret).await,
            "a login or its session is on the disk"
        );
    }
}
async fn kept<F: Future<Output = String>>(run: &impl Fn(&str) -> F) {
    assert_eq!(run("cat file").await, KEPT);
    assert_eq!(run("cat /tmp/system-change").await, "installed");
    let package = ".venv/bin/python -c 'import kept_package; print(kept_package.VALUE)'";
    assert_eq!(run(package).await, "kept");
}
async fn mib<F: Future<Output = String>>(run: &impl Fn(&str) -> F, column: &str) -> u32 {
    let df = format!("df -BM --output={column} / | tail -1 | tr -dc 0-9");
    run(&df).await.parse().unwrap()
}
async fn delete_big<F: Future<Output = String>>(run: &impl Fn(&str) -> F) {
    run("rm big").await;
    let deleted = Instant::now();
    let mut searched = false;
    loop {
        let df = run("df -BM --output=size,used,avail /").await;
        let took = deleted.elapsed();
        let avail = df.split_whitespace().last().unwrap();
        let avail: u32 = avail.trim_end_matches('M').parse().unwrap();
        assert!(
            took <= SPACE_DEADLINE,
            "{took:?} after big was deleted, past the {SPACE_DEADLINE:?} deadline:\n{df}"
        );
        if avail > 500 {
            println!("the space of the deleted big was back after {took:?}");
            return;
        }
        if !searched {
            searched = true;
            println!("{took:?} after big was deleted:\n{df}");
            let found = run(HOLDERS).await;
            let (unread, holders) = found.split_once('\n').unwrap_or((&found, ""));
            println!("processes that have it open or mapped: [{holders}]; not readable: {unread}");
            assert!(holders.is_empty(), "the deleted big is held by {holders}");
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}
async fn on_disk(text: &str) -> bool {
    let grep = Command::new("grep")
        .args(["-q", "-a", "-F", "-e", text, DISK])
        .status();
    match grep.await.unwrap().code() {
        Some(0) => true,
        Some(1) => false,
        code => panic!("grep: {code:?}"),
    }
}

#[tokio::test]
#[ignore = "ci/kvm-pr-guest.sh changes the image between starts on one /drive"]
async fn a_new_image_keeps_user_files_and_replaces_the_system() {
    let start = std::env::var("KVM_DRIVE").unwrap();
    let mut peers = JoinSet::new();
    let (issuer, token) = controller(&mut peers).await;
    let value = disk_config(&issuer);
    let (_config, mut child, ready) = jail(&value, &["--drive", "/drive"], None, &mut peers).await;
    if start == "interrupt" {
        let console = "/run/vm-runner/console/serial.log";
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                if tokio::fs::try_exists(console).await.unwrap()
                    && tokio::fs::read_to_string(console)
                        .await
                        .unwrap()
                        .contains("layer reset paused")
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the guest did not reach the interruption point");
        child.kill().await.unwrap();
        stop(peers).await;
        return;
    }
    ready.await.expect("jail exited before ready");
    let api = api();
    match start.as_str() {
        "write" => {
            let first = exec(
                &api,
                &token,
                r#"set -eu
echo home > file
echo artifact > /artifacts/file
echo scratch > /scratch/recordings/file
chmod 640 file
chmod 604 /artifacts/file
chmod 600 /scratch/recordings/file
echo installed > /tmp/system-change"#,
            )
            .await;
            assert_eq!(first["stderr"], "");
        }
        "same" => {
            let same = exec(&api, &token, "cat /tmp/system-change file").await;
            assert_eq!(same["stdout"], "installed\nhome\n");
            assert_eq!(same["stderr"], "");
        }
        "copy" => {
            let copy = get(&api, &token, "/home/jail/file").await;
            assert_eq!(
                copy.error_for_status().unwrap().text().await.unwrap(),
                "home\n"
            );
        }
        "changed" | "again" => {
            let first = exec(
                &api,
                &token,
                r#"set -eu
set -- file /artifacts/file /scratch/recordings/file
cat "$@" /tmp/system-change
stat -c '%u:%g %a' "$@"
echo diagnostic >&2"#,
            )
            .await;
            assert_eq!(
                first["stdout"],
                "home\nartifact\nscratch\nnew system\n1000:1000 640\n1000:1000 604\n1000:1000 600\n"
            );
            let notice = if start == "changed" {
                "Guest image changed. Your files were kept. System changes, including installed packages, were removed.\n"
            } else {
                ""
            };
            assert_eq!(first["stderr"], format!("{notice}diagnostic\n"));
            assert_eq!(exec(&api, &token, "true").await["stderr"], "");
            exec(&api, &token, "browse open about:blank").await;
        }
        other => panic!("KVM_DRIVE={other}"),
    }
    assert!(end(child).await.success());
    stop(peers).await;
}
