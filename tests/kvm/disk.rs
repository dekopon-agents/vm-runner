use super::*;

const DISK: &str = "/drive/scratch.ext4";
const KEPT: &str = "kept-by-a-stopped-vm";
const WRITE: &str = r#"set -eu
echo kept-by-a-stopped-vm > file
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

// One jail to a container, so each start is a run of its own; KVM_DRIVE says which.
#[tokio::test]
#[ignore = "ci/kvm-pr-guest.sh runs it three times over one /drive"]
async fn a_kept_disk_brings_back_a_file_a_package_and_a_cookie_and_starts_when_full() {
    let start = std::env::var("KVM_DRIVE").unwrap();
    let mut peers = JoinSet::new();
    let (issuer, token) = controller(&mut peers).await;
    let mut value: Value =
        serde_yaml_ng::from_str(include_str!("../../examples/vm-runner.yaml")).unwrap();
    value["shapes"]["kept"] = json!({"vcpus":1,"memoryMiB":512,"diskMiB":1024});
    let profile = &mut value["profiles"]["travel"];
    profile["image"] = std::env::var("KVM_GUEST_IMAGE").unwrap().into();
    profile["shape"] = json!("kept");
    site::declare(profile);
    value["auth"]["issuers"] = json!([{"issuer":issuer}]);
    value["jails"] = json!({
        "namespace":"test", "image":format!("vm-runner@sha256:{}", "a".repeat(64)), "imageCacheHostPath":"/images",
        "controllerAudience":"vm-runner-jail", "controllerSubject":"system:serviceaccount:test:controller",
        "tokenFile":"/unused"
    });
    let made_up = site::Site::start(&mut peers).await;
    let drive = ["--drive", "/drive"];
    let (_config, mut child, ready) = jail(&value, &drive, Some(&made_up), &mut peers).await;
    let api = reqwest::Client::builder()
        .timeout(Duration::from_secs(260))
        .build()
        .unwrap();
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
            run("rm big").await;
            assert!(mib(&run, "avail").await > 500);
            run(FILL).await;
        }
        "3" => {
            kept(&run).await;
            assert!(mib(&run, "avail").await < 5);
            run("rm big").await;
            assert!(mib(&run, "avail").await > 500);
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
    let package = ".venv/bin/python -c 'import kept_package; print(kept_package.VALUE)'";
    assert_eq!(run(package).await, "kept");
}
async fn mib<F: Future<Output = String>>(run: &impl Fn(&str) -> F, column: &str) -> u32 {
    let df = format!("df -BM --output={column} / | tail -1 | tr -dc 0-9");
    run(&df).await.parse().unwrap()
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
