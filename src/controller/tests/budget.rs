use super::*;
use crate::controller::budget::Claim;
use poem::http::StatusCode;

const OTHER: &str = "system:serviceaccount:other:default";

fn budget(memory: u64, running: u32) -> crate::config::Budget {
    serde_json::from_value(json!({"memoryMiB":memory,"perCaller":{"running":running}})).unwrap()
}
fn vm(subject: &str, name: &str, memory: u64, idle: u64) -> Session {
    let mut session = Session::reserved(
        SessionBody {
            session_id: name.into(),
            name: name.into(),
            profile: "travel".into(),
            shape: "pw-1c1g".into(),
            state: SessionState::Ready,
        },
        Some(subject.into()),
        memory,
        Lifetime {
            idle: 1800,
            max: 7200,
        },
    );
    session.active -= idle;
    session.created -= idle;
    session
}
fn refusal(
    budget: &crate::config::Budget,
    memory: u64,
    vms: &[Session],
) -> Option<crate::controller::budget::Full> {
    Claim {
        budget,
        subject: SUBJECT_VALUE,
        memory,
        disk: 0,
    }
    .refusal(vms)
}
fn message(budget: &crate::config::Budget, memory: u64, vms: &[Session]) -> String {
    refusal(budget, memory, vms).unwrap().message
}

#[tokio::test]
async fn a_third_caller_is_refused_at_once_with_both_numbers_and_starts_once_a_vm_closes() {
    use crate::tests::Fixture;
    let mut fixture = Fixture::new().await;
    let subjects = [SUBJECT_VALUE, OTHER, "system:serviceaccount:third:default"];
    fixture.config.auth.subjects = subjects.map(String::from).to_vec();
    let callers = subjects.map(|subject| {
        let mut claims = fixture.claims();
        claims["sub"] = json!(subject);
        format!("Bearer {}", fixture.token(&claims, "ec"))
    });
    let (controller, _mock) = setup(vec![]).await;
    let controller = Arc::new(controller);
    let client = session_client(fixture.config, Arc::clone(&controller)).await;
    controller.create(subjects[0], VM).unwrap();
    let second = controller.create(subjects[1], VM).unwrap();

    let asked = std::time::Instant::now();
    let refused = client
        .post(format!("/v1/sessions/{VM}/exec"))
        .header("Authorization", &callers[2])
        .body_json(&json!({"argv":["true"],"deadlineMs":1000}))
        .send()
        .await;
    assert!(asked.elapsed() < Duration::from_secs(1));
    refused.assert_status(StatusCode::BAD_REQUEST);
    refused
        .assert_json(json!({
            "outcome":"not_executed", "reason":"quota",
            "message":"This machine's VMs may use 2304 MiB and 2304 are in use; this one needs 1152. \
                       None of them is yours. Expect room in about 5 min if idle VMs stay idle."
        }))
        .await;
    let whoami = client
        .get("/v1/whoami")
        .header("Authorization", &callers[2])
        .send()
        .await;
    whoami
        .assert_json(json!({"subject":subjects[2], "budget":{
            "memoryMiB":2304, "memoryInUseMiB":2304, "sessionsInUse":0, "maxSessions":2
        }}))
        .await;
    assert_eq!(controller.create(subjects[1], VM).unwrap(), second);

    client
        .delete(format!("/v1/sessions/{VM}"))
        .header("Authorization", &callers[0])
        .send()
        .await
        .assert_status(StatusCode::NO_CONTENT);
    controller.create(subjects[2], VM).unwrap();
    fixture.tasks.shutdown().await;
}

#[tokio::test]
async fn of_starts_racing_for_the_last_place_exactly_one_wins() {
    for _ in 0..100 {
        let (controller, _mock) = setup(vec![]).await;
        controller.create(OTHER, VM).unwrap();
        let together = std::sync::Barrier::new(4);
        let won = std::thread::scope(|scope| {
            let racers: Vec<_> = ["travel.a", "travel.b", "travel.c", "travel.d"]
                .into_iter()
                .map(|name| {
                    let (controller, together) = (&controller, &together);
                    scope.spawn(move || {
                        together.wait();
                        controller.create(SUBJECT_VALUE, name).is_ok()
                    })
                })
                .collect();
            racers
                .into_iter()
                .map(|racer| racer.join().unwrap())
                .filter(|won| *won)
                .count()
        });
        assert_eq!(won, 1);
        assert_eq!(controller.sessions.lock().unwrap().len(), 2);
    }
}

#[test]
fn a_vm_fits_at_the_bound_and_is_refused_one_mebibyte_or_one_vm_over_it() {
    let machine = budget(2304, 3);
    assert!(refusal(&machine, 2304, &[]).is_none());
    assert!(refusal(&machine, 1152, &[vm(OTHER, "a", 1152, 0)]).is_none());
    let over = refusal(&machine, 1152, &[vm(OTHER, "a", 1153, 0)]).unwrap();
    assert!(over.sessions_in_use.is_none() && over.max_sessions.is_none());
    assert!(refusal(&machine, u64::MAX, &[vm(OTHER, "a", u64::MAX, 0)]).is_some());
    let largest = budget(u64::MAX, 3);
    assert!(refusal(&largest, u64::MAX, &[]).is_none());
    assert!(refusal(&largest, 1, &[vm(OTHER, "a", u64::MAX, 0)]).is_some());

    let person = budget(23040, 2);
    let one = vm(SUBJECT_VALUE, "a", 1152, 0);
    assert!(refusal(&person, 1152, std::slice::from_ref(&one)).is_none());
    let over = refusal(&person, 1152, &[one, vm(SUBJECT_VALUE, "b", 1152, 0)]).unwrap();
    assert_eq!(
        (over.sessions_in_use, over.max_sessions),
        (Some(2), Some(2))
    );

    for zero in [
        json!({"memoryMiB":0,"perCaller":{"running":1}}),
        json!({"memoryMiB":1152,"perCaller":{"running":0}}),
    ] {
        assert!(serde_json::from_value::<crate::config::Budget>(zero).is_err());
    }
}

#[test]
fn a_refusal_names_the_callers_own_vms_what_to_close_and_when_room_comes_without_it() {
    let minutes = |n: u64| n * 60 + 5;
    let machine = budget(2304, 3);
    assert_eq!(
        message(
            &machine,
            1152,
            &[
                vm(SUBJECT_VALUE, "buyer", 1152, minutes(12)),
                vm(OTHER, "secret-name", 1152, minutes(3)),
            ],
        ),
        "This machine's VMs may use 2304 MiB and 2304 are in use; this one needs 1152. Yours: \
         travel.buyer, idle 12 min. Close travel.buyer, or expect room in about 18 min if idle VMs stay idle."
    );
    let mut busy = vm(SUBJECT_VALUE, "scout", 1152, 0);
    busy.in_flight = 1;
    busy.active -= 1200;
    let person = budget(23040, 2);
    assert_eq!(
        message(
            &person,
            1152,
            &[
                busy,
                vm(SUBJECT_VALUE, "buyer", 1152, minutes(12)),
                vm(OTHER, "secret-name", 1152, minutes(29)),
            ],
        ),
        "Your limit is 2 VMs at once and you have 2. Yours: travel.buyer, idle 12 min; \
         travel.scout, running a command or a copy. Close travel.buyer, or expect room in about 18 min if idle VMs stay idle."
    );
}

#[test]
fn a_refusal_only_suggests_closing_vms_that_would_make_room() {
    let machine = budget(2304, 9);
    let small = |name, idle| vm(SUBJECT_VALUE, name, 640, idle);
    let theirs = |memory| vm(OTHER, "theirs", memory, 0);
    let big = vm(SUBJECT_VALUE, "big", 1152, 300);
    let single = message(&machine, 1152, &[small("small", 600), big, theirs(512)]);
    assert!(
        single.contains(" Close travel.big, or expect room in about 25 min"),
        "{single}"
    );
    let mut working = vm(SUBJECT_VALUE, "working", 1152, 0);
    working.in_flight = 1;
    let spared = message(
        &machine,
        1152,
        &[small("one", 600), small("two", 300), working.clone()],
    );
    assert!(
        spared.contains(
            "travel.working, running a command or a copy. Close travel.one and travel.two, or expect"
        ),
        "{spared}"
    );
    let mut theirs_too = theirs(1152);
    theirs_too.in_flight = 1;
    let costly = message(&machine, 1152, &[working, theirs_too]);
    assert!(
        costly.ends_with(
            "Close travel.working, which ends what it is running, or expect room in 30 min at the earliest."
        ),
        "{costly}"
    );
    let pair = message(
        &machine,
        1152,
        &[small("one", 600), small("two", 300), theirs(1024)],
    );
    assert!(
        pair.contains(" Close travel.one and travel.two, or expect"),
        "{pair}"
    );
    let hopeless = message(&machine, 1152, &[small("one", 600), theirs(1600)]);
    assert!(
        hopeless.contains(" Closing them would not make room. Expect room in about 30 min"),
        "{hopeless}"
    );
    let mut held = small("late", 0);
    held.retire(EndReason::BootFailure);
    held.held_until = Some(tokio::time::Instant::now() + CREATE_HOLD);
    let closing = message(&machine, 2304, &[held]);
    assert!(
        closing.ends_with(
            "Yours: travel.late, closing. Expect room in about 2 min if idle VMs stay idle."
        ),
        "{closing}"
    );
}

#[test]
fn a_refusal_suggests_closing_nothing_that_vms_already_closing_make_unneeded() {
    let person = budget(23040, 2);
    let mut buyer = vm(SUBJECT_VALUE, "buyer", 1152, 0);
    buyer.retire(EndReason::Closed);
    let scout = vm(SUBJECT_VALUE, "scout", 1152, 180);
    let settled = message(&person, 1152, &[buyer.clone(), scout.clone()]);
    assert!(
        settled.ends_with(
            "Yours: travel.scout, idle 3 min; travel.buyer, closing. Expect room in about 1 min if idle VMs stay idle."
        ),
        "{settled}"
    );
    let both = message(&budget(2304, 9), 2304, &[buyer, scout]);
    assert!(both.contains(" Close travel.scout, or expect"), "{both}");
}

#[test]
fn a_refusal_says_stop_when_that_keeps_the_files_and_close_when_only_deleting_them_makes_room() {
    let on_disk = |subject, name, idle| {
        let mut vm = vm(subject, name, 1152, idle);
        vm.drive = Some(Attached {
            key: Key::of(subject, "travel", name),
            disk: 4096,
            kept: false,
            then: Then::Keep,
        });
        vm
    };
    let refusal = |gib, vms: &[Session]| {
        let mut machine = budget(2304, 9);
        machine.disks = std::num::NonZeroU64::new(gib);
        let refused = Claim {
            budget: &machine,
            subject: SUBJECT_VALUE,
            memory: 1152,
            disk: 4096,
        }
        .refusal(vms);
        refused.map(|full| full.message)
    };
    let buyer = on_disk(SUBJECT_VALUE, "buyer", 725);
    let theirs = on_disk(OTHER, "theirs", 0);
    let message = refusal(40, &[buyer.clone(), theirs.clone()]).unwrap();
    assert!(
        message.ends_with(
            "Yours: travel.buyer, idle 12 min. Stop travel.buyer, which keeps its files, or expect room in about 18 min if idle VMs stay idle."
        ),
        "{message}"
    );
    let mut busy = on_disk(SUBJECT_VALUE, "busy", 0);
    busy.in_flight = 1;
    let message = refusal(40, &[busy, theirs]).unwrap();
    assert!(
        message.contains(
            " Stop travel.busy, which ends what it is running and keeps its files, or expect"
        ),
        "{message}"
    );

    assert!(refusal(8, std::slice::from_ref(&buyer)).is_none());
    assert_eq!(
        refusal(7, std::slice::from_ref(&buyer)).unwrap(),
        "This machine's VM disks may use 7168 MiB and running VMs hold 4096, which is not deleted for room; \
         this one needs 4096. Yours: travel.buyer, idle 12 min. Close travel.buyer, which deletes its files, \
         or expect room in about 18 min if idle VMs stay idle."
    );
    let mut stopping = buyer;
    stopping.retire(EndReason::Stopped);
    let message = refusal(7, &[stopping]).unwrap();
    assert!(
        message.contains("Yours: travel.buyer, stopping. Expect room"),
        "{message}"
    );
}

#[test]
fn another_callers_work_changes_the_wait_only_when_the_wait_depends_on_it() {
    let mut theirs = vm(OTHER, "theirs", 1152, 0);
    theirs.in_flight = 1;
    theirs.created -= 6600;
    let vms = [
        theirs,
        vm(SUBJECT_VALUE, "one", 1152, 600),
        vm(SUBJECT_VALUE, "two", 1152, 300),
    ];
    let own_limit = message(&budget(23040, 2), 1152, &vms);
    assert!(
        own_limit.ends_with("expect room in about 20 min if idle VMs stay idle."),
        "{own_limit}"
    );
    let both_limits = message(&budget(3456, 2), 1152, &vms);
    assert!(
        both_limits.ends_with("expect room in 20 min at the earliest."),
        "{both_limits}"
    );
}

#[tokio::test]
async fn a_labelled_pod_this_runner_cannot_adopt_is_closed_at_start_and_counts_until_it_is_gone() {
    const OWNED: bool = true;
    let mut unlisted = pod()["metadata"].take();
    unlisted["annotations"][SUBJECT] = json!(OTHER);
    unlisted["labels"][SUBJECT_HASH] = json!(subject_hash(OTHER));
    let mut one_gibibyte = pod()["spec"]["containers"][0].take();
    one_gibibyte["resources"]["limits"]["memory"] = json!("1Gi");
    for (pointer, value, owned, check) in [
        (
            "/spec/containers/0/image",
            json!("older@sha256:abc"),
            OWNED,
            "jail image differs",
        ),
        (
            "/spec/containers",
            json!([one_gibibyte, one_gibibyte]),
            OWNED,
            "jail image differs",
        ),
        (
            "/metadata/labels/vm-runner~1profile",
            json!("removed"),
            OWNED,
            "profile not configured",
        ),
        ("/metadata", unlisted, !OWNED, "subject not allowed"),
        (
            "/metadata/annotations/vm-runner~1created",
            json!("soon"),
            OWNED,
            "metadata incomplete",
        ),
        (
            "/metadata/labels/vm-runner~1subject-hash",
            json!("0000000000000000"),
            !OWNED,
            "subject does not match its hash",
        ),
        (
            "/metadata/annotations",
            Value::Null,
            !OWNED,
            "metadata incomplete",
        ),
    ] {
        let mut older = pod();
        older["spec"]["containers"][0]["resources"]["limits"]["memory"] = json!("2Gi");
        *older.pointer_mut(pointer).unwrap() = value;
        let (service, mut mock) = tower_test::mock::pair();
        let (controller, ()) = tokio::join!(
            Controller::new(config(), Client::new(service, "jails")),
            async {
                let (request, send) = mock.next_request().await.unwrap();
                // Kubernetes leaves out every pod without the runner's label.
                assert_eq!(
                    request.uri().query().unwrap().trim_matches('&'),
                    "labelSelector=vm-runner%2Fsession"
                );
                send.send_response(status_response(
                    200,
                    &json!({"apiVersion":"v1","kind":"PodList","metadata":{},"items":[older]}),
                ));
                reply_close_delete(&mut mock, 200, &older).await;
            }
        );
        let controller = controller.unwrap();
        let cause = controller.sessions.lock().unwrap()["jail-rebuilt"].cause;
        assert_eq!(cause.unwrap(), format!("left by another runner: {check}"));
        let used = serde_json::to_value(poem_openapi::types::ToJSON::to_json(
            &controller.budget_use(SUBJECT_VALUE),
        ))
        .unwrap();
        assert_eq!(
            used,
            json!({"memoryMiB":2304,"memoryInUseMiB":2048,"sessionsInUse":u8::from(owned),"maxSessions":2}),
            "{pointer}"
        );
        let listed = controller.list(SUBJECT_VALUE).sessions;
        assert_eq!(listed.len(), usize::from(owned), "{pointer}");
        assert!(listed.iter().all(|vm| matches!(
            (vm.state, vm.reason),
            (ListedState::Down, Some(EndReason::Closed))
        )));
        const NEXT: &str = "system:serviceaccount:next:default";
        assert!(matches!(
            controller.create(NEXT, VM),
            Err(proxy::Error::Quota(_))
        ));
        tokio::join!(controller.reap(now()), gone(&mut mock, "GET", POD_PATH));
        assert!(controller.sessions.lock().unwrap().is_empty(), "{pointer}");
        controller.create(NEXT, VM).unwrap();
    }
}

#[tokio::test]
async fn a_failed_delete_at_start_leaves_the_older_pod_counted_and_the_reaper_deletes_it() {
    let mut older = pod();
    older["spec"]["containers"][0]["image"] = json!("older@sha256:abc");
    // No limit: it may take the whole machine.
    older["spec"]["containers"][0]["resources"] = json!({});
    let (service, mut mock) = tower_test::mock::pair();
    let (controller, ()) = tokio::join!(
        Controller::new(config(), Client::new(service, "jails")),
        async {
            reply(
                &mut mock,
                "GET",
                "/api/v1/namespaces/jails/pods",
                json!({"apiVersion":"v1","kind":"PodList","metadata":{},"items":[older]}),
            )
            .await;
            fail(&mut mock, "DELETE", POD_PATH).await;
        }
    );
    let controller = controller.unwrap();
    assert_eq!(
        controller.sessions.lock().unwrap()["jail-rebuilt"].memory,
        2304
    );
    tokio::join!(controller.reap(now()), async {
        reply(&mut mock, "GET", POD_PATH, older.clone()).await;
        reply_close_delete(&mut mock, 200, &older).await;
    });
    assert_eq!(controller.sessions.lock().unwrap().len(), 1);
    tokio::join!(controller.reap(now()), gone(&mut mock, "GET", POD_PATH));
    assert!(controller.sessions.lock().unwrap().is_empty());
}

#[tokio::test]
async fn an_adopted_vm_ends_by_the_deadline_its_pod_was_created_with() {
    for (deadline, ends) in [(600, 600), (7200, 1800)] {
        let mut older = pod();
        older["spec"]["activeDeadlineSeconds"] = json!(deadline);
        let (controller, _mock) = setup(vec![older]).await;
        let sessions = controller.sessions.lock().unwrap();
        assert_eq!(sessions["jail-rebuilt"].times_out_at(), 100 + ends);
    }
}

#[tokio::test]
async fn a_listed_vm_ends_exactly_when_its_entry_says() {
    for (age, idle, ends, reason) in [
        (1000, 100, 200, EndReason::Idle),
        (1700, 100, 100, EndReason::MaxSeconds),
    ] {
        let (controller, _mock) = setup(vec![]).await;
        controller.create(SUBJECT_VALUE, VM).unwrap();
        let at = now();
        for vm in controller.sessions.lock().unwrap().values_mut() {
            vm.created = at - age;
            vm.active = at - idle;
        }
        let listed = &controller.list(SUBJECT_VALUE).sessions[0];
        let late = listed.age_seconds - age;
        assert!(late < 5);
        assert_eq!(listed.memory, 1152);
        assert_eq!(listed.idle_seconds, idle + late);
        assert_eq!(listed.ends_in_seconds, ends - late);
        assert!(controller.retiring_sessions(at + ends - 1).is_empty());
        assert_eq!(controller.retiring_sessions(at + ends).len(), 1);
        let sessions = controller.sessions.lock().unwrap();
        let ended = sessions.values().next().unwrap().retiring.unwrap();
        assert_eq!(ended.label(), reason.label());
    }
}

#[test]
fn an_old_quotas_block_is_refused_with_the_new_form() {
    let example = include_str!("../../../examples/vm-runner.yaml");
    let current = &example[example.find("budget:").unwrap()..];
    let quotas = "quotas: {default: {maxSessions: 1}, subjects: {}}\n";
    for old in [
        example.replace(current, quotas),
        format!("{example}{quotas}"),
    ] {
        let error = serde_yaml_ng::from_str::<Config>(&old)
            .err()
            .unwrap()
            .to_string();
        assert!(
            error.contains("`budget: {memoryMiB: N, perCaller: {running: N}}`"),
            "{error}"
        );
    }
}

#[test]
fn a_profile_whose_vm_could_never_fit_is_a_conflict() {
    let mut config: Config =
        serde_yaml_ng::from_str(include_str!("../../../examples/vm-runner.yaml")).unwrap();
    config.budget = budget(1152, 1);
    assert!(config.conflicts().is_empty());
    config.budget = budget(1151, 1);
    assert_eq!(
        config.conflicts(),
        [crate::config::Conflict::Budget("travel".into(), 1152)]
    );
}

#[test]
fn kept_disks_need_an_absolute_directory_and_a_limit_every_profile_fits() {
    use crate::config::Conflict;
    let conflicts = |directory: &str, disks: Value| {
        let mut config: Value =
            serde_yaml_ng::from_str(include_str!("../../../examples/vm-runner.yaml")).unwrap();
        config["budget"]["disksGiB"] = disks;
        config["jails"] = json!({
            "namespace":"jails", "image":format!("runner@sha256:{}", "a".repeat(64)), "imageCacheHostPath":"/images",
            "drivesHostPath":directory, "controllerAudience":"vm-runner-jail",
            "controllerSubject":"system:serviceaccount:test:controller", "tokenFile":"/token"
        });
        let config: Config = serde_json::from_value(config).unwrap();
        config.conflicts()
    };
    assert_eq!(conflicts("/drives", json!(4)), []);
    assert_eq!(
        conflicts("/drives", json!(3)),
        [Conflict::Disk("travel".into(), 4096)]
    );
    assert_eq!(
        conflicts("drives", Value::Null),
        [
            Conflict::Jails("drivesHostPath needs budget.disksGiB"),
            Conflict::Jails("drivesHostPath")
        ]
    );
}
