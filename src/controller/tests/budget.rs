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
fn refusal(budget: &crate::config::Budget, memory: u64, vms: &[Session]) -> Option<NotExecuted> {
    Claim {
        budget,
        subject: SUBJECT_VALUE,
        memory,
    }
    .refusal(vms)
}
fn message(budget: &crate::config::Budget, memory: u64, vms: &[Session]) -> String {
    refusal(budget, memory, vms).unwrap().message.unwrap()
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
    let client = session_client(fixture.config, Arc::new(controller)).await;
    let start = |caller: usize| {
        client
            .post("/v1/sessions")
            .header("Authorization", &callers[caller])
            .body_json(&json!({"profile":"travel"}))
            .send()
    };
    let first = start(0).await;
    first.assert_status(StatusCode::CREATED);
    start(1).await.assert_status(StatusCode::CREATED);

    let asked = std::time::Instant::now();
    let refused = start(2).await;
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
    start(1).await.assert_status(StatusCode::OK);

    let id = first.0.headers()[SESSION_HEADER].to_str().unwrap();
    client
        .delete(format!("/v1/sessions/{id}"))
        .header("Authorization", &callers[0])
        .send()
        .await
        .assert_status(StatusCode::NO_CONTENT);
    start(2).await.assert_status(StatusCode::CREATED);
    fixture.tasks.shutdown().await;
}

#[tokio::test]
async fn of_starts_racing_for_the_last_place_exactly_one_wins() {
    for _ in 0..100 {
        let (controller, _mock) = setup(vec![]).await;
        assert!(matches!(
            controller.create(OTHER, create("travel", None)).unwrap(),
            Created::New(..)
        ));
        let together = std::sync::Barrier::new(4);
        let won = std::thread::scope(|scope| {
            let racers: Vec<_> = ["a", "b", "c", "d"]
                .into_iter()
                .map(|name| {
                    let (controller, together) = (&controller, &together);
                    scope.spawn(move || {
                        together.wait();
                        matches!(
                            controller
                                .create(SUBJECT_VALUE, create("travel", Some(name)))
                                .unwrap(),
                            Created::New(..)
                        )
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
         buyer, idle 12 min. Close buyer, or expect room in about 18 min if idle VMs stay idle."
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
        "Your limit is 2 VMs at once and you have 2. Yours: buyer, idle 12 min; scout, running a \
         command. Close buyer, or expect room in about 18 min if idle VMs stay idle."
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
        single.contains(" Close big, or expect room in about 25 min"),
        "{single}"
    );
    let mut working = vm(SUBJECT_VALUE, "working", 1152, 0);
    working.unread.insert("job".into());
    working.active -= 1200;
    let spared = message(
        &machine,
        1152,
        &[small("one", 600), small("two", 300), working.clone()],
    );
    assert!(
        spared.contains(
            "working, idle 20 min, may be running a command. Close one and two, or expect"
        ),
        "{spared}"
    );
    let mut theirs_too = theirs(1152);
    theirs_too.in_flight = 1;
    let costly = message(&machine, 1152, &[working, theirs_too]);
    assert!(
        costly.ends_with(
            "Close working, which may end a running command, or expect room in 10 min at the earliest."
        ),
        "{costly}"
    );
    let mut open = vm(SUBJECT_VALUE, "open", 640, 0);
    open.in_flight = 1;
    let mut unread = small("unread", 60);
    unread.unread.insert("job".into());
    let least = message(
        &machine,
        1152,
        &[open, unread, small("one", 0), theirs(384)],
    );
    assert!(
        least.contains(
            "Yours: one, idle 0 s; unread, idle 1 min, may be running a command; open, running a \
             command. Close one and unread, which may end a running command, or expect"
        ),
        "{least}"
    );
    let mut enough = vm(SUBJECT_VALUE, "enough", 1152, 0);
    enough.unread.insert("job".into());
    let needed = message(&machine, 1152, &[small("one", 600), enough, theirs(512)]);
    assert!(needed.contains(" Close enough, which may"), "{needed}");
    let pair = message(
        &machine,
        1152,
        &[small("one", 600), small("two", 300), theirs(1024)],
    );
    assert!(pair.contains(" Close one and two, or expect"), "{pair}");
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
        closing
            .ends_with("Yours: late, closing. Expect room in about 2 min if idle VMs stay idle."),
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
            "Yours: scout, idle 3 min; buyer, closing. Expect room in about 1 min if idle VMs stay idle."
        ),
        "{settled}"
    );
    let both = message(&budget(2304, 9), 2304, &[buyer, scout]);
    assert!(both.contains(" Close scout, or expect"), "{both}");
}

#[test]
fn another_callers_work_changes_the_wait_only_when_the_wait_depends_on_it() {
    let mut theirs = vm(OTHER, "theirs", 1152, 1200);
    theirs.unread.insert("job".into());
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
        let listed = controller.list(SUBJECT_VALUE);
        assert_eq!(listed.len(), usize::from(owned), "{pointer}");
        assert!(listed.iter().all(|vm| matches!(
            (vm.state, vm.reason),
            (ListedState::Down, Some(EndReason::Closed))
        )));
        const NEXT: &str = "system:serviceaccount:next:default";
        assert!(matches!(
            controller.create(NEXT, create("travel", None)).unwrap(),
            Created::Refused(_)
        ));
        tokio::join!(controller.reap(now()), gone(&mut mock, "GET", POD_PATH));
        assert!(controller.sessions.lock().unwrap().is_empty(), "{pointer}");
        assert!(matches!(
            controller.create(NEXT, create("travel", None)).unwrap(),
            Created::New(..)
        ));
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
        assert!(matches!(
            controller
                .create(SUBJECT_VALUE, create("travel", None))
                .unwrap(),
            Created::New(..)
        ));
        let at = now();
        for vm in controller.sessions.lock().unwrap().values_mut() {
            vm.created = at - age;
            vm.active = at - idle;
        }
        let listed = &controller.list(SUBJECT_VALUE)[0];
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
fn the_example_profile_keeps_an_unread_command_of_the_longest_deadline() {
    let config: Config =
        serde_yaml_ng::from_str(include_str!("../../../examples/vm-runner.yaml")).unwrap();
    assert_eq!(config.profiles.0[0].1.idle_seconds, 1800);
    assert!(config.conflicts().is_empty());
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
