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
    working.unfinished.insert("job".into());
    let spared = message(
        &machine,
        1152,
        &[small("one", 600), small("two", 300), working.clone()],
    );
    assert!(
        spared.contains("working, running a command. Close one and two, or expect"),
        "{spared}"
    );
    let mut theirs_too = theirs(1152);
    theirs_too.in_flight = 1;
    let costly = message(&machine, 1152, &[working, theirs_too]);
    assert!(
        costly.ends_with(
            "Close working, which ends a running command, or expect room in 30 min at the earliest."
        ),
        "{costly}"
    );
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

#[tokio::test]
async fn a_labelled_pod_this_runner_cannot_adopt_is_closed_at_start_and_counts_until_it_is_gone() {
    const OWNED: bool = true;
    for (pointer, value, owned) in [
        ("/spec/containers/0/image", json!("older@sha256:abc"), OWNED),
        (
            "/metadata/labels/vm-runner~1profile",
            json!("removed"),
            OWNED,
        ),
        (
            "/metadata/annotations/vm-runner~1created",
            json!("soon"),
            OWNED,
        ),
        (
            "/metadata/labels/vm-runner~1subject-hash",
            json!("0000000000000000"),
            !OWNED,
        ),
        ("/metadata/annotations", Value::Null, !OWNED),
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
        assert!(matches!(
            controller.create(OTHER, create("travel", None)).unwrap(),
            Created::Refused(_)
        ));
        tokio::join!(controller.reap(now()), gone(&mut mock, "GET", POD_PATH));
        assert!(controller.sessions.lock().unwrap().is_empty(), "{pointer}");
        assert!(matches!(
            controller.create(OTHER, create("travel", None)).unwrap(),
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

fn pods_listed(items: &[&Value]) -> Value {
    json!({"apiVersion":"v1","kind":"PodList","metadata":{},"items":items})
}
const PODS_PATH: &str = "/api/v1/namespaces/jails/pods";
async fn listing<T>(start: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), start)
        .await
        .expect("a start must list the pods first")
}

#[tokio::test]
async fn a_pod_create_that_lands_after_a_restart_counts_before_the_next_start_and_is_closed() {
    let mut known = pod();
    let fresh = json!(now().to_string());
    known["metadata"]["annotations"][CREATED] = fresh.clone();
    known["metadata"]["annotations"][ACTIVE] = fresh;
    let mut late = known.clone();
    late["metadata"]["name"] = json!("vm-runner-late");
    late["metadata"]["labels"][SESSION] = json!("019591f2-439b-7000-8000-000000000002");
    late["metadata"]["annotations"][NAME] = json!("late");
    let late_path = format!("{PODS_PATH}/vm-runner-late");
    let (controller, mut mock) = setup(vec![known.clone()]).await;
    let controller = Controller {
        settled_at: tokio::time::Instant::now() + CREATE_HOLD,
        ..controller
    };
    let start = || controller.admit(OTHER, create("travel", None));

    let (refused, ()) = listing(async {
        tokio::join!(
            start(),
            reply(&mut mock, "GET", PODS_PATH, pods_listed(&[&known, &late]))
        )
    })
    .await;
    let Created::Refused(Json(refused)) = refused.unwrap() else {
        panic!("the late pod must count")
    };
    assert!(refused.message.unwrap().contains("2304 are in use"));
    // A pod already counted is not counted again, and the live one is left alone.
    tokio::join!(controller.sweep(), async {
        reply(&mut mock, "GET", PODS_PATH, pods_listed(&[&known, &late])).await;
        reply(&mut mock, "GET", &late_path, late.clone()).await;
        reply(&mut mock, "DELETE", &late_path, late.clone()).await;
        reply(&mut mock, "PATCH", POD_PATH, known.clone()).await;
    });
    assert_eq!(controller.budget_use(OTHER).memory_in_use(), 2304);
    tokio::join!(controller.sweep(), async {
        reply(&mut mock, "GET", PODS_PATH, pods_listed(&[&known])).await;
        gone(&mut mock, "GET", &late_path).await;
    });
    assert_eq!(controller.budget_use(OTHER).memory_in_use(), 1152);
    let (started, ()) = tokio::join!(
        start(),
        reply(&mut mock, "GET", PODS_PATH, pods_listed(&[&known]))
    );
    assert!(matches!(started.unwrap(), Created::New(..)));
}

#[tokio::test]
async fn a_runner_that_just_started_refuses_a_start_it_cannot_count_and_later_starts_need_no_list()
{
    let (controller, mut mock) = setup(vec![]).await;
    let mut controller = Controller {
        settled_at: tokio::time::Instant::now() + CREATE_HOLD,
        ..controller
    };
    let (refused, ()) = listing(async {
        tokio::join!(
            controller.admit(OTHER, create("travel", None)),
            fail(&mut mock, "GET", PODS_PATH)
        )
    })
    .await;
    assert!(matches!(refused.unwrap(), Created::Unavailable(_)));
    assert!(controller.sessions.lock().unwrap().is_empty());
    controller.settled_at = tokio::time::Instant::now();
    let started = controller.admit(OTHER, create("travel", None)).await;
    assert!(matches!(started.unwrap(), Created::New(..)));
    assert!(mock.poll_request().is_pending());
}

#[tokio::test]
async fn a_slow_write_of_an_older_time_neither_rolls_back_a_later_use_nor_lands_after_it() {
    let (controller, mut mock) = setup(vec![pod()]).await;
    let (key, session) = controller
        .session(SUBJECT_VALUE, "019591f2-439b-7000-8000-000000000001")
        .unwrap();
    let written = |request: hyper::Request<kube::client::Body>| async {
        let body = request.into_body().collect().await.unwrap().to_bytes();
        let patch: Value = serde_json::from_slice(&body).unwrap();
        let time = patch["metadata"]["annotations"][ACTIVE].as_str().unwrap();
        time.parse::<u64>().unwrap()
    };
    let answer = || hyper::Response::new(kube::client::Body::from(pod().to_string().into_bytes()));
    let first = controller.target(&key, &session);
    let second = async {
        let (request, send) = mock.next_request().await.unwrap();
        let older = written(request).await;
        let later = older - 5;
        controller
            .sessions
            .lock()
            .unwrap()
            .get_mut(&key)
            .unwrap()
            .active = later;
        controller.record_activity().await;
        assert!(mock.poll_request().is_pending(), "one write at a time");
        send.send_response(answer());
        later
    };
    let (_, later) = tokio::join!(first, second);
    let active = || controller.sessions.lock().unwrap()[&key].active;
    assert_eq!(
        active(),
        later,
        "the answer to a write must not move the time"
    );
    controller
        .sessions
        .lock()
        .unwrap()
        .get_mut(&key)
        .unwrap()
        .active = now();
    *session.line.recorded.lock().await -= 5;
    let latest = active();
    tokio::join!(controller.record_activity(), async {
        let (request, send) = mock.next_request().await.unwrap();
        assert_eq!(written(request).await, latest);
        send.send_response(answer());
    });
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
