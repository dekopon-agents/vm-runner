use super::*;

#[tokio::test]
async fn a_caller_that_hangs_up_during_boot_never_reaches_the_jail() {
    let mut f = Fixture::new().await;
    let hold = f.create_pause.acquire().await.unwrap();
    let (connected, caller) = Caller::connect();
    let (result, ()) = tokio::join!(f.exec_as(SUBJECT, VM, caller), async {
        f.create_started.notified().await;
        drop(connected);
    });
    drop(hold);
    assert!(matches!(result, Err(Error::HungUp)));
    assert_eq!(f.calls.load(Ordering::SeqCst), 0);
    ran(f.exec(VM).await);
    assert_eq!(f.calls.load(Ordering::SeqCst), 1);
    assert_eq!(f.captured.lock().unwrap().len(), 2, "one pod, one Secret");
    f.tasks.shutdown().await;
}
