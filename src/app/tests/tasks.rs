use std::io;
use std::time::Duration;

use tokio::time::timeout;

use super::*;
use crate::metrics_endpoint::MetricsEndpointError;

/// Stands in for any module's error, to show it reaches `run` unwrapped.
fn listener_error() -> Error {
    ErrorKind::MetricsEndpoint(MetricsEndpointError::Bind {
        addr: "127.0.0.1:1".parse().unwrap(),
        source: io::Error::other("bind failed"),
    })
    .into()
}

/// A loop that ends quietly is a failure: it would otherwise leave stale
/// data served with nothing to show it had stopped.
#[tokio::test]
async fn a_task_that_returns_ok_is_reported_by_name() {
    let mut tasks = Tasks::new();
    tasks.spawn("quiet loop".to_owned(), async { Ok(()) });

    let err = tasks.wait_for_exit().await;

    assert!(
        matches!(&err.0, ErrorKind::TaskExited { task } if task == "quiet loop"),
        "{err:?}"
    );
}

#[tokio::test]
async fn a_task_that_panics_is_reported_by_name() {
    let mut tasks = Tasks::new();
    tasks.spawn("doomed loop".to_owned(), async { panic!("task panicked") });

    let err = tasks.wait_for_exit().await;

    assert!(
        matches!(&err.0, ErrorKind::TaskPanicked { task, .. } if task == "doomed loop"),
        "{err:?}"
    );
}

/// The task's own error already names what failed, so it isn't wrapped in
/// one naming the task.
#[tokio::test]
async fn a_tasks_own_error_is_returned_as_it_came() {
    let mut tasks = Tasks::new();
    tasks.spawn("metrics listener".to_owned(), async {
        Err(listener_error())
    });

    let err = tasks.wait_for_exit().await;

    assert!(
        matches!(
            &err.0,
            ErrorKind::MetricsEndpoint(MetricsEndpointError::Bind { .. })
        ),
        "{err:?}"
    );
}

/// `run` waits on the shutdown future beside this, so an empty set must
/// keep waiting rather than read as a task having ended.
#[tokio::test]
async fn nothing_to_supervise_never_reports_an_exit() {
    let mut tasks = Tasks::new();

    let waited = timeout(Duration::from_millis(50), tasks.wait_for_exit()).await;

    assert!(waited.is_err(), "an empty set resolved");
}

#[tokio::test]
async fn draining_reports_a_failure_among_the_tasks_waited_for() {
    let mut tasks = Tasks::new();
    tasks.spawn("first".to_owned(), async { Ok(()) });
    tasks.spawn("failing".to_owned(), async { Err(listener_error()) });
    tasks.spawn("last".to_owned(), async { Ok(()) });

    let drain_result = tasks.drain().await;

    let err = drain_result.expect_err("the failing task went unreported");
    assert!(matches!(&err.0, ErrorKind::MetricsEndpoint(_)), "{err:?}");
}

#[tokio::test]
async fn draining_reports_a_panic_among_the_tasks_waited_for() {
    let mut tasks = Tasks::new();
    tasks.spawn("first".to_owned(), async { Ok(()) });
    tasks.spawn("doomed loop".to_owned(), async { panic!("task panicked") });

    let drain_result = tasks.drain().await;

    let err = drain_result.expect_err("the panicking task went unreported");
    assert!(
        matches!(&err.0, ErrorKind::TaskPanicked { task, .. } if task == "doomed loop"),
        "{err:?}"
    );
}

/// The shutdown path: every task stopped on its own, so nothing is wrong.
#[tokio::test]
async fn draining_tasks_that_all_stop_cleanly_succeeds() {
    let mut tasks = Tasks::new();
    tasks.spawn("first".to_owned(), async { Ok(()) });
    tasks.spawn("last".to_owned(), async { Ok(()) });

    assert!(tasks.drain().await.is_ok());
}
