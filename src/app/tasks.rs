use std::collections::HashMap;
use std::future::{Future, pending};

use tokio::task::{Id, JoinSet};

use crate::error::{Error, ErrorKind};

/// The supervised tasks, each under a name for reporting.
#[derive(Debug)]
pub(super) struct Tasks {
    set: JoinSet<Result<(), Error>>,
    names: HashMap<Id, &'static str>,
}

impl Tasks {
    pub(super) fn new() -> Self {
        Self {
            set: JoinSet::new(),
            names: HashMap::new(),
        }
    }

    pub(super) fn spawn(
        &mut self,
        name: &'static str,
        task: impl Future<Output = Result<(), Error>> + Send + 'static,
    ) {
        let handle = self.set.spawn(task);
        self.names.insert(handle.id(), name);
    }

    /// Resolves when the first task ends, which before shutdown is always a
    /// failure: a dead task would otherwise go unnoticed.
    pub(super) async fn wait_for_exit(&mut self) -> Error {
        let Some(joined) = self.set.join_next_with_id().await else {
            // Nothing to supervise, so never resolve.
            return pending().await;
        };
        match joined {
            Ok((id, Err(err))) => {
                self.names.remove(&id);
                err
            }
            Ok((id, Ok(()))) => ErrorKind::TaskExited {
                task: self.name(id),
            }
            .into(),
            Err(join_error) if join_error.is_panic() => ErrorKind::TaskPanicked {
                task: self.name(join_error.id()),
                source: join_error,
            }
            .into(),
            Err(join_error) => ErrorKind::TaskExited {
                task: self.name(join_error.id()),
            }
            .into(),
        }
    }

    /// Waits for every remaining task to finish, returning the first error.
    pub(super) async fn drain(mut self) -> Result<(), Error> {
        let mut outcome = Ok(());
        while let Some(joined) = self.set.join_next_with_id().await {
            let result = match joined {
                Ok((_, result)) => result,
                Err(join_error) if join_error.is_panic() => Err(ErrorKind::TaskPanicked {
                    task: self.name(join_error.id()),
                    source: join_error,
                }
                .into()),
                // A task we aborted ourselves; nothing to report.
                Err(_) => Ok(()),
            };
            if outcome.is_ok() {
                outcome = result;
            }
        }
        outcome
    }

    fn name(&mut self, id: Id) -> &'static str {
        self.names.remove(&id).unwrap_or("unknown")
    }
}
