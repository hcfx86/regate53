use std::collections::HashMap;
use std::future::{Future, pending};

use tokio::task::{Id, JoinError, JoinSet};
use tracing::debug;

use crate::error::{Error, ErrorKind};

/// Named, because a `JoinSet` alone can't say which task failed.
#[derive(Debug)]
pub(super) struct Tasks {
    join_set: JoinSet<Result<(), Error>>,
    task_names: HashMap<Id, String>,
}

impl Tasks {
    pub(super) fn new() -> Self {
        Self {
            join_set: JoinSet::new(),
            task_names: HashMap::new(),
        }
    }

    pub(super) fn spawn(
        &mut self,
        task_name: String,
        task: impl Future<Output = Result<(), Error>> + Send + 'static,
    ) {
        debug!(task = %task_name, "started task");
        let abort_handle = self.join_set.spawn(task);
        self.task_names.insert(abort_handle.id(), task_name);
    }

    /// Resolves when the first task ends, which before shutdown is always a
    /// failure.
    pub(super) async fn wait_for_exit(&mut self) -> Error {
        let Some(joined) = self.join_set.join_next_with_id().await else {
            // Nothing to supervise, so never resolve.
            return pending().await;
        };
        match joined {
            // The task's own error already names it, so only the map entry
            // goes, leaving the names those of the tasks still running.
            Ok((id, Err(err))) => {
                self.task_names.remove(&id);
                err
            }
            Ok((id, Ok(()))) => ErrorKind::TaskExited {
                task: self.take_name(id),
            }
            .into(),
            Err(join_error) if join_error.is_panic() => ErrorKind::TaskPanicked {
                task: self.take_name(join_error.id()),
                source: join_error,
            }
            .into(),
            Err(join_error) => ErrorKind::TaskExited {
                task: self.take_name(join_error.id()),
            }
            .into(),
        }
    }

    /// Waits for every remaining task to finish, returning the first error.
    pub(super) async fn drain(mut self) -> Result<(), Error> {
        let mut drain_result = Ok(());
        while let Some(joined) = self.join_set.join_next_with_id().await {
            let id = joined.as_ref().map_or_else(JoinError::id, |(id, _)| *id);
            let task_name = self.take_name(id);
            debug!(task = %task_name, "stopped task");

            let task_result = match joined {
                Ok((_, task_result)) => task_result,
                Err(join_error) if join_error.is_panic() => Err(ErrorKind::TaskPanicked {
                    task: task_name,
                    source: join_error,
                }
                .into()),
                // A task we aborted ourselves; nothing to report.
                Err(_) => Ok(()),
            };
            if drain_result.is_ok() {
                drain_result = task_result;
            }
        }
        drain_result
    }

    fn take_name(&mut self, id: Id) -> String {
        self.task_names
            .remove(&id)
            .unwrap_or_else(|| "unknown".to_owned())
    }
}

#[cfg(test)]
#[path = "tests/tasks.rs"]
mod tests;
