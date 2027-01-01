## Long-running operations

Keep the identifier returned by each operation and use its matching status or result tool. An empty incremental log can mean that nothing new has arrived. Check state, exit status and per-target results. Use bounded waits and incremental reads. Follow pagination before drawing conclusions from long logs.

Example: a command returned an ID but the connection dropped. Query that ID and compare the target states. Reconcile successful, running and failed targets before retrying anything. On cancellation, check what stopped, what was already committed and what still needs cleanup.
